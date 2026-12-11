//! End-to-end tests for Share (v0.4.0, `share.*`) against a
//! real daemon served on a port 0 listener, with the state file
//! pointed at a temp dir. Follows the `db_v1.rs` / `mail_pr1.rs`
//! pattern: a `Client` speaking JSON-RPC over TCP, one test
//! function per flow.
//!
//! No test here touches the network, except the env-gated live
//! tests (`HERD_LIVE_DOWNLOAD=1` for the pinned download,
//! `HERD_LIVE_SHARE=1` for a real tunnel, both also `#[ignore]`).
//! The "installed" state for the offline tests is seeded with
//! `services.create` (a `share-<site>` service definition
//! pointing at a fake cloudflared script in the test temp dir),
//! which exercises exactly the guard the handlers check — the
//! definition in the `services` table — without downloading
//! anything. The fake prints the real quick-tunnel log box
//! (verbatim shape from the sources in `share.rs`) and sleeps
//! until SIGTERM, so `share.start` parses a URL from it. The
//! expose tests seed the same way: a fake PHP script as the
//! command, a dummy PHAR as the first arg, and the fake
//! prints the real connection table.
//!
//! Unix only: the fake binaries are shell scripts, like the
//! `db_v1.rs` shims.

#![cfg(unix)]

use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

struct Client {
    stream: tokio::net::tcp::OwnedWriteHalf,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    next_id: u64,
}

impl Client {
    async fn connect(port: u16) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (read, write) = stream.into_split();
        Self { stream: write, reader: BufReader::new(read), next_id: 1 }
    }

    async fn call(&mut self, method: &str, params: Value) -> Response {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            jsonrpc: "2.0".into(),
            id: json!(id),
            method: method.into(),
            params,
            token: Some("test-token".to_string()),
        };
        let mut bytes = serde_json::to_vec(&request).unwrap();
        bytes.push(b'\n');
        self.stream.write_all(&bytes).await.unwrap();
        let mut line = String::new();
        self.reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn ok(&mut self, method: &str, params: Value) -> Value {
        let response = self.call(method, params).await;
        assert!(response.error.is_none(), "{method} failed: {:?}", response.error);
        response.result.unwrap()
    }

    async fn err_code(&mut self, method: &str, params: Value) -> i32 {
        let response = self.call(method, params).await;
        response.error.expect("expected an error").code
    }

    async fn err_message(&mut self, method: &str, params: Value) -> String {
        let response = self.call(method, params).await;
        let error = response.error.expect("expected an error");
        assert_ne!(error.code, 0);
        error.message
    }
}

/// A temp dir that is removed on drop. Same exclusive-name
/// pattern as `db_v1.rs` (each integration test is its own
/// crate, so the guard is duplicated per file).
struct TempDirGuard {
    path: std::path::PathBuf,
}

static TEMP_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        for _ in 0..100 {
            let n = TEMP_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path =
                std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
            }
        }
        panic!("cannot create an exclusive temp dir for {prefix}");
    }

    fn path(&self) -> &std::path::PathBuf {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn start_daemon(config_dir: &std::path::Path) -> (Client, u16) {
    let state = DaemonState::load(config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    (Client::connect(port).await, port)
}

/// A fake project: an `artisan` file + a Laravel `composer.json`
/// make the daemon know it (same shape as `mail_pr1.rs`), and
/// parking the parent gives it the auto-domain `<name>.test`.
fn make_project(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    let project = root.join(name);
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("artisan"), "<?php // fake artisan\n").unwrap();
    fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    project
}

/// A fake cloudflared: `--version` prints the real 2026.12.0
/// line; `tunnel ...` records its argv to `argv_path`, prints
/// the real quick-tunnel log box with `host`, then sleeps until
/// SIGTERM. The host and argv path are baked into the script
/// (no env vars: tests in one process run in parallel threads,
/// so a shared env var would race).
fn write_fake_cloudflared(
    path: &std::path::Path,
    host: &str,
    argv_path: &std::path::Path,
) -> std::path::PathBuf {
    let script = format!(
        "#!/bin/sh\n\
        if [ \"$1\" = \"--version\" ]; then\n\
        \x20 echo \"cloudflared version 2026.12.0 (built 2026-12-03-14:52 UTC)\"\n\
        \x20 exit 0\n\
        fi\n\
        printf '%s\\n' \"$@\" > '{argv}'\n\
        printf '%s\\n' \"2026-12-08T05:00:00Z INF Requesting new quick Tunnel on trycloudflare.com...\"\n\
        printf '%s\\n' \"2026-12-08T05:00:01Z INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |\"\n\
        printf '%s\\n' \"2026-12-08T05:00:01Z INF |  https://{host}.trycloudflare.com  |\"\n\
        exec sleep 3600\n",
        argv = argv_path.display(),
        host = host,
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    path.to_path_buf()
}

/// A fake cloudflared that exits at once (rc=1) on any `tunnel`
/// invocation, while still answering `--version`: the start
/// must fail with the log named, and the definition must stay.
fn write_failing_fake_cloudflared(path: &std::path::Path) -> std::path::PathBuf {
    let script = "#!/bin/sh\n\
        if [ \"$1\" = \"--version\" ]; then\n\
        \x20 echo \"cloudflared version 2026.12.0 (built 2026-12-03-14:52 UTC)\"\n\
        \x20 exit 0\n\
        fi\n\
        echo \"fake cloudflared: refusing to tunnel\" >&2\n\
        exit 1\n";
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    path.to_path_buf()
}

/// Park `sites` under the config temp dir and make one project
/// there, so the daemon knows `myapp.test`.
async fn known_myapp(client: &mut Client, config: &TempDirGuard) -> std::path::PathBuf {
    let sites = config.path().join("sites");
    fs::create_dir_all(&sites).unwrap();
    client.ok("projects.park", json!({"path": sites.to_string_lossy()})).await;
    make_project(&sites, "myapp")
}

/// Seed a `share-<site>` definition pointing at the fake
/// binary placed where the daemon-managed binary lives
/// (`<config>/cloudflared/cloudflared`), with the exact argv
/// `share.start` would build for an unsecured site. This is the
/// seed the production flow writes, minus the download.
async fn seed_share_def_for(
    client: &mut Client,
    config: &TempDirGuard,
    fake: &std::path::Path,
    site: &str,
) {
    let cloudflared_dir = config.path().join("cloudflared");
    fs::create_dir_all(&cloudflared_dir).unwrap();
    let managed = cloudflared_dir.join("cloudflared");
    fs::copy(fake, &managed).unwrap();
    fs::set_permissions(&managed, fs::Permissions::from_mode(0o755)).unwrap();
    client
        .ok(
            "services.create",
            json!({
                "name": format!("share-{}", site.replace('.', "-")),
                "command": managed.to_string_lossy(),
                "args": ["tunnel", "--url", "http://127.0.0.1:80",
                         "--http-host-header", site,
                         "--grace-period", "1s", "--no-autoupdate"],
                "workdir": cloudflared_dir.to_string_lossy(),
            }),
        )
        .await;
}

async fn seed_share_def(client: &mut Client, config: &TempDirGuard, fake: &std::path::Path) {
    seed_share_def_for(client, config, fake, "myapp.test").await;
}

/// Restart the tunnel outside `share`, exactly like an
/// operator running `services.stop` + `services.start`: the
/// new fake prints a different URL box into the same
/// append-only supervisor log, and no `share.*` call happens
/// in between, so the shares map still holds the old record.
/// Waits until the new URL is in the log, so the assertions
/// after it cannot race the fake's first print.
async fn manual_restart_with_host(
    client: &mut Client,
    config: &TempDirGuard,
    host: &str,
    argv_path: &std::path::Path,
) {
    client.ok("services.stop", json!({"name": "share-myapp-test"})).await;
    let fake_new = write_fake_cloudflared(
        &config.path().join(format!("fake-cloudflared-{host}")),
        host,
        argv_path,
    );
    let managed = config.path().join("cloudflared").join("cloudflared");
    fs::copy(&fake_new, &managed).unwrap();
    client.ok("services.start", json!({"name": "share-myapp-test"})).await;
    let log_path = config.path().join("logs").join("share-myapp-test.log");
    for _ in 0..250 {
        if fs::read_to_string(&log_path).is_ok_and(|log| log.contains(host)) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("new tunnel URL {host} never reached {}", log_path.display());
}

#[tokio::test]
async fn share_status_uninstalled_and_protocol() {
    // Serializes against the system-expose test, which replaces
    // the PATH dirs: this test asserts no expose is installed.
    let _path_guard = PathLockGuard::new();
    let config = TempDirGuard::new("herd-share-status");
    let (mut client, _port) = start_daemon(config.path()).await;

    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.16");

    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["cloudflared"]["installed"], false);
    assert!(status["cloudflared"]["version"].is_null(), "no version when not installed");
    assert_eq!(status["expose"]["installed"], false);
    assert!(status["expose"]["version"].is_null(), "no PHAR downloaded yet");
    assert_eq!(status["expose"]["token_set"], false);

    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"], json!([]), "no shares at boot");

    // Nothing sharing: every site method is a caller error.
    assert_eq!(client.err_code("share.url", json!({"site": "myapp.test"})).await, -32602);
    let message = client.err_message("share.url", json!({"site": "myapp.test"})).await;
    assert!(message.contains("not being shared"), "{message}");

    // A missing site is a caller error, not a crash; a
    // malformed site is refused before any lookup.
    assert_eq!(client.err_code("share.start", json!({})).await, -32602);
    assert_eq!(client.err_code("share.start", json!({"site": "MYAPP.test"})).await, -32602);
    assert_eq!(client.err_code("share.start", json!({"site": "no-dot"})).await, -32602);
    assert_eq!(client.err_code("share.stop", json!({})).await, -32602);
    // Stopping a site that was never shared is idempotent.
    let stopped = client.ok("share.stop", json!({"site": "myapp.test"})).await;
    assert_eq!(stopped["sharing"], false);
}

#[tokio::test]
async fn share_start_stop_end_to_end_with_fake() {
    let config = TempDirGuard::new("herd-share-e2e");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake = write_fake_cloudflared(
        &config.path().join("fake-cloudflared"),
        "kingston-inside-best-graphic",
        &argv_path,
    );
    seed_share_def(&mut client, &config, &fake).await;

    let started = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(started["site"], "myapp.test");
    assert_eq!(started["provider"], "cloudflared");
    assert_eq!(started["url"], "https://kingston-inside-best-graphic.trycloudflare.com");
    assert!(started["dashboard"].is_null(), "cloudflared has no dashboard");

    // Idempotent start: the same URL, no second tunnel.
    let again = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(again["url"], started["url"]);

    // The fake recorded the exact argv the handler built.
    let argv = fs::read_to_string(&argv_path).unwrap();
    assert!(argv.contains("tunnel\n"), "{argv}");
    assert!(argv.contains("http://127.0.0.1:80\n"), "{argv}");
    assert!(argv.contains("myapp.test\n"), "{argv}");
    assert!(argv.contains("--no-autoupdate\n"), "{argv}");

    let listed = client.ok("share.list", json!({})).await;
    let shares = listed["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["site"], "myapp.test");
    assert_eq!(shares[0]["url"], started["url"]);
    assert!(shares[0]["started_at"].as_u64().unwrap() > 0);

    let fetched = client.ok("share.url", json!({"site": "myapp.test"})).await;
    assert_eq!(fetched["url"], started["url"]);

    // The seeded binary is the managed one, so status reports
    // it installed with the fake's version.
    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["cloudflared"]["installed"], true);
    assert_eq!(status["cloudflared"]["version"], "2026.12.0");
    assert_eq!(status["expose"]["token_set"], false);

    // Stop: the share is gone, the definition and the log go
    // with it (a stopped share leaves nothing behind), and the
    // binary stays for the next start.
    let stopped = client.ok("share.stop", json!({"site": "myapp.test"})).await;
    assert_eq!(stopped["site"], "myapp.test");
    assert_eq!(stopped["sharing"], false);
    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"], json!([]));
    assert_eq!(client.err_code("share.url", json!({"site": "myapp.test"})).await, -32602);
    let services = client.ok("services.list", json!({})).await;
    let names: Vec<&str> = services["services"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(!names.contains(&"share-myapp-test"), "stop must remove the def: {names:?}");
    assert!(
        !config.path().join("logs").join("share-myapp-test.log").exists(),
        "stop must remove the log"
    );
    assert!(
        config.path().join("cloudflared").join("cloudflared").exists(),
        "stop must keep the binary"
    );

    // Idempotent stop.
    let stopped = client.ok("share.stop", json!({"site": "myapp.test"})).await;
    assert_eq!(stopped["sharing"], false);
}

#[tokio::test]
async fn share_start_refuses_unknown_site_and_expose_params() {
    let config = TempDirGuard::new("herd-share-refuse");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    // An unknown domain is a caller error naming the fix.
    let message = client.err_message("share.start", json!({"site": "ghost.test"})).await;
    assert!(message.contains("not known"), "{message}");

    // Expose-only params are refused for cloudflared, never
    // silently ignored (a caller that asked for a subdomain
    // must know it did not get one). The expose provider
    // itself is accepted since protocol 1.16; without a
    // stored token it fails with the token error instead.
    let message = client
        .err_message("share.start", json!({"site": "myapp.test", "provider": "expose"}))
        .await;
    assert!(message.contains("herd share token"), "{message}");
    for field in ["server", "subdomain", "basic_auth"] {
        let params = json!({"site": "myapp.test", field: "x"});
        let message = client.err_message("share.start", params).await;
        assert!(message.contains("not supported by provider cloudflared"), "{message}");
        assert!(message.contains(field), "{message}");
    }
    // A provider of the wrong JSON type is refused too.
    assert_eq!(
        client.err_code("share.start", json!({"site": "myapp.test", "provider": 3})).await,
        -32602
    );
    // A malformed --allowed-mail entry is refused before any
    // tunnel is spawned.
    assert_eq!(
        client
            .err_code("share.start", json!({"site": "myapp.test", "allowed_mail": ["plain-word"]}))
            .await,
        -32602
    );
    let message = client
        .err_message(
            "share.start",
            json!({"site": "myapp.test", "allowed_mail": ["user@exa mple.com"]}),
        )
        .await;
    assert!(message.contains("must not contain whitespace"), "{message}");
}

#[tokio::test]
async fn share_start_with_allowed_mail_passes_it_to_cloudflared() {
    let config = TempDirGuard::new("herd-share-mail");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake = write_fake_cloudflared(
        &config.path().join("fake-cloudflared"),
        "quiet-marble-otter",
        &argv_path,
    );
    seed_share_def(&mut client, &config, &fake).await;

    // The seeded definition has plain args; the RPC params are
    // the source of truth, so the handler rebuilds the args
    // with --allowed-mail before starting.
    let started = client
        .ok(
            "share.start",
            json!({"site": "myapp.test", "allowed_mail": ["arya@example.test", "*@example.com"]}),
        )
        .await;
    assert_eq!(started["url"], "https://quiet-marble-otter.trycloudflare.com");
    let argv = fs::read_to_string(&argv_path).unwrap();
    assert!(argv.contains("--allowed-mail\narya@example.test\n"), "{argv}");
    assert!(argv.contains("--allowed-mail\n*@example.com\n"), "{argv}");

    // An array element may itself hold commas and spaces
    // (the CLI sends one element per `--allowed-mail` flag):
    // each element is split and trimmed like the string form.
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
    seed_share_def(&mut client, &config, &fake).await;
    let started = client
        .ok(
            "share.start",
            json!({"site": "myapp.test", "allowed_mail": ["solo@example.test, duo@example.test ", " trio@example.test"]}),
        )
        .await;
    assert_eq!(started["url"], "https://quiet-marble-otter.trycloudflare.com");
    let argv = fs::read_to_string(&argv_path).unwrap();
    assert!(argv.contains("--allowed-mail\nsolo@example.test\n"), "{argv}");
    assert!(argv.contains("--allowed-mail\nduo@example.test\n"), "{argv}");
    assert!(argv.contains("--allowed-mail\ntrio@example.test\n"), "{argv}");
    client.ok("share.stop", json!({"site": "myapp.test"})).await;

    // A comma-separated string is the same as an array.
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
    seed_share_def(&mut client, &config, &fake).await;
    let started = client
        .ok("share.start", json!({"site": "myapp.test", "allowed_mail": "solo@example.test"}))
        .await;
    assert_eq!(started["url"], "https://quiet-marble-otter.trycloudflare.com");
    let argv = fs::read_to_string(&argv_path).unwrap();
    assert!(argv.contains("--allowed-mail\nsolo@example.test\n"), "{argv}");
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
}

/// Dots in a site become dashes in the service name, so
/// `foo.bar.test` and `foo-bar.test` collide on
/// `share-foo-bar-test`. Starting the colliding site must not
/// adopt the running tunnel's URL, and stopping it must not
/// stop the real share. (A parked folder cannot produce the
/// dotted site: `auto_domain` sanitizes `.` to `-`, so both
/// sites are linked with explicit domains here.)
#[tokio::test]
async fn share_dot_dash_collision_is_refused() {
    let config = TempDirGuard::new("herd-share-collision");
    let (mut client, _port) = start_daemon(config.path()).await;
    let sites = config.path().join("sites");
    fs::create_dir_all(&sites).unwrap();
    let foo_bar = make_project(&sites, "foo.bar");
    let foo_dash_bar = make_project(&sites, "foo-bar");
    client
        .ok("projects.link", json!({"path": foo_bar.to_string_lossy(), "domain": "foo.bar.test"}))
        .await;
    client
        .ok(
            "projects.link",
            json!({"path": foo_dash_bar.to_string_lossy(), "domain": "foo-bar.test"}),
        )
        .await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake = write_fake_cloudflared(
        &config.path().join("fake-cloudflared"),
        "brave-velvet-falcon",
        &argv_path,
    );
    seed_share_def_for(&mut client, &config, &fake, "foo.bar.test").await;

    let started = client.ok("share.start", json!({"site": "foo.bar.test"})).await;
    assert_eq!(started["url"], "https://brave-velvet-falcon.trycloudflare.com");

    // The colliding site must not adopt the running tunnel.
    assert_eq!(client.err_code("share.start", json!({"site": "foo-bar.test"})).await, -32602);
    let message = client.err_message("share.start", json!({"site": "foo-bar.test"})).await;
    assert!(message.contains("collide"), "{message}");

    // Stopping the colliding site must not stop the real one.
    assert_eq!(client.err_code("share.stop", json!({"site": "foo-bar.test"})).await, -32602);
    let listed = client.ok("share.list", json!({})).await;
    let shares = listed["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["site"], "foo.bar.test");

    client.ok("share.stop", json!({"site": "foo.bar.test"})).await;
}

/// A tunnel that died outside `share.stop` (a crash, or a
/// direct `services.stop`) leaves its log behind: the
/// supervisor log is append-only, and the wait returns the
/// first URL it finds in it. A fresh `share.start` must
/// return the NEW tunnel's URL, not the dead one.
#[tokio::test]
async fn share_restart_after_crash_returns_the_new_url() {
    let config = TempDirGuard::new("herd-share-stale-log");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake_old = write_fake_cloudflared(
        &config.path().join("fake-cloudflared-old"),
        "stale-velvet-falcon",
        &argv_path,
    );
    seed_share_def(&mut client, &config, &fake_old).await;
    let started = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(started["url"], "https://stale-velvet-falcon.trycloudflare.com");

    // Kill the tunnel outside `share.stop`: the process dies
    // and the map entry is pruned, but the log (with the old
    // URL) survives, exactly like a crash.
    client.ok("services.stop", json!({"name": "share-myapp-test"})).await;

    // A new tunnel prints a different URL. The definition
    // points at the managed binary path, so swap its contents
    // for a fake that prints the fresh URL.
    let fake_new = write_fake_cloudflared(
        &config.path().join("fake-cloudflared-new"),
        "fresh-velvet-falcon",
        &argv_path,
    );
    let managed = config.path().join("cloudflared").join("cloudflared");
    fs::copy(&fake_new, &managed).unwrap();

    let restarted = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(restarted["url"], "https://fresh-velvet-falcon.trycloudflare.com");
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
}

/// A tunnel that died and was restarted OUTSIDE `share`
/// (a direct `services.start`) appends its new URL box to the
/// SAME append-only log, after the dead run's URL. The
/// recovery path in `share.start` (tunnel running, map has no
/// record) must return the NEW tunnel's URL, not the first URL
/// in the log.
#[tokio::test]
async fn share_recovery_after_manual_restart_returns_the_new_url() {
    let config = TempDirGuard::new("herd-share-manual-restart");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake_old = write_fake_cloudflared(
        &config.path().join("fake-cloudflared-old"),
        "stale-velvet-falcon",
        &argv_path,
    );
    seed_share_def(&mut client, &config, &fake_old).await;
    let started = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(started["url"], "https://stale-velvet-falcon.trycloudflare.com");

    // Kill the tunnel outside `share.stop`, then prune the
    // dead map entry, exactly like an operator would see after
    // a crash: the log (with the old URL) survives.
    client.ok("services.stop", json!({"name": "share-myapp-test"})).await;
    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"].as_array().unwrap().len(), 0);

    // Restart the tunnel directly, outside `share`: the new
    // URL box is appended to the same log, after the old one.
    // The definition points at the managed binary path, so
    // swap its contents for a fake that prints the fresh URL.
    let fake_new = write_fake_cloudflared(
        &config.path().join("fake-cloudflared-new"),
        "fresh-velvet-falcon",
        &argv_path,
    );
    let managed = config.path().join("cloudflared").join("cloudflared");
    fs::copy(&fake_new, &managed).unwrap();
    client.ok("services.start", json!({"name": "share-myapp-test"})).await;

    // Recovery must return the new tunnel's URL.
    let recovered = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(recovered["url"], "https://fresh-velvet-falcon.trycloudflare.com");
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
}

/// A tunnel restarted manually while the shares map still
/// holds its record: the new cloudflared prints a NEW URL
/// into the supervisor log, but the map keeps the dead one.
/// The log is the source of truth for the running tunnel, so
/// `share.url`, `share.list`, and the idempotent
/// `share.start` must all return the new URL, not the cached
/// dead one. Each method is checked first after its own
/// restart, so no method passes only because an earlier one
/// already corrected the map.
#[tokio::test]
async fn share_reads_return_the_new_url_after_manual_restart() {
    let config = TempDirGuard::new("herd-share-manual-restart-stale-map");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake_old = write_fake_cloudflared(
        &config.path().join("fake-cloudflared-old"),
        "stale-velvet-falcon",
        &argv_path,
    );
    seed_share_def(&mut client, &config, &fake_old).await;
    let started = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(started["url"], "https://stale-velvet-falcon.trycloudflare.com");
    let listed = client.ok("share.list", json!({})).await;
    let started_at = listed["shares"][0]["started_at"].clone();

    // share.url first after a manual restart.
    manual_restart_with_host(&mut client, &config, "fresh-velvet-falcon", &argv_path).await;
    let fetched = client.ok("share.url", json!({"site": "myapp.test"})).await;
    assert_eq!(fetched["url"], "https://fresh-velvet-falcon.trycloudflare.com");

    // share.list first after another manual restart. The
    // correction changes only the URL: started_at is the
    // original share start, not the restart.
    manual_restart_with_host(&mut client, &config, "newer-velvet-falcon", &argv_path).await;
    let listed = client.ok("share.list", json!({})).await;
    let shares = listed["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["url"], "https://newer-velvet-falcon.trycloudflare.com");
    assert_eq!(shares[0]["started_at"], started_at);

    // The idempotent share.start first after another manual
    // restart.
    manual_restart_with_host(&mut client, &config, "newest-velvet-falcon", &argv_path).await;
    let again = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(again["url"], "https://newest-velvet-falcon.trycloudflare.com");

    client.ok("share.stop", json!({"site": "myapp.test"})).await;
}

#[tokio::test]
async fn share_start_failure_keeps_the_definition() {
    let config = TempDirGuard::new("herd-share-start-fail");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let fake = write_failing_fake_cloudflared(&config.path().join("fake-cloudflared"));
    seed_share_def(&mut client, &config, &fake).await;

    let response = client.call("share.start", json!({"site": "myapp.test"})).await;
    let error = response.error.expect("share.start must fail here");
    assert_ne!(error.code, -32602, "a failed start is a server error, not a caller error");
    assert!(
        error.message.contains("share-myapp-test.log"),
        "the error must name the supervisor log: {}",
        error.message
    );
    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"], json!([]), "a failed start shares nothing");
    // The definition stays, like `mail.start`: a failed start is
    // transient, and destroying it would force a re-provision.
    let services = client.ok("services.list", json!({})).await;
    let names: Vec<&str> = services["services"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(names.contains(&"share-myapp-test"), "a failed start keeps the def: {names:?}");
    // A retry fails the same way, not with "not known".
    let message = client.err_message("share.start", json!({"site": "myapp.test"})).await;
    assert!(!message.contains("not known"), "{message}");
}

/// A fake PHP running a fake Expose PHAR: records its argv to
/// `argv_path`, prints the connection table the real client
/// prints (shape from `app/Client.php` in exposedev/expose
/// 3.2.4, ANSI codes included), then sleeps until SIGTERM.
/// The subdomain is baked into the script, like the fake
/// cloudflared host.
fn write_fake_expose_php(
    path: &std::path::Path,
    subdomain: &str,
    argv_path: &std::path::Path,
) -> std::path::PathBuf {
    let script = format!(
        "#!/bin/sh\n\
        printf '%s\\n' \"$@\" > '{argv}'\n\
        printf '\\033c'\n\
        printf '%s\\n' '   _____'\n\
        printf '%s\\n' '  | ____|_  ___ __   ___  ___  ___'\n\
        printf '%s\\n' ' > Expose'\n\
        printf '%s\\n' '  Shared site:   http://myapp.test'\n\
        printf '%s\\n' '  Dashboard:     http://127.0.0.1:4040'\n\
        printf '\\033[1m  Public URL:\\033[0m    https://{subdomain}.sharedwithexpose.com\\n'\n\
        exec sleep 3600\n",
        argv = argv_path.display(),
        subdomain = subdomain,
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    path.to_path_buf()
}

/// Seed a `share-myapp-test` definition in the exact shape an
/// expose `share.start` writes (fake PHP command, PHAR prefix
/// arg, share target, workdir `<config>/expose`), plus a dummy
/// PHAR file so status sees the managed install. This is the
/// seed the production flow writes, minus the download and
/// the PHP resolution.
async fn seed_expose_def(client: &mut Client, config: &TempDirGuard, fake_php: &std::path::Path) {
    let expose_dir = config.path().join("expose");
    fs::create_dir_all(&expose_dir).unwrap();
    let phar = expose_dir.join("expose.phar");
    fs::write(&phar, b"fake phar").unwrap();
    client
        .ok(
            "services.create",
            json!({
                "name": "share-myapp-test",
                "command": fake_php.to_string_lossy(),
                "args": [phar.to_string_lossy(), "share", "http://myapp.test",
                         "--no-interaction", "--no-ansi"],
                "workdir": expose_dir.to_string_lossy(),
            }),
        )
        .await;
}

#[tokio::test]
async fn expose_start_stop_end_to_end_with_fake() {
    let config = TempDirGuard::new("herd-share-expose-e2e");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let stored = client.ok("share.set_token", json!({"token": "fake-token-123"})).await;
    assert_eq!(stored["stored"], true);
    assert_eq!(stored["token_set"], true);
    assert!(!stored.to_string().contains("fake-token-123"), "token must not be echoed");

    let argv_path = config.path().join("fake-argv.txt");
    let fake_php =
        write_fake_expose_php(&config.path().join("fake-php"), "calm-velvet-falcon", &argv_path);
    seed_expose_def(&mut client, &config, &fake_php).await;

    let started = client
        .ok(
            "share.start",
            json!({
                "site": "myapp.test",
                "provider": "expose",
                "server": "free",
                "subdomain": "calm-velvet-falcon",
                "basic_auth": "user:pass",
            }),
        )
        .await;
    assert_eq!(started["site"], "myapp.test");
    assert_eq!(started["provider"], "expose");
    assert_eq!(started["url"], "https://calm-velvet-falcon.sharedwithexpose.com");
    assert_eq!(started["dashboard"], "http://127.0.0.1:4040");

    // Idempotent start: the same URL and dashboard, no second
    // tunnel.
    let again = client.ok("share.start", json!({"site": "myapp.test", "provider": "expose"})).await;
    assert_eq!(again["url"], started["url"]);
    assert_eq!(again["dashboard"], "http://127.0.0.1:4040");

    // The fake recorded the exact argv the handler built, and
    // the token is not in it.
    let argv = fs::read_to_string(&argv_path).unwrap();
    assert!(argv.contains("expose.phar\n"), "{argv}");
    assert!(argv.contains("share\n"), "{argv}");
    assert!(argv.contains("http://myapp.test\n"), "{argv}");
    assert!(argv.contains("--subdomain=calm-velvet-falcon\n"), "{argv}");
    assert!(argv.contains("--server=free\n"), "{argv}");
    assert!(argv.contains("--basicAuth=user:pass\n"), "{argv}");
    assert!(argv.contains("--no-interaction\n"), "{argv}");
    assert!(!argv.contains("fake-token-123"), "token must not reach argv: {argv}");

    // The token lives in its 0600 file and in the generated
    // client config (also 0600), nowhere else.
    let token_path = config.path().join("expose-token");
    assert_eq!(fs::read_to_string(&token_path).unwrap(), "fake-token-123\n");
    assert_eq!(fs::metadata(&token_path).unwrap().permissions().mode() & 0o777, 0o600);
    let local_config = config.path().join("expose").join(".expose.php");
    let local_config_text = fs::read_to_string(&local_config).unwrap();
    assert!(local_config_text.contains("'auth_token' => 'fake-token-123'"), "{local_config_text}");
    assert_eq!(fs::metadata(&local_config).unwrap().permissions().mode() & 0o777, 0o600);

    let listed = client.ok("share.list", json!({})).await;
    let shares = listed["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["provider"], "expose");
    assert_eq!(shares[0]["url"], started["url"]);

    let fetched = client.ok("share.url", json!({"site": "myapp.test"})).await;
    assert_eq!(fetched["url"], started["url"]);

    // Status: the dummy PHAR is not the pinned one, so the
    // version is null; the token is reported as set.
    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["expose"]["installed"], true);
    assert!(status["expose"]["version"].is_null(), "dummy PHAR is not the pin: {status}");
    assert_eq!(status["expose"]["token_set"], true);

    // Stop removes the definition and the log; the token and
    // the PHAR stay for the next start.
    let stopped = client.ok("share.stop", json!({"site": "myapp.test"})).await;
    assert_eq!(stopped["sharing"], false);
    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"], json!([]));
    let services = client.ok("services.list", json!({})).await;
    let names: Vec<&str> = services["services"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(!names.contains(&"share-myapp-test"), "stop must remove the def: {names:?}");
    assert!(token_path.exists(), "stop must keep the token");
    assert!(config.path().join("expose").join("expose.phar").exists(), "stop must keep the PHAR");
}

#[tokio::test]
async fn expose_without_token_refuses_and_spawns_nothing() {
    let config = TempDirGuard::new("herd-share-expose-no-token");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    // No token stored: a clear error naming the fix, and no
    // definition is created (nothing spawns).
    let response =
        client.call("share.start", json!({"site": "myapp.test", "provider": "expose"})).await;
    let error = response.error.expect("expose without a token must fail");
    assert_ne!(error.code, -32602, "not a generic params error: {}", error.message);
    assert!(error.message.contains("herd share token"), "{}", error.message);
    let services = client.ok("services.list", json!({})).await;
    let names: Vec<&str> = services["services"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(!names.contains(&"share-myapp-test"), "nothing may spawn: {names:?}");

    // Same with a seeded definition: still refused, and the
    // tunnel does not run.
    let argv_path = config.path().join("fake-argv.txt");
    let fake_php =
        write_fake_expose_php(&config.path().join("fake-php"), "calm-velvet-falcon", &argv_path);
    seed_expose_def(&mut client, &config, &fake_php).await;
    let message = client
        .err_message("share.start", json!({"site": "myapp.test", "provider": "expose"}))
        .await;
    assert!(message.contains("herd share token"), "{message}");
    assert!(!argv_path.exists(), "the fake must not have run");
    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"], json!([]));
}

#[tokio::test]
async fn expose_param_validation_and_cross_provider_refusal() {
    let config = TempDirGuard::new("herd-share-expose-validate");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    // allowed_mail is cloudflared-only.
    let message = client
        .err_message(
            "share.start",
            json!({"site": "myapp.test", "provider": "expose", "allowed_mail": ["a@b.com"]}),
        )
        .await;
    assert!(message.contains("not supported by provider expose"), "{message}");

    // Bad labels and basic_auth shapes are caller errors,
    // before any token check or spawn.
    for params in [
        json!({"site": "myapp.test", "provider": "expose", "subdomain": "Bad_Label"}),
        json!({"site": "myapp.test", "provider": "expose", "subdomain": "-leading"}),
        json!({"site": "myapp.test", "provider": "expose", "server": "eu west"}),
        json!({"site": "myapp.test", "provider": "expose", "basic_auth": "nocolon"}),
        json!({"site": "myapp.test", "provider": "expose", "basic_auth": ":pass"}),
        json!({"site": "myapp.test", "provider": "expose", "basic_auth": "user:"}),
    ] {
        assert_eq!(client.err_code("share.start", params).await, -32602);
    }

    // An unknown provider names both supported providers.
    let message =
        client.err_message("share.start", json!({"site": "myapp.test", "provider": "ngrok"})).await;
    assert!(message.contains("cloudflared"), "{message}");
    assert!(message.contains("expose"), "{message}");

    // set_token refuses a non-string and a token with
    // whitespace or quotes.
    assert_eq!(client.err_code("share.set_token", json!({"token": 3})).await, -32602);
    assert_eq!(client.err_code("share.set_token", json!({})).await, -32602);
    assert_eq!(client.err_code("share.set_token", json!({"token": "has space"})).await, -32602);
    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["expose"]["token_set"], false);
}

#[tokio::test]
async fn set_token_store_clear_and_status() {
    let config = TempDirGuard::new("herd-share-set-token");
    let (mut client, _port) = start_daemon(config.path()).await;

    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["expose"]["token_set"], false);

    let stored = client.ok("share.set_token", json!({"token": "  fake-token-xyz  "})).await;
    assert_eq!(stored, json!({"stored": true, "token_set": true}));
    let token_path = config.path().join("expose-token");
    assert_eq!(fs::read_to_string(&token_path).unwrap(), "fake-token-xyz\n");
    assert_eq!(fs::metadata(&token_path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(config.path().join("expose").join(".expose.php").exists());
    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["expose"]["token_set"], true);

    // An empty token clears both files.
    let cleared = client.ok("share.set_token", json!({"token": ""})).await;
    assert_eq!(cleared, json!({"stored": false, "token_set": false}));
    assert!(!token_path.exists(), "clear must remove the token file");
    assert!(
        !config.path().join("expose").join(".expose.php").exists(),
        "clear must remove the generated client config"
    );
    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["expose"]["token_set"], false);

    // Clearing again is idempotent.
    let cleared = client.ok("share.set_token", json!({"token": ""})).await;
    assert_eq!(cleared, json!({"stored": false, "token_set": false}));
}

/// An expose tunnel restarted manually while the shares map
/// holds its record: the new client prints a new public URL
/// into the same log, and `share.url` must return the new
/// one (the PR #48 correction, per provider).
#[tokio::test]
async fn expose_manual_restart_url_correction() {
    let config = TempDirGuard::new("herd-share-expose-restart");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;
    client.ok("share.set_token", json!({"token": "fake-token-123"})).await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake_old =
        write_fake_expose_php(&config.path().join("fake-php"), "stale-velvet-falcon", &argv_path);
    seed_expose_def(&mut client, &config, &fake_old).await;
    let started =
        client.ok("share.start", json!({"site": "myapp.test", "provider": "expose"})).await;
    assert_eq!(started["url"], "https://stale-velvet-falcon.sharedwithexpose.com");

    // Restart outside share: swap the fake, start the service
    // directly. The map still holds the stale record.
    client.ok("services.stop", json!({"name": "share-myapp-test"})).await;
    write_fake_expose_php(&config.path().join("fake-php"), "fresh-velvet-falcon", &argv_path);
    client.ok("services.start", json!({"name": "share-myapp-test"})).await;
    let log_path = config.path().join("logs").join("share-myapp-test.log");
    let mut fresh = false;
    for _ in 0..250 {
        if fs::read_to_string(&log_path).is_ok_and(|log| log.contains("fresh-velvet-falcon")) {
            fresh = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(fresh, "new expose URL never reached {}", log_path.display());

    let fetched = client.ok("share.url", json!({"site": "myapp.test"})).await;
    assert_eq!(fetched["url"], "https://fresh-velvet-falcon.sharedwithexpose.com");
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
}

/// Real download install, env-gated like
/// `live_mailpit_download_install` in `mail_pr1.rs`: the first
/// `share.start` provisions the pinned 2026.12.0 asset from
/// GitHub (SHA-256 verified) and the binary reports that
/// version. In the sandbox the tunnel itself cannot come up
/// (the egress proxy blocks `api.trycloudflare.com` with 403),
/// so the start errors — but the download already happened and
/// `share.status` proves it. On a machine with real egress the
/// start succeeds instead; either way the status assertions
/// below hold. Run manually with
/// `HERD_LIVE_DOWNLOAD=1 cargo test -- --ignored`.
/// Holds `TEST_PATH_LOCK` for a whole test body (guard struct
/// field, so clippy's await_holding_lock stays quiet).
struct PathLockGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl PathLockGuard {
    fn new() -> Self {
        Self {
            _lock: herd_daemon::runtimes::TEST_PATH_LOCK
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        }
    }
}

/// Replaces the PATH dirs for one test, cleared on drop.
struct PathOverrideGuard {
    _lock: PathLockGuard,
}

impl PathOverrideGuard {
    fn new(dirs: Vec<std::path::PathBuf>) -> Self {
        let lock = PathLockGuard::new();
        herd_daemon::runtimes::set_test_path_override(Some(dirs));
        Self { _lock: lock }
    }
}

impl Drop for PathOverrideGuard {
    fn drop(&mut self) {
        herd_daemon::runtimes::set_test_path_override(None);
    }
}

/// A tunnel of the other provider already running (started
/// outside `share`): `share.start` for the default provider
/// recovers the running share with its own parser, instead of
/// mislabeling it cloudflared and erroring.
#[tokio::test]
async fn share_recovery_uses_the_running_tunnels_provider() {
    let config = TempDirGuard::new("herd-share-cross-provider-recovery");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;
    client.ok("share.set_token", json!({"token": "fake-token-123"})).await;

    let argv_path = config.path().join("fake-argv.txt");
    let fake_php =
        write_fake_expose_php(&config.path().join("fake-php"), "calm-velvet-falcon", &argv_path);
    seed_expose_def(&mut client, &config, &fake_php).await;
    client.ok("services.start", json!({"name": "share-myapp-test"})).await;
    let log_path = config.path().join("logs").join("share-myapp-test.log");
    for _ in 0..250 {
        if fs::read_to_string(&log_path).is_ok_and(|log| log.contains("sharedwithexpose")) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Default provider is cloudflared; the running tunnel is
    // expose, and recovery must say so.
    let recovered = client.ok("share.start", json!({"site": "myapp.test"})).await;
    assert_eq!(recovered["provider"], "expose");
    assert_eq!(recovered["url"], "https://calm-velvet-falcon.sharedwithexpose.com");
    assert_eq!(recovered["dashboard"], "http://127.0.0.1:4040");
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
}

/// A system `expose` binary needs no resolved PHP: with the
/// PATH dirs replaced by a fake bin holding only `expose` (no
/// PHP anywhere), a fresh expose start still works. The PHP
/// >= 8.2 gate applies to the managed PHAR only.
#[tokio::test]
async fn expose_system_binary_starts_without_php() {
    let config = TempDirGuard::new("herd-share-expose-system");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;
    client.ok("share.set_token", json!({"token": "fake-token-123"})).await;

    let fakebin = config.path().join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    let argv_path = config.path().join("fake-argv.txt");
    write_fake_expose_php(&fakebin.join("expose"), "quiet-marble-otter", &argv_path);
    let _path = PathOverrideGuard::new(vec![fakebin.clone()]);

    let started =
        client.ok("share.start", json!({"site": "myapp.test", "provider": "expose"})).await;
    assert_eq!(started["provider"], "expose");
    assert_eq!(started["url"], "https://quiet-marble-otter.sharedwithexpose.com");
    assert_eq!(started["dashboard"], "http://127.0.0.1:4040");
    // The system binary ran directly: no PHAR prefix arg.
    let argv = fs::read_to_string(&argv_path).unwrap();
    assert!(argv.starts_with("share\n"), "{argv}");
    assert!(!argv.contains("expose.phar"), "{argv}");
    client.ok("share.stop", json!({"site": "myapp.test"})).await;
}

#[tokio::test]
#[ignore]
async fn live_cloudflared_download_install() {
    if std::env::var("HERD_LIVE_DOWNLOAD").as_deref() != Ok("1") {
        return;
    }
    let config = TempDirGuard::new("herd-share-live-download");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let start = client.call("share.start", json!({"site": "myapp.test"})).await;
    match start.result {
        Some(result) => {
            // Real egress: the tunnel came up. Stop it again.
            assert!(
                result["url"].as_str().is_some_and(|url| url.ends_with(".trycloudflare.com")),
                "live tunnel URL: {result}"
            );
            let stopped = client.ok("share.stop", json!({"site": "myapp.test"})).await;
            assert_eq!(stopped["sharing"], false);
        }
        None => {
            // Sandbox: the tunnel cannot reach Cloudflare, but
            // the error must name the log, not the download.
            let error = start.error.expect("share.start must answer something");
            assert!(
                error.message.contains("share-myapp-test.log"),
                "the error must name the supervisor log: {}",
                error.message
            );
            assert!(
                !error.message.contains("SHA-256"),
                "download must not fail: {}",
                error.message
            );
        }
    }

    let status = client.ok("share.status", json!({})).await;
    assert_eq!(status["cloudflared"]["installed"], true, "the pinned binary must be in place");
    assert_eq!(status["cloudflared"]["version"], "2026.12.0");
    let binary = config.path().join("cloudflared").join("cloudflared");
    assert!(binary.is_file(), "binary must exist after provision");
}

/// Full live tunnel: start a real tunnel, fetch its public URL
/// from this machine, stop it. Needs real egress to Cloudflare
/// (fails in the sandbox by design — S3). Run explicitly with
/// `HERD_LIVE_SHARE=1 cargo test -- --ignored
/// live_cloudflared_tunnel_end_to_end`.
#[tokio::test]
#[ignore]
async fn live_cloudflared_tunnel_end_to_end() {
    if std::env::var("HERD_LIVE_SHARE").as_deref() != Ok("1") {
        return;
    }
    let config = TempDirGuard::new("herd-share-live-e2e");
    let (mut client, _port) = start_daemon(config.path()).await;
    known_myapp(&mut client, &config).await;

    let started = client.ok("share.start", json!({"site": "myapp.test"})).await;
    let url = started["url"].as_str().expect("share.start must return a URL").to_string();
    assert!(url.starts_with("https://"), "{url}");
    assert!(url.ends_with(".trycloudflare.com"), "{url}");

    // The URL must answer from this machine (any HTTP status:
    // 502 when nothing serves the site yet still proves the
    // tunnel is live and routing to this machine).
    let fetched = std::process::Command::new("curl")
        .args(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "30", &url])
        .output()
        .expect("cannot run curl");
    assert!(
        fetched.status.success(),
        "curl to the public URL failed: {}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    let code = String::from_utf8_lossy(&fetched.stdout).trim().to_string();
    assert!(
        code.chars().all(|c| c.is_ascii_digit()) && !code.is_empty(),
        "no HTTP status from the public URL: {code}"
    );

    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"].as_array().unwrap().len(), 1);
    let stopped = client.ok("share.stop", json!({"site": "myapp.test"})).await;
    assert_eq!(stopped["sharing"], false);
    let listed = client.ok("share.list", json!({})).await;
    assert_eq!(listed["shares"], json!([]));
}
