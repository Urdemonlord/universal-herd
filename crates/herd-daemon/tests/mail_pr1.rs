//! End-to-end tests for Mail (v0.4.0, `mail.*`) against a real
//! daemon served on a port 0 listener, with the state file
//! pointed at a temp dir. Follows the `db_v1.rs` pattern: a
//! `Client` speaking JSON-RPC over TCP, one test function per
//! flow.
//!
//! No test here touches the network, except the env-gated live
//! download test (`HERD_LIVE_DOWNLOAD=1`, also `#[ignore]`).
//! The "installed" state for the offline tests is seeded with
//! `services.create` (a `mailpit` service definition pointing
//! at a fake binary), which exercises exactly the guard the
//! handlers check — the definition in the `services` table —
//! without downloading anything. The real Mailpit binary flow
//! (start + SMTP + list/get/delete/delete_all + stop) is the
//! `#[ignore]` test below, run explicitly against the spike
//! binary.
//!
//! Unix only: the fake binaries are shell scripts / system
//! binaries, and the live test drives SMTP with python3.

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

/// A fake Laravel project: an `artisan` file makes it look
/// Laravel, `composer.json` is the scan marker that makes the
/// daemon know it at all, and the `.env` carries APP_NAME.
/// `park` registers the parent, so `mail.wire_env` knows the
/// project.
fn make_laravel_project(root: &std::path::Path, name: &str, env_text: &str) -> std::path::PathBuf {
    let project = root.join(name);
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("artisan"), "<?php // fake artisan\n").unwrap();
    fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    fs::write(project.join(".env"), env_text).unwrap();
    project
}

#[tokio::test]
async fn mail_status_uninstalled_and_config_shape() {
    let config = TempDirGuard::new("herd-mail-status");
    let (mut client, _port) = start_daemon(config.path()).await;

    let status = client.ok("mail.status", json!({})).await;
    assert_eq!(status["installed"], false);
    assert_eq!(status["running"], false);
    assert_eq!(status["smtp_port"], 2525);
    assert_eq!(status["ui_port"], 8025);
    assert!(status["messages"].is_null(), "no messages count when not running");

    let config_result = client.ok("mail.config", json!({})).await;
    assert_eq!(config_result["host"], "127.0.0.1");
    assert_eq!(config_result["smtp_port"], 2525);
    assert_eq!(config_result["ui_port"], 8025);
    assert_eq!(
        config_result["env"],
        json!([
            "MAIL_MAILER=smtp",
            "MAIL_HOST=127.0.0.1",
            "MAIL_PORT=2525",
            "MAIL_USERNAME=<app-name>",
            "MAIL_PASSWORD=",
        ]),
        "MAIL_USERNAME is a placeholder, not a value"
    );

    // Nothing installed: every lifecycle/API method is a caller
    // error, not a crash.
    assert_eq!(client.err_code("mail.start", json!({})).await, -32602);
    assert_eq!(client.err_code("mail.uninstall", json!({})).await, -32602);
    assert_eq!(client.err_code("mail.list", json!({})).await, -32602);
    assert_eq!(client.err_code("mail.delete_all", json!({})).await, -32602);
    let message = client.err_message("mail.start", json!({})).await;
    assert!(message.contains("not installed"), "{message}");
    let message = client.err_message("mail.list", json!({})).await;
    assert!(message.contains("not running"), "{message}");

    // A well-formed id still reports "not running" first; a
    // malformed id is refused before any service check.
    assert_eq!(client.err_code("mail.get", json!({"id": "2WTeTcyREREzitblpSxviL"})).await, -32602);
    let message = client.err_message("mail.get", json!({"id": "../etc/passwd"})).await;
    assert!(message.contains("message id"), "{message}");
    assert_eq!(client.err_code("mail.delete", json!({"id": "a b"})).await, -32602);
}

#[tokio::test]
async fn mail_install_double_refused_when_definition_exists() {
    let config = TempDirGuard::new("herd-mail-double");
    let (mut client, _port) = start_daemon(config.path()).await;

    // Seed "installed" without a download: a `mailpit`
    // definition in the services table is what the install
    // guard checks. The binary is a file in the test temp
    // dir, not a system binary: /bin/true does not exist on
    // every platform (macOS CI), and the point here is only
    // that uninstall never deletes a binary the daemon did
    // not download.
    let fake = config.path().join("fake-true");
    fs::write(&fake, b"#!/bin/sh\nexit 0\n").unwrap();
    client
        .ok(
            "services.create",
            json!({"name": "mailpit", "command": fake.to_string_lossy(), "port": 8025}),
        )
        .await;
    assert_eq!(client.err_code("mail.install", json!({})).await, -32602);
    let message = client.err_message("mail.install", json!({})).await;
    assert!(message.contains("already installed"), "{message}");

    // Uninstall removes the definition but never a binary the
    // daemon did not download: the fake binary must survive.
    let removed = client.ok("mail.uninstall", json!({})).await;
    assert_eq!(removed["removed"], true);
    assert!(fake.exists(), "uninstall must not delete a binary the daemon did not download");
    let status = client.ok("mail.status", json!({})).await;
    assert_eq!(status["installed"], false);
    assert_eq!(client.err_code("mail.uninstall", json!({})).await, -32602);
}

#[tokio::test]
async fn mail_start_failure_keeps_the_install() {
    let config = TempDirGuard::new("herd-mail-start-fail");
    let (mut client, _port) = start_daemon(config.path()).await;

    // /bin/false exits at once: the supervisor reports the
    // immediate exit. A failed start must NOT destroy the
    // install: a port conflict or a slow readiness is
    // transient, and uninstalling would force a re-download
    // to retry. The install stays so the operator fixes the
    // cause and runs `mail.start` again.
    client
        .ok("services.create", json!({"name": "mailpit", "command": "/bin/false", "port": 8025}))
        .await;
    let response = client.call("mail.start", json!({})).await;
    let error = response.error.expect("mail.start must fail here");
    assert_ne!(error.code, -32602, "a failed start is a server error, not a caller error");
    assert!(
        error.message.contains("mailpit.log"),
        "the error must name the supervisor log: {}",
        error.message
    );
    let status = client.ok("mail.status", json!({})).await;
    assert_eq!(status["installed"], true, "a failed start keeps the definition");
    assert_eq!(status["running"], false);
    // A retry fails the same way, not with "not installed".
    let message = client.err_message("mail.start", json!({})).await;
    assert!(!message.contains("not installed"), "{message}");
}

#[tokio::test]
async fn mail_wire_env_end_to_end() {
    let config = TempDirGuard::new("herd-mail-wire");
    let (mut client, _port) = start_daemon(config.path()).await;

    let sites = config.path().join("sites");
    fs::create_dir_all(&sites).unwrap();
    client.ok("projects.park", json!({"path": sites.to_string_lossy()})).await;

    let project = make_laravel_project(
        &sites,
        "myapp",
        "APP_NAME=laravel-app\nAPP_ENV=local\nDB_HOST=oldhost\n",
    );
    let env_path = project.join(".env");

    // First wire: all five keys, backup taken once.
    let wired = client.ok("mail.wire_env", json!({"path": project.to_string_lossy()})).await;
    // The daemon returns the canonical path (fs::canonicalize
    // in canonical_dir): on macOS /var is a symlink to
    // /private/var, so the spelling differs from the input.
    // Compare canonical forms, like the daemon does.
    assert_eq!(wired["path"], fs::canonicalize(&project).unwrap().to_string_lossy().as_ref());
    assert_eq!(
        wired["keys"],
        json!(["MAIL_MAILER", "MAIL_HOST", "MAIL_PORT", "MAIL_USERNAME", "MAIL_PASSWORD"])
    );
    // Like `db.wire_env`, the result names the config:clear
    // the operator still owes.
    assert!(
        wired["note"].as_str().unwrap().contains("config:clear"),
        "wire result must name config:clear: {wired}"
    );
    let backup = wired["backup"].as_str().expect("first wire takes a backup");
    assert!(backup.ends_with(".env.universal-herd.bak"), "{backup}");
    assert_eq!(
        fs::read_to_string(backup).unwrap(),
        "APP_NAME=laravel-app\nAPP_ENV=local\nDB_HOST=oldhost\n",
        "the backup holds the pre-wire .env"
    );
    let after = fs::read_to_string(&env_path).unwrap();
    assert!(after.contains("MAIL_MAILER=smtp\n"), "{after}");
    assert!(after.contains("MAIL_HOST=127.0.0.1\n"), "{after}");
    assert!(after.contains("MAIL_PORT=2525\n"), "{after}");
    assert!(after.contains("MAIL_USERNAME=laravel-app\n"), "{after}");
    assert!(after.contains("MAIL_PASSWORD=\n"), "{after}");
    assert!(after.contains("DB_HOST=oldhost\n"), "unrelated keys are untouched: {after}");

    // Second wire: values already correct, nothing changes,
    // no new backup.
    let rewired = client.ok("mail.wire_env", json!({"path": project.to_string_lossy()})).await;
    assert_eq!(rewired["keys"], json!([]));
    assert!(rewired["backup"].is_null());

    // Explicit username beats APP_NAME.
    let other = make_laravel_project(&sites, "otherapp", "APP_NAME=other-app\n");
    let wired = client
        .ok("mail.wire_env", json!({"path": other.to_string_lossy(), "username": "custom-app"}))
        .await;
    assert!(wired["keys"].as_array().unwrap().contains(&json!("MAIL_USERNAME")));
    assert!(fs::read_to_string(other.join(".env")).unwrap().contains("MAIL_USERNAME=custom-app\n"));

    // No APP_NAME and no explicit username: caller error naming it.
    let nameless = make_laravel_project(&sites, "nameless", "APP_ENV=local\n");
    let message =
        client.err_message("mail.wire_env", json!({"path": nameless.to_string_lossy()})).await;
    assert!(message.contains("APP_NAME"), "{message}");
    // The explicit username rescues it.
    client
        .ok("mail.wire_env", json!({"path": nameless.to_string_lossy(), "username": "plain-app"}))
        .await;

    // A duplicate target key refuses the wire.
    let dup =
        make_laravel_project(&sites, "dupapp", "APP_NAME=dup-app\nMAIL_HOST=one\nMAIL_HOST=two\n");
    assert_eq!(
        client.err_code("mail.wire_env", json!({"path": dup.to_string_lossy()})).await,
        -32602
    );
    let message = client.err_message("mail.wire_env", json!({"path": dup.to_string_lossy()})).await;
    assert!(message.contains("appears 2 times"), "{message}");

    // A missing .env refuses the wire (never created).
    let noenv = sites.join("noenv");
    fs::create_dir_all(&noenv).unwrap();
    fs::write(noenv.join("artisan"), "<?php\n").unwrap();
    fs::write(noenv.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    assert_eq!(
        client.err_code("mail.wire_env", json!({"path": noenv.to_string_lossy()})).await,
        -32602
    );
    assert!(!noenv.join(".env").exists(), "a refused wire must not create a .env");

    // An unknown project refuses the wire.
    let elsewhere = TempDirGuard::new("herd-mail-wire-elsewhere");
    let unknown = make_laravel_project(elsewhere.path(), "ghost", "APP_NAME=ghost\n");
    assert_eq!(
        client.err_code("mail.wire_env", json!({"path": unknown.to_string_lossy()})).await,
        -32602
    );

    // A known project that is not Laravel refuses the wire.
    // It needs a non-Laravel composer.json so the daemon knows
    // it (a project with no marker at all would fail as
    // "not known" instead, which is a different check).
    let plain = sites.join("plain");
    fs::create_dir_all(&plain).unwrap();
    fs::write(plain.join(".env"), "APP_NAME=plain\n").unwrap();
    fs::write(plain.join("index.php"), "<?php echo 1;\n").unwrap();
    fs::write(plain.join("composer.json"), r#"{"require": {"php": "^8.2"}}"#).unwrap();
    let message =
        client.err_message("mail.wire_env", json!({"path": plain.to_string_lossy()})).await;
    assert!(message.contains("does not look like Laravel"), "{message}");

    // Wiring needs no installed mailpit: the .env values are
    // pure config. The status still says not installed.
    let status = client.ok("mail.status", json!({})).await;
    assert_eq!(status["installed"], false);
}

/// Real download install, env-gated like `live_mysql_install_and_uninstall`
/// in `db_v1.rs`: downloads the pinned v1.33.1 tarball from
/// GitHub, verifies the SHA-256, registers the definition, then
/// uninstalls it again. Run manually with
/// `HERD_LIVE_DOWNLOAD=1 cargo test -- --ignored`.
#[tokio::test]
#[ignore]
async fn live_mailpit_download_install() {
    if std::env::var("HERD_LIVE_DOWNLOAD").as_deref() != Ok("1") {
        return;
    }
    let config = TempDirGuard::new("herd-mail-live-download");
    let (mut client, _port) = start_daemon(config.path()).await;

    let installed = client.ok("mail.install", json!({})).await;
    assert_eq!(installed["version"], "1.33.1");
    assert_eq!(installed["source"], "downloaded");
    let path = installed["path"].as_str().unwrap().to_string();
    assert!(path.starts_with(config.path().to_str().unwrap()), "{path}");
    assert!(std::path::Path::new(&path).is_file(), "binary must exist after install");
    assert_eq!(client.err_code("mail.install", json!({})).await, -32602);

    let removed = client.ok("mail.uninstall", json!({"delete_data": true})).await;
    assert_eq!(removed["removed"], true);
    assert!(!std::path::Path::new(&path).exists(), "uninstall removes the downloaded binary");
    assert!(!config.path().join("mailpit").exists(), "delete_data removes the mailpit dir");
}

/// Full flow against the real Mailpit binary: start, SMTP send,
/// list/get/delete/delete_all/status, stop, uninstall. The binary
/// comes from `HERD_MAILPIT_BIN` or the spike binary
/// (`v0.4.0-spikes/mailpit-bin/mailpit`). `#[ignore]`: CI has no
/// binary and must not download one per run. Run explicitly with
/// `cargo test -- --ignored live_mailpit_end_to_end`.
#[tokio::test]
#[ignore]
async fn live_mailpit_end_to_end() {
    let binary = std::env::var("HERD_MAILPIT_BIN").unwrap_or_else(|_| {
        let home = std::env::var("HOME").expect("HOME must be set for the live mail test");
        format!("{home}/workspace/universal-herd/v0.4.0-spikes/mailpit-bin/mailpit")
    });
    assert!(
        std::path::Path::new(&binary).is_file(),
        "live mail test needs a Mailpit binary at {binary} (set HERD_MAILPIT_BIN)"
    );
    let config = TempDirGuard::new("herd-mail-live-e2e");
    let (mut client, _port) = start_daemon(config.path()).await;

    // The flow returns Err instead of panicking, so the
    // cleanup below always runs: a leaked Mailpit would hold
    // ports 2525/8025 for the next run.
    let flow = live_mailpit_flow(&mut client, &config, &binary).await;
    let _ = client.call("mail.stop", json!({})).await;
    let _ = client.call("mail.uninstall", json!({"delete_data": true})).await;
    flow.expect("live mailpit flow failed");
}

/// One check in the live flow: `Err(message)` on failure so the
/// caller can clean up before failing the test.
fn check(condition: bool, message: &str) -> Result<(), String> {
    if condition { Ok(()) } else { Err(message.to_string()) }
}

async fn live_mailpit_flow(
    client: &mut Client,
    config: &TempDirGuard,
    binary: &str,
) -> Result<(), String> {
    // Seed "installed" by copying the spike binary into the
    // config dir and registering the exact definition
    // `mail.install` would write (this is the seed the task
    // specifies; the download path itself is covered by
    // `live_mailpit_download_install`).
    let mail_dir = config.path().join("mailpit");
    fs::create_dir_all(&mail_dir).map_err(|e| e.to_string())?;
    let installed_binary = mail_dir.join("mailpit");
    fs::copy(binary, &installed_binary).map_err(|e| e.to_string())?;
    fs::set_permissions(&installed_binary, fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let created = client
        .ok(
            "services.create",
            json!({
                "name": "mailpit",
                "command": installed_binary.to_string_lossy(),
                "args": ["--smtp", "127.0.0.1:2525", "--listen", "127.0.0.1:8025",
                         "--database", mail_dir.join("mailpit.db").to_string_lossy(),
                         "--max", "500", "--smtp-auth-accept-any",
                         "--smtp-auth-allow-insecure", "--tags-username"],
                "port": 8025,
                "workdir": mail_dir.to_string_lossy(),
            }),
        )
        .await;
    check(created["name"] == "mailpit", "services.create did not register mailpit")?;

    let started = client.ok("mail.start", json!({})).await;
    check(started["running"] == true, "mail.start did not report running")?;
    // Idempotent start.
    let again = client.ok("mail.start", json!({})).await;
    check(again["running"] == true, "second mail.start did not report running")?;

    let status = client.ok("mail.status", json!({})).await;
    check(status["installed"] == true, "mail.status did not report installed")?;
    check(status["running"] == true, "mail.status did not report running")?;
    check(status["messages"] == 0, &format!("fresh inbox is not empty: {}", status["messages"]))?;

    // Three raw SMTP sends (python smtplib, like the S2 spike):
    // two from laravel-app (one with an attachment), one from
    // other-app. No Rust SMTP client is written for the test.
    let script = config.path().join("smtp_send.py");
    fs::write(
        &script,
        r#"import smtplib, base64
from email.message import EmailMessage
def send(user, subject, with_attach):
    m = EmailMessage()
    m['From'] = 'noreply@laravel-app.test'
    m['To'] = 'arya@example.test'
    m['Subject'] = subject
    m.set_content('Halo, ini isi pesan test Mail PR.')
    if with_attach:
        m.add_attachment(b'isi lampiran test', maintype='text', subtype='plain', filename='lampiran.txt')
    with smtplib.SMTP('127.0.0.1', 2525, timeout=10) as s:
        s.ehlo()
        code, _ = s.docmd('AUTH', 'PLAIN ' + base64.b64encode(f'\0{user}\0'.encode()).decode())
        assert code == 235, f'AUTH failed for {user}: {code}'
        s.send_message(m)
send('laravel-app', 'Mail PR plain test', False)
send('laravel-app', 'Mail PR attach test', True)
send('other-app', 'Mail PR other user', False)
print('all sends ok')
"#,
    )
    .map_err(|e| e.to_string())?;
    let sent = std::process::Command::new("python3")
        .arg(&script)
        .output()
        .map_err(|e| format!("cannot run python3: {e}"))?;
    check(
        sent.status.success(),
        &format!("smtp sends failed: {}", String::from_utf8_lossy(&sent.stderr)),
    )?;

    let listed = client.ok("mail.list", json!({})).await;
    check(listed["total"] == 3, &format!("mail.list total is not 3: {listed}"))?;
    let messages = listed["messages"].as_array().ok_or("mail.list has no messages array")?;
    check(messages.len() == 3, &format!("mail.list returned {} messages", messages.len()))?;
    let first_id = messages[0]["ID"].as_str().ok_or("first message has no ID")?.to_string();
    let first_subject = messages[0]["Subject"].as_str().unwrap_or("");
    check(
        messages.iter().any(|m| m["Username"] == "laravel-app"),
        "no message carries Username laravel-app",
    )?;
    check(messages.iter().any(|m| m["Attachments"] == 1), "no message carries Attachments 1")?;

    // Tag search: 2 of the 3 match tag:laravel-app.
    let searched = client.ok("mail.list", json!({"query": "tag:laravel-app"})).await;
    check(searched["total"] == 2, &format!("tag search total is not 2: {searched}"))?;

    // Limit clamps and paging still go through.
    let paged = client.ok("mail.list", json!({"limit": 1})).await;
    check(paged["total"] == 3, &format!("paged list total is not 3: {paged}"))?;
    check(
        paged["messages"].as_array().map(|m| m.len()) == Some(1),
        "paged list did not return 1 message",
    )?;

    // Get the full message, then delete it by id.
    let got = client.ok("mail.get", json!({"id": first_id})).await;
    check(got["Subject"] == first_subject, "mail.get returned a different subject")?;
    check(
        got["Text"].as_str().is_some_and(|t| t.contains("isi pesan test Mail PR")),
        "mail.get has no Text body",
    )?;
    let deleted = client.ok("mail.delete", json!({"id": first_id})).await;
    check(deleted["deleted"] == true, "mail.delete did not report deleted")?;
    let listed = client.ok("mail.list", json!({})).await;
    check(listed["total"] == 2, &format!("total after delete is not 2: {listed}"))?;
    let code = client.err_code("mail.get", json!({"id": first_id})).await;
    check(code == -32602, "getting a deleted message is not -32602")?;
    let code = client.err_code("mail.get", json!({"id": "AAAAAAAAAAAAAAAAAAAAAA"})).await;
    check(code == -32602, "getting an unknown message is not -32602")?;

    // Delete-all counts from the pre-delete total.
    let cleared = client.ok("mail.delete_all", json!({})).await;
    check(cleared["deleted"] == 2, &format!("mail.delete_all did not delete 2: {cleared}"))?;
    let status = client.ok("mail.status", json!({})).await;
    check(status["messages"] == 0, "inbox is not empty after delete_all")?;

    // Idempotent stop, then uninstall with data.
    let stopped = client.ok("mail.stop", json!({})).await;
    check(stopped["running"] == false, "mail.stop did not report stopped")?;
    let stopped = client.ok("mail.stop", json!({})).await;
    check(stopped["running"] == false, "second mail.stop did not report stopped")?;
    let removed = client.ok("mail.uninstall", json!({"delete_data": true})).await;
    check(removed["removed"] == true, "mail.uninstall did not report removed")?;
    check(!installed_binary.exists(), "uninstall left the downloaded binary behind")?;
    check(!mail_dir.exists(), "uninstall with delete_data left the mailpit dir behind")?;
    let code = client.err_code("mail.uninstall", json!({})).await;
    check(code == -32602, "second uninstall is not -32602")?;
    Ok(())
}
