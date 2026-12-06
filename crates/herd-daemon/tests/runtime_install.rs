//! End-to-end tests for the runtime registry (`runtimes.list`
//! `source`/`defaults`, `runtimes.uninstall`, the `set_runtime`
//! rejection, PR-B `runtimes.use`/`which`, and finding #25
//! orphan recovery) against a real daemon served on a port 0
//! listener, with the state file pointed at a temp dir. Follows
//! the `g2_g3.rs` pattern: one test function runs the whole flow
//! sequentially.
//!
//! The registry rows are seeded directly through `StateStore`
//! (with a fake `node` binary in the install dir), so no test
//! here touches the network: the real download path is covered by
//! the `install.rs` unit tests (fixture bytes) and by the
//! env-gated `live_node_install_and_uninstall` test below, which
//! downloads a real Node archive from nodejs.org and only runs
//! when `HERD_LIVE_DOWNLOAD=1` is set.

#[cfg(unix)]
use herd_daemon::state::{RuntimeDefault, RuntimeInstall, RuntimePin, StateStore};
use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, sync::Arc};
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

/// A temp dir that is removed on drop. Same exclusive-name pattern
/// as `g2_g3.rs` (each integration test is its own crate, so the
/// guard is duplicated per file).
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

/// A fake install directory: a `bin/<runtime>` shell script that
/// prints the given version. No registry row: the directory an
/// interrupted install leaves behind.
#[cfg(unix)]
fn fake_install_dir(
    config_dir: &std::path::Path,
    runtime: &str,
    version: &str,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir.join("runtimes").join(runtime).join(version);
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join(runtime);
    let printed =
        if runtime == "node" { format!("v{version}") } else { format!("{runtime} {version}") };
    fs::write(&script, format!("#!/bin/sh\necho {printed}\n")).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// A fake installed runtime: a `bin/node` shell script that prints
/// the given version, plus the registry row pointing at it.
#[cfg(unix)]
fn seed_fake_install(config_dir: &std::path::Path, runtime: &str, version: &str, source: &str) {
    let dir = fake_install_dir(config_dir, runtime, version);
    let mut store = StateStore::load(config_dir).unwrap();
    store
        .apply(|s| {
            s.set_runtime_install(RuntimeInstall {
                runtime: runtime.to_string(),
                version: version.to_string(),
                path: dir.to_string_lossy().into_owned(),
                source: source.to_string(),
                installed_at: 1_700_000_000,
            })
        })
        .unwrap();
}

#[tokio::test]
async fn runtimes_list_reports_source_and_defaults() {
    let dir_guard = TempDirGuard::new("herd-runtime-list-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    #[cfg(unix)]
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;

    let listed = client.ok("runtimes.list", json!({})).await;
    // `defaults` is present (empty in PR-A; PR-B writes it).
    assert_eq!(listed["defaults"], json!({}));
    let runtimes = listed["runtimes"].as_array().unwrap();
    for runtime in runtimes {
        let source = runtime["source"].as_str().expect("every entry has a source");
        assert!(source == "herd" || source == "system", "unexpected source {source}");
    }
    #[cfg(unix)]
    {
        let node = runtimes.iter().find(|r| r["name"] == "node").expect("seeded node listed");
        assert_eq!(node["version"], "22.23.5");
        assert_eq!(node["source"], "herd");
    }
}

#[tokio::test]
async fn runtimes_install_rejects_unknown_and_out_of_catalog() {
    let dir_guard = TempDirGuard::new("herd-runtime-install-reject-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let (mut client, _port) = start_daemon(&config_dir).await;

    let message = client.err_message("runtimes.install", json!({"runtime": "zig"})).await;
    assert!(message.contains("unknown runtime"), "{message}");
    // Node 18 is EOL and outside the PR-A catalog: refused before
    // any network access, with the supported majors named.
    let message =
        client.err_message("runtimes.install", json!({"runtime": "node", "version": "18"})).await;
    assert!(message.contains("20, 22, 24"), "{message}");
    // PHP 8.6 is too new for the catalog.
    let message =
        client.err_message("runtimes.install", json!({"runtime": "php", "version": "8.6"})).await;
    assert!(message.contains("8.1"), "{message}");
}

#[tokio::test]
async fn runtimes_uninstall_flow_with_pin_guard() {
    let dir_guard = TempDirGuard::new("herd-runtime-uninstall-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let web = base.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();
    #[cfg(unix)]
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;

    // Unknown versions are a caller error, not a silent no-op.
    assert_eq!(
        client
            .err_code("runtimes.uninstall", json!({"runtime": "node", "version": "20.0.0"}))
            .await,
        -32602
    );
    // A missing `version` param is a caller error too.
    assert_eq!(client.err_code("runtimes.uninstall", json!({"runtime": "node"})).await, -32602);

    #[cfg(unix)]
    {
        // The seeded version pins: the daemon sees it through the
        // Herd-aware detection, so set_runtime accepts it.
        client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
        client
            .ok(
                "projects.set_runtime",
                json!({"path": web, "runtime": "node", "version": "22.23.5"}),
            )
            .await;
        // Uninstall refuses while the pin exists.
        let message = client
            .err_message("runtimes.uninstall", json!({"runtime": "node", "version": "22.23.5"}))
            .await;
        assert!(message.contains("pinned"), "{message}");
        client.ok("projects.clear_runtime", json!({"path": web})).await;
        // A minor prefix resolves when it names exactly one row.
        let removed =
            client.ok("runtimes.uninstall", json!({"runtime": "node", "version": "22"})).await;
        assert_eq!(removed["uninstalled"], true);
        assert_eq!(removed["version"], "22.23.5");
        assert_eq!(removed["files_kept"], false);
        // Files and row are both gone.
        assert!(!config_dir.join("runtimes").join("node").join("22.23.5").exists());
        let listed = client.ok("runtimes.list", json!({})).await;
        assert!(
            !listed["runtimes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["name"] == "node" && r["version"] == "22.23.5" && r["source"] == "herd"),
            "the Herd install must be gone (a system Node 22.23.5, if any, is a different row)"
        );
        // A second uninstall of the same version is an error again.
        assert_eq!(
            client
                .err_code("runtimes.uninstall", json!({"runtime": "node", "version": "22.23.5"}))
                .await,
            -32602
        );
    }
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_uninstall_prefix_ambiguity() {
    let dir_guard = TempDirGuard::new("herd-runtime-uninstall-ambig-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    seed_fake_install(&config_dir, "node", "22.22.0", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;

    // "22" names two installs: refused, with both named.
    let message =
        client.err_message("runtimes.uninstall", json!({"runtime": "node", "version": "22"})).await;
    assert!(message.contains("22.23.5") && message.contains("22.22.0"), "{message}");
    // A full version uninstalls exactly one.
    let removed =
        client.ok("runtimes.uninstall", json!({"runtime": "node", "version": "22.22.0"})).await;
    assert_eq!(removed["version"], "22.22.0");
}

#[tokio::test]
async fn set_runtime_rejects_uninstalled_version_naming_install() {
    let dir_guard = TempDirGuard::new("herd-runtime-set-runtime-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let web = base.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();
    let (mut client, _port) = start_daemon(&config_dir).await;

    client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    // Q4: the rejection names `runtimes.install`.
    // The version must not exist on any CI runner: `set_runtime`
    // accepts a pin when detection finds that version on PATH,
    // and windows-latest ships Node 22.23.5, so pinning 22.23.5
    // succeeds there instead of erroring.
    let message = client
        .err_message(
            "projects.set_runtime",
            json!({"path": web, "runtime": "node", "version": "99.99.99"}),
        )
        .await;
    assert!(message.contains("runtimes.install"), "{message}");
}

#[tokio::test]
async fn schema_v1_database_loads_through_the_daemon() {
    let dir_guard = TempDirGuard::new("herd-runtime-v1-db-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    // A version-1 database (the PR #30 schema), built by hand:
    // the daemon must start on it and migrate it to version 3
    // (via version 2, then version 3, in one load).
    let db_path = config_dir.join("state.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); \
             CREATE TABLE parked_paths(path TEXT PRIMARY KEY); \
             CREATE TABLE links(path TEXT PRIMARY KEY, domain TEXT NOT NULL UNIQUE); \
             CREATE TABLE services(name TEXT PRIMARY KEY, command TEXT NOT NULL, args TEXT NOT NULL, port INTEGER, workdir TEXT, kind TEXT); \
             CREATE TABLE runtime_pins(path TEXT PRIMARY KEY, runtime TEXT NOT NULL, version TEXT); \
             CREATE TABLE domains(domain TEXT PRIMARY KEY, cert_file TEXT NOT NULL, key_file TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, issuer TEXT NOT NULL); \
             INSERT INTO meta(key, value) VALUES ('schema_version', '1'); \
             INSERT INTO parked_paths(path) VALUES ('/srv/projects');",
        )
        .unwrap();
    }
    let (mut client, _port) = start_daemon(&config_dir).await;
    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.10");
    let listed = client.ok("runtimes.list", json!({})).await;
    assert!(listed["runtimes"].is_array());
    // The database on disk is version 3 now.
    let version: String = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(version, "3");
}

/// A real Node.js install from nodejs.org, end to end through the
/// RPC: download, SHA-256 verify, extract, probe, registry row,
/// pin, uninstall. Only runs when `HERD_LIVE_DOWNLOAD=1` is set,
/// so CI never downloads ~25 MB per run; run it in the sandbox
/// with the variable set before opening the PR.
#[tokio::test]
async fn live_node_install_and_uninstall() {
    if std::env::var("HERD_LIVE_DOWNLOAD").as_deref() != Ok("1") {
        eprintln!("skipping live Node download test (set HERD_LIVE_DOWNLOAD=1 to run it)");
        return;
    }
    let dir_guard = TempDirGuard::new("herd-runtime-live-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let web = base.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();
    let (mut client, _port) = start_daemon(&config_dir).await;

    let installed =
        client.ok("runtimes.install", json!({"runtime": "node", "version": "22"})).await;
    let version = installed["version"].as_str().unwrap().to_string();
    assert!(version.starts_with("22."), "installed {version}");
    assert_eq!(installed["installed"], true);
    let install_dir = std::path::PathBuf::from(installed["path"].as_str().unwrap());
    assert!(install_dir.join("bin").join("node").exists());
    // The installed version is listed as Herd-managed and pins.
    let listed = client.ok("runtimes.list", json!({})).await;
    let node = listed["runtimes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "node" && r["version"] == version)
        .expect("installed node listed");
    assert_eq!(node["source"], "herd");
    client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    client
        .ok("projects.set_runtime", json!({"path": web, "runtime": "node", "version": version}))
        .await;
    client.ok("projects.clear_runtime", json!({"path": web})).await;
    let removed =
        client.ok("runtimes.uninstall", json!({"runtime": "node", "version": version})).await;
    assert_eq!(removed["uninstalled"], true);
    assert!(!install_dir.exists());
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_uninstall_versionless_pin_blocks_only_the_last_version() {
    let dir_guard = TempDirGuard::new("herd-runtime-pin-none-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let web = base.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    seed_fake_install(&config_dir, "node", "22.22.0", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;

    client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    // Pin with no version: "whatever is installed".
    client.ok("projects.set_runtime", json!({"path": web, "runtime": "node"})).await;
    // Uninstalling one of two versions succeeds: the pin still resolves.
    let removed =
        client.ok("runtimes.uninstall", json!({"runtime": "node", "version": "22.22.0"})).await;
    assert_eq!(removed["uninstalled"], true);
    // Uninstalling the last one is refused while the pin exists.
    let message = client
        .err_message("runtimes.uninstall", json!({"runtime": "node", "version": "22.23.5"}))
        .await;
    assert!(message.contains("pinned"), "{message}");
    client.ok("projects.clear_runtime", json!({"path": web})).await;
    let removed =
        client.ok("runtimes.uninstall", json!({"runtime": "node", "version": "22.23.5"})).await;
    assert_eq!(removed["uninstalled"], true);
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_list_labels_bundled_npm_as_herd() {
    let dir_guard = TempDirGuard::new("herd-runtime-npm-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    // npm ships inside the Node archive: a bin/npm script with
    // its own version, no registry row of its own.
    use std::os::unix::fs::PermissionsExt;
    let npm = config_dir.join("runtimes").join("node").join("22.23.5").join("bin").join("npm");
    fs::write(&npm, "#!/bin/sh\necho 10.9.2\n").unwrap();
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    let (mut client, _port) = start_daemon(&config_dir).await;

    let listed = client.ok("runtimes.list", json!({})).await;
    let runtimes = listed["runtimes"].as_array().unwrap();
    let npm = runtimes.iter().find(|r| r["name"] == "npm").expect("bundled npm listed");
    assert_eq!(npm["version"], "10.9.2");
    assert_eq!(npm["source"], "herd");
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_list_hides_a_stale_system_manager_row() {
    let dir_guard = TempDirGuard::new("herd-runtime-stale-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    // A system-manager row for PHP 8.3.36 whose bin dir now
    // reports 8.3.37 (the package manager upgraded it in place):
    // the stale row must not be listed, the live version must.
    use std::os::unix::fs::PermissionsExt;
    let bin = config_dir.join("fake-bin");
    fs::create_dir_all(&bin).unwrap();
    let php = bin.join("php");
    fs::write(&php, "#!/bin/sh\necho \"PHP 8.3.37 (cli)\"\n").unwrap();
    fs::set_permissions(&php, fs::Permissions::from_mode(0o755)).unwrap();
    let mut store = StateStore::load(&config_dir).unwrap();
    store
        .apply(|s| {
            s.set_runtime_install(RuntimeInstall {
                runtime: "php".to_string(),
                version: "8.3.36".to_string(),
                path: bin.to_string_lossy().into_owned(),
                source: "system-manager".to_string(),
                installed_at: 1_700_000_000,
            })
        })
        .unwrap();
    let (mut client, _port) = start_daemon(&config_dir).await;

    let listed = client.ok("runtimes.list", json!({})).await;
    let runtimes = listed["runtimes"].as_array().unwrap();
    assert!(
        !runtimes.iter().any(|r| r["name"] == "php" && r["version"] == "8.3.36"),
        "stale row must not be listed: {runtimes:?}"
    );
    let live = runtimes
        .iter()
        .find(|r| r["name"] == "php" && r["version"] == "8.3.37")
        .expect("live php listed");
    assert_eq!(live["source"], "herd");
}

#[tokio::test]
#[cfg(unix)]
async fn set_runtime_and_uninstall_cannot_interleave() {
    // Ten fresh daemons, one race each: pin and uninstall run
    // concurrently on two clients, and exactly one must win.
    // Either way the invariant holds: never (pin exists AND
    // the install files are gone).
    for _ in 0..10 {
        let dir_guard = TempDirGuard::new("herd-runtime-race-test");
        let base = dir_guard.path().clone();
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("package.json"), "{}").unwrap();
        seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
        let (mut client_a, port) = start_daemon(&config_dir).await;
        let mut client_b = Client::connect(port).await;
        client_a.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;

        let pin = client_a.call(
            "projects.set_runtime",
            json!({"path": web, "runtime": "node", "version": "22.23.5"}),
        );
        let uninstall =
            client_b.call("runtimes.uninstall", json!({"runtime": "node", "version": "22.23.5"}));
        let (pin_result, uninstall_result) = tokio::join!(pin, uninstall);
        let pin_ok = pin_result.error.is_none();
        let uninstall_ok = uninstall_result.error.is_none();
        assert!(
            pin_ok ^ uninstall_ok,
            "exactly one must win: pin {pin_result:?}, uninstall {uninstall_result:?}"
        );
        let install_dir = config_dir.join("runtimes").join("node").join("22.23.5");
        let store = StateStore::load(&config_dir).unwrap();
        let pinned = store.state.runtime_pins.iter().any(|p| p.runtime == "node");
        assert!(!(pinned && !install_dir.exists()), "a pin survives a removed install");
    }
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_use_and_which_end_to_end() {
    let dir_guard = TempDirGuard::new("herd-runtime-use-which-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let web = base.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;

    // No pin, no default: the system version. The path need not
    // be a known project for the read-only `which`. No exact
    // version is asserted: the sandbox has Node v24.22.1 and
    // runners differ.
    let response = client.call("runtimes.which", json!({"path": web, "runtime": "node"})).await;
    match response.error {
        None => {
            let which = response.result.unwrap();
            assert_eq!(which["source"], "system");
            assert_eq!(which["via"], "system");
            assert!(!which["version"].as_str().unwrap().is_empty());
            // The binary must be a real PATH binary, outside the
            // seeded Herd install: Herd-first detection used to
            // return the Herd binary mislabelled as system.
            let binary = which["binary"].as_str().unwrap();
            assert!(
                !std::path::Path::new(binary).starts_with(config_dir.join("runtimes")),
                "the system case must return a PATH binary, not the seeded Herd install: {binary}"
            );
        }
        Some(error) => {
            // A runner with no Node at all: the error must name
            // the install command, not fail silently.
            assert!(error.message.contains("runtimes.install"), "{}", error.message);
        }
    }

    // `use node 22` stores "22" verbatim; the default shows in
    // `runtimes.list` and `which` resolves through it.
    let used = client.ok("runtimes.use", json!({"runtime": "node", "version": "22"})).await;
    assert_eq!(used["runtime"], "node");
    assert_eq!(used["version"], "22");
    let listed = client.ok("runtimes.list", json!({})).await;
    assert_eq!(listed["defaults"], json!({"node": "22"}));
    let which = client.ok("runtimes.which", json!({"path": web, "runtime": "node"})).await;
    assert_eq!(which["version"], "22.23.5");
    assert_eq!(which["source"], "herd");
    assert_eq!(which["via"], "default");
    assert_eq!(
        which["binary"],
        json!(config_dir.join("runtimes").join("node").join("22.23.5").join("bin").join("node"))
    );

    client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    // A versionless pin follows the default.
    client.ok("projects.set_runtime", json!({"path": web, "runtime": "node"})).await;
    let which = client.ok("runtimes.which", json!({"path": web, "runtime": "node"})).await;
    assert_eq!(which["via"], "default");
    assert_eq!(which["version"], "22.23.5");
    // A versioned pin wins over the default.
    client
        .ok("projects.set_runtime", json!({"path": web, "runtime": "node", "version": "22.23.5"}))
        .await;
    let which = client.ok("runtimes.which", json!({"path": web, "runtime": "node"})).await;
    assert_eq!(which["via"], "pin");
    assert_eq!(which["version"], "22.23.5");

    // Clearing the default drops the versionless pin back to
    // the system version (or the install error, on a runner
    // with no Node).
    client.ok("projects.set_runtime", json!({"path": web, "runtime": "node"})).await;
    let cleared = client.ok("runtimes.use", json!({"runtime": "node"})).await;
    assert_eq!(cleared["version"], Value::Null);
    let listed = client.ok("runtimes.list", json!({})).await;
    assert_eq!(listed["defaults"], json!({}));
    let response = client.call("runtimes.which", json!({"path": web, "runtime": "node"})).await;
    match response.error {
        None => assert_eq!(response.result.unwrap()["via"], "system"),
        Some(error) => assert!(error.message.contains("runtimes.install"), "{}", error.message),
    }
}

/// Round 1 PR #35: `runtimes.which` from a subdirectory of a
/// pinned project resolves the containing project's pin, not the
/// default or the system version.
#[tokio::test]
#[cfg(unix)]
async fn runtimes_which_from_a_subdirectory_uses_the_project_pin() {
    let dir_guard = TempDirGuard::new("herd-runtime-which-subdir-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let web = base.join("web");
    fs::create_dir_all(web.join("public")).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;
    client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    client
        .ok("projects.set_runtime", json!({"path": web, "runtime": "node", "version": "22.23.5"}))
        .await;
    let which =
        client.ok("runtimes.which", json!({"path": web.join("public"), "runtime": "node"})).await;
    assert_eq!(which["via"], "pin");
    assert_eq!(which["version"], "22.23.5");
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_use_rejects_uninstalled_and_ambiguous() {
    let dir_guard = TempDirGuard::new("herd-runtime-use-reject-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    seed_fake_install(&config_dir, "node", "22.22.0", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;

    // An uninstalled version names the install command.
    let message =
        client.err_message("runtimes.use", json!({"runtime": "node", "version": "99.99.99"})).await;
    assert!(message.contains("runtimes.install"), "{message}");
    // "22" names two installs: refused, with both named.
    let message =
        client.err_message("runtimes.use", json!({"runtime": "node", "version": "22"})).await;
    assert!(message.contains("22.23.5") && message.contains("22.22.0"), "{message}");
    // Clearing a default that does not exist is an error.
    assert_eq!(client.err_code("runtimes.use", json!({"runtime": "node"})).await, -32602);
    // Unknown runtimes are refused by both methods.
    assert_eq!(
        client.err_code("runtimes.use", json!({"runtime": "zig", "version": "1"})).await,
        -32602
    );
    assert_eq!(
        client.err_code("runtimes.which", json!({"path": "/tmp", "runtime": "zig"})).await,
        -32602
    );
    // A path that does not exist is a caller error.
    assert_eq!(
        client
            .err_code(
                "runtimes.which",
                json!({"path": config_dir.join("no-such-dir"), "runtime": "node"})
            )
            .await,
        -32602
    );
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_uninstall_protects_minor_default() {
    let dir_guard = TempDirGuard::new("herd-runtime-minor-default-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    let (mut client, _port) = start_daemon(&config_dir).await;

    // A minor default protects the unique patch it resolves to.
    client.ok("runtimes.use", json!({"runtime": "node", "version": "22"})).await;
    let message = client
        .err_message("runtimes.uninstall", json!({"runtime": "node", "version": "22.23.5"}))
        .await;
    assert!(message.contains("global default"), "{message}");
    let listed = client.ok("runtimes.list", json!({})).await;
    assert!(
        listed["runtimes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "node" && r["version"] == "22.23.5"),
        "the protected install must still be listed: {:?}",
        listed["runtimes"]
    );
}

#[tokio::test]
#[cfg(unix)]
async fn runtimes_uninstall_of_ambiguous_minor_default_is_the_repair() {
    let dir_guard = TempDirGuard::new("herd-runtime-ambiguous-default-test");
    let config_dir = dir_guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    seed_fake_install(&config_dir, "node", "22.23.5", "node-archive");
    seed_fake_install(&config_dir, "node", "22.22.0", "node-archive");
    // A minor default set when one patch existed, then a second
    // patch installed: the default is ambiguous. Set it directly
    // in the store (`runtimes.use` would refuse the ambiguous
    // minor); uninstalling one patch is the repair, so the guard
    // must not block it.
    {
        let mut store = StateStore::load(&config_dir).unwrap();
        store
            .apply(|s| {
                s.set_runtime_default(RuntimeDefault {
                    runtime: "node".to_string(),
                    version: "22".to_string(),
                })
            })
            .unwrap();
    }
    let (mut client, _port) = start_daemon(&config_dir).await;
    let uninstalled =
        client.ok("runtimes.uninstall", json!({"runtime": "node", "version": "22.23.5"})).await;
    assert_eq!(uninstalled["uninstalled"], true);
    // The default now resolves to the remaining patch.
    let web = dir_guard.path().join("web");
    fs::create_dir_all(&web).unwrap();
    let which = client.ok("runtimes.which", json!({"path": web, "runtime": "node"})).await;
    assert_eq!(which["version"], "22.22.0");
    assert_eq!(which["via"], "default");
}

#[tokio::test]
#[cfg(unix)]
async fn startup_reconciles_pending_installs() {
    use herd_daemon::install::{read_pending_install, write_pending_install};
    let dir_guard = TempDirGuard::new("herd-runtime-pending-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // Case 1: an orphaned directory with a matching marker is
    // adopted into the registry on startup.
    fake_install_dir(&config_dir, "node", "22.23.5");
    write_pending_install(&config_dir, "node", "22.23.5", "node-archive").unwrap();
    // Case 2: a marker with no directory is dropped.
    write_pending_install(&config_dir, "php", "8.3.37", "php-zip").unwrap();
    // Case 3: a marker whose directory reports the wrong version
    // is left alone, with no row written.
    let wrong_dir = fake_install_dir(&config_dir, "node", "22.22.0");
    fs::write(wrong_dir.join("bin").join("node"), "#!/bin/sh\necho v22.23.5\n").unwrap();
    write_pending_install(&config_dir, "node", "22.22.0", "node-archive").unwrap();

    // Starting the daemon runs the reconcile in `DaemonState::load`.
    let (mut client, _port) = start_daemon(&config_dir).await;
    let listed = client.ok("runtimes.list", json!({})).await;
    let runtimes = listed["runtimes"].as_array().unwrap();
    let adopted = runtimes
        .iter()
        .find(|r| r["name"] == "node" && r["version"] == "22.23.5")
        .expect("orphaned node 22.23.5 adopted");
    assert_eq!(adopted["source"], "herd");
    assert!(
        !runtimes.iter().any(|r| r["name"] == "node" && r["version"] == "22.22.0"),
        "the wrong-version directory must not be adopted: {runtimes:?}"
    );
    assert!(
        !runtimes.iter().any(|r| r["name"] == "php" && r["version"] == "8.3.37"),
        "a marker with no directory must not create a row: {runtimes:?}"
    );
    // The adopted and dropped markers are gone; the mismatched
    // one stays for the reinstall path to refuse clearly.
    assert!(read_pending_install(&config_dir, "node", "22.23.5").is_none());
    assert!(read_pending_install(&config_dir, "php", "8.3.37").is_none());
    assert!(read_pending_install(&config_dir, "node", "22.22.0").is_some());
}

/// A fake PHP zip install: `php` at the install root (the zip
/// layout), printing the given version. `fake_install_dir` puts
/// the binary under `bin/`, which is the Node archive layout,
/// not the PHP zip one.
#[cfg(unix)]
fn fake_php_zip_dir(config_dir: &std::path::Path, version: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir.join("runtimes").join("php").join(version);
    fs::create_dir_all(&dir).unwrap();
    let php = dir.join("php");
    fs::write(&php, format!("#!/bin/sh\necho \"PHP {version} (cli) (built: Dec  3 2026)\"\n"))
        .unwrap();
    fs::set_permissions(&php, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// Round 1 PR #35: a PHP orphan whose marker says the install
/// never finished must not get a registry row while
/// composer.phar is missing; the marker stays so the reinstall
/// path can adopt the directory and provision the phar.
#[tokio::test]
#[cfg(unix)]
async fn startup_reconcile_skips_php_without_composer_phar() {
    use herd_daemon::install::{composer_phar_path, read_pending_install, write_pending_install};
    let dir_guard = TempDirGuard::new("herd-runtime-php-phar-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    fake_php_zip_dir(&config_dir, "8.3.37");
    write_pending_install(&config_dir, "php", "8.3.37", "php-zip").unwrap();
    assert!(!composer_phar_path(&config_dir).exists());
    let (mut client, _port) = start_daemon(&config_dir).await;
    let listed = client.ok("runtimes.list", json!({})).await;
    let runtimes = listed["runtimes"].as_array().unwrap();
    assert!(
        !runtimes.iter().any(|r| r["name"] == "php" && r["version"] == "8.3.37"),
        "a PHP row without composer.phar must not be recorded: {runtimes:?}"
    );
    assert!(read_pending_install(&config_dir, "php", "8.3.37").is_some());
}

/// Same orphan with the phar present: adopted like any other
/// pending install (preservation test for the gate above).
#[tokio::test]
#[cfg(unix)]
async fn startup_reconcile_adopts_php_with_composer_phar() {
    use herd_daemon::install::{composer_phar_path, read_pending_install, write_pending_install};
    let dir_guard = TempDirGuard::new("herd-runtime-php-phar-ok-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    fake_php_zip_dir(&config_dir, "8.3.37");
    write_pending_install(&config_dir, "php", "8.3.37", "php-zip").unwrap();
    let phar = composer_phar_path(&config_dir);
    fs::create_dir_all(phar.parent().unwrap()).unwrap();
    fs::write(&phar, b"fake-phar").unwrap();
    let (mut client, _port) = start_daemon(&config_dir).await;
    let listed = client.ok("runtimes.list", json!({})).await;
    let runtimes = listed["runtimes"].as_array().unwrap();
    assert!(
        runtimes.iter().any(|r| r["name"] == "php" && r["version"] == "8.3.37"),
        "a PHP orphan with composer.phar must be adopted: {runtimes:?}"
    );
    assert!(read_pending_install(&config_dir, "php", "8.3.37").is_none());
}

/// A real composer.phar download from getcomposer.org, through
/// the same `ensure_composer_phar` the PHP install arms call:
/// fetch the publisher checksum, download the phar, verify, and
/// place it. Only runs when `HERD_LIVE_DOWNLOAD=1` is set, so CI
/// never touches the network for it; run it in the sandbox with
/// the variable set before opening the PR. A second call proves
/// idempotence (the matching file is kept, not re-downloaded).
#[test]
fn live_composer_phar_download_and_verify() {
    if std::env::var("HERD_LIVE_DOWNLOAD").as_deref() != Ok("1") {
        eprintln!("skipping live composer.phar test (set HERD_LIVE_DOWNLOAD=1 to run it)");
        return;
    }
    use herd_daemon::install::{
        HttpClient, InstallUrls, RustlsHttpClient, composer_phar_path, ensure_composer_phar,
        sha256_hex,
    };
    let dir_guard = TempDirGuard::new("herd-composer-live-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let urls = InstallUrls::default();
    let http = RustlsHttpClient::new();
    let placed = ensure_composer_phar(&config_dir, &urls, &http)
        .expect("live composer.phar download must succeed");
    assert_eq!(placed, composer_phar_path(&config_dir));
    let bytes = fs::read(&placed).unwrap();
    assert!(bytes.len() > 1_000_000, "composer.phar is ~3 MB, got {}", bytes.len());
    assert!(bytes.starts_with(b"#!/usr/bin/env php\n<?php"), "composer.phar must be a PHP archive");
    // The placed file verifies against the publisher checksum
    // fetched live, not just against itself.
    let expected = String::from_utf8(
        http.fetch_bytes(
            &urls.composer_phar_sha256,
            8 * 1024 * 1024,
            std::time::Duration::from_secs(30),
        )
        .unwrap(),
    )
    .unwrap();
    let expected = expected.split_whitespace().next().unwrap();
    assert_eq!(sha256_hex(&bytes), expected);
    // Idempotent: the second call keeps the file (same mtime).
    let before = fs::metadata(&placed).unwrap().modified().unwrap();
    let placed_again = ensure_composer_phar(&config_dir, &urls, &http).unwrap();
    assert_eq!(placed_again, placed);
    assert_eq!(fs::metadata(&placed).unwrap().modified().unwrap(), before);
}

/// A fake installed PHP: a `<dir>/php` Python script (the
/// `php-zip` layout: the binary sits directly in the install
/// dir, `binary_path_for_install`) that answers `--version` with
/// the given version and mimics `php -S` by binding the
/// requested loopback address. No-lookup server (PR #35 round 6:
/// plain `http.server.HTTPServer` stalls on macOS CI).
#[cfg(unix)]
fn seed_fake_php_install(config_dir: &std::path::Path, version: &str) {
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir.join("runtimes").join("php").join(version);
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("php");
    let content = format!(
        r#"#!/usr/bin/env python3
import http.server
import socketserver
import sys

if "--version" in sys.argv:
    print("PHP {version} (cli) (built: Dec  3 2026 00:00:00) (NTS)")
    sys.exit(0)

addr = sys.argv[sys.argv.index("-S") + 1]
host, port = addr.rsplit(":", 1)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"fake-php-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class NoLookupHTTPServer(http.server.HTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


NoLookupHTTPServer((host, int(port)), Handler).serve_forever()
"#
    );
    fs::write(&script, content).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let mut store = StateStore::load(config_dir).unwrap();
    store
        .apply(|s| {
            s.set_runtime_install(RuntimeInstall {
                runtime: "php".to_string(),
                version: version.to_string(),
                path: dir.to_string_lossy().into_owned(),
                source: "php-zip".to_string(),
                installed_at: 1_700_000_000,
            })
        })
        .unwrap();
}

/// PR #36 G4a: `runtimes.which` and `projects.serve` agree on
/// the pin for a nested known project without its own pin (the
/// default, not the parent's pin), for a subdirectory (the
/// parent's pin), and for a nested project with its own pin.
#[tokio::test]
#[cfg(unix)]
async fn serve_and_which_agree_on_nearest_project_pin() {
    let dir_guard = TempDirGuard::new("herd-serve-which-pin-test");
    let base = dir_guard.path().clone();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    seed_fake_php_install(&config_dir, "8.3.12");
    seed_fake_php_install(&config_dir, "8.4.0");
    seed_fake_php_install(&config_dir, "8.5.0");

    let parent = base.join("parent");
    fs::create_dir_all(parent.join("public")).unwrap();
    fs::write(parent.join("composer.json"), "{}").unwrap();
    fs::write(parent.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
    let nested = parent.join("nested");
    fs::create_dir_all(nested.join("public")).unwrap();
    fs::write(nested.join("composer.json"), "{}").unwrap();
    fs::write(nested.join("public").join("index.php"), "<?php echo 'hi';").unwrap();

    // The parent pin is written as a row, not through
    // `projects.set_runtime`: that method validates the version
    // against detection, which keeps only the newest binary per
    // runtime name, so a pin to an older version is rejected once
    // a newer one is installed (pre-existing PR-B behavior, not
    // PR #36 scope). The row itself is legitimate state, and
    // this test's subject is `which`/`serve` agreement, not
    // `set_runtime` validation. The nested pin below goes
    // through the API (8.5.0 is the newest detected version, so
    // validation accepts it).
    let mut store = StateStore::load(&config_dir).unwrap();
    store
        .apply(|s| {
            s.set_runtime_pin(RuntimePin {
                path: parent.to_string_lossy().into_owned(),
                runtime: "php".to_string(),
                version: Some("8.3.12".to_string()),
            })
        })
        .unwrap();
    drop(store);

    let (mut client, _port) = start_daemon(&config_dir).await;

    // Global default 8.4.0.
    client.ok("runtimes.use", json!({"runtime": "php", "version": "8.4"})).await;

    client.ok("projects.link", json!({"path": parent, "domain": "parent"})).await;
    client.ok("projects.link", json!({"path": nested, "domain": "nested"})).await;

    // Nested without its own pin: the default, not the parent pin.
    let which = client.ok("runtimes.which", json!({"path": nested, "runtime": "php"})).await;
    assert_eq!(which["via"], "default");
    assert_eq!(which["version"], "8.4.0");
    let served = client.ok("projects.serve", json!({"path": nested})).await;
    assert_eq!(served["version"], "8.4.0");
    client.ok("projects.unserve", json!({"path": nested})).await;

    // A subdirectory of the parent inherits the parent pin.
    let which =
        client.ok("runtimes.which", json!({"path": parent.join("public"), "runtime": "php"})).await;
    assert_eq!(which["via"], "pin");
    assert_eq!(which["version"], "8.3.12");
    let served = client.ok("projects.serve", json!({"path": parent})).await;
    assert_eq!(served["version"], "8.3.12");
    client.ok("projects.unserve", json!({"path": parent})).await;

    // A nested project with its own pin uses its own pin.
    client
        .ok("projects.set_runtime", json!({"path": nested, "runtime": "php", "version": "8.5.0"}))
        .await;
    let which = client.ok("runtimes.which", json!({"path": nested, "runtime": "php"})).await;
    assert_eq!(which["via"], "pin");
    assert_eq!(which["version"], "8.5.0");
    let served = client.ok("projects.serve", json!({"path": nested})).await;
    assert_eq!(served["version"], "8.5.0");
    client.ok("projects.unserve", json!({"path": nested})).await;
}
