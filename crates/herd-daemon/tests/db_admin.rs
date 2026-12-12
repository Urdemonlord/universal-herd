//! End-to-end tests for DB admin UI (protocol 1.20,
//! `db.admin_*`) against a real daemon on a port 0
//! listener with a temp config dir. Follows the
//! `search_storage.rs` pattern.
//!
//! No test touches the network. The Adminer file is seeded
//! and its hash pinned through the test hook, so install
//! takes the managed branch. PHP, MySQL, and PostgreSQL
//! are fake binaries: fake PHP serves HTTP on 8081, fake
//! database clients record the SQL they receive on stdin,
//! which proves the `herd_admin` creation SQL carries the
//! generated password while argv, logs, and `state.db`
//! never do.
//!
//! Unix only: the fake binaries are shell scripts.

#![cfg(unix)]

use herd_daemon::state::{DbService, ServiceDef, StateStore};
use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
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
            token: Some("test-token".into()),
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
}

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

async fn start_daemon(config_dir: &std::path::Path) -> Client {
    let state = DaemonState::load(config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    Client::connect(port).await
}

fn write_executable(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Fake `php`: `--version` like PHP 8.3.12, `-m` lists the
/// database extensions, `-S 127.0.0.1:8081` serves HTTP.
fn fake_php(dir: &std::path::Path) {
    write_executable(
        &dir.join("php"),
        r#"#!/usr/bin/python3
import http.server, sys
if "--version" in sys.argv:
    print("PHP 8.3.12 (cli) (built: Dec  3 2026 00:00:00) (NTS)")
    sys.exit(0)
if "-m" in sys.argv:
    print("[PHP Modules]")
    print("Core")
    print("mysqli")
    print("pgsql")
    sys.exit(0)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html>Adminer login</html>"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", 8081), H).serve_forever()
"#,
    );
}

/// Fake database server binary: sleeps, so the supervisor
/// reports it running.
fn fake_db_server(path: &std::path::Path) {
    write_executable(path, "#!/bin/sh\nexec sleep 3600\n");
}

/// Fake database client: records argv and stdin to files
/// next to itself, exits 0. The SQL must arrive on stdin.
fn fake_db_client(path: &std::path::Path, record_prefix: &str) {
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{record_prefix}-argv.txt\"\ncat > \"{record_prefix}-stdin.txt\"\n"
    );
    write_executable(path, &script);
}

async fn http_get(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).await.unwrap();
    body
}

/// Holds TEST_PATH_LOCK, the fake php PATH prepend, and the
/// Adminer hash pin for the whole test body.
struct Guard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl Guard {
    fn new(php_dir: std::path::PathBuf, adminer_sha256: &str) -> Self {
        let lock = herd_daemon::runtimes::TEST_PATH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        herd_daemon::runtimes::set_test_path_prepend(vec![php_dir]);
        herd_daemon::db_admin::set_test_adminer_sha256(adminer_sha256);
        Self { _lock: lock }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        herd_daemon::runtimes::clear_test_path_prepend();
        herd_daemon::db_admin::clear_test_adminer_sha256();
    }
}

#[tokio::test]
async fn db_admin_lifecycle_with_fake_binaries() {
    let config = TempDirGuard::new("herd-db-admin");
    let tools = TempDirGuard::new("herd-db-admin-tools");

    // Fake PHP on PATH, fake Adminer file seeded, hash pinned.
    let php_dir = tools.path().join("php-bin");
    fake_php(&php_dir);
    let adminer_content = "<?php // fake adminer\n";
    let adminer_sha = "532c71a7a1e46ae3e311f9f4e623965ace9770fff152d99ed6cc348d96ff698a";
    let _guard = Guard::new(php_dir, adminer_sha);
    fs::create_dir_all(config.path().join("adminer")).unwrap();
    fs::write(config.path().join("adminer").join("index.php"), adminer_content).unwrap();

    // Fake MySQL and PostgreSQL: bin dirs with server and
    // client shims, seeded as installed services. The
    // binary_dir is the tools dir itself; db_tools_dir for
    // archive sources appends bin/, so seed accordingly.
    let mysql_bin = tools.path().join("mysql").join("bin");
    let postgres_bin = tools.path().join("postgres").join("bin");
    fake_db_server(&mysql_bin.join("mysqld"));
    fake_db_client(&mysql_bin.join("mysql"), &tools.path().join("mysql-client").to_string_lossy());
    fake_db_server(&postgres_bin.join("postgres"));
    fake_db_client(
        &postgres_bin.join("psql"),
        &tools.path().join("postgres-client").to_string_lossy(),
    );
    {
        let mut store = StateStore::load(config.path()).unwrap();
        store
            .apply(|s| {
                s.set_db_service(DbService {
                    name: "mysql".into(),
                    db_type: "mysql".into(),
                    version: "8.0.46".into(),
                    binary_dir: tools.path().join("mysql").to_string_lossy().into_owned(),
                    data_dir: tools.path().join("mysql-data").to_string_lossy().into_owned(),
                    port: 3306,
                    source: "mysql-archive".into(),
                    autostart: false,
                    installed_at: 1,
                })?;
                s.set_db_service(DbService {
                    name: "postgres".into(),
                    db_type: "postgres".into(),
                    version: "17.12".into(),
                    binary_dir: tools.path().join("postgres").to_string_lossy().into_owned(),
                    data_dir: tools.path().join("postgres-data").to_string_lossy().into_owned(),
                    port: 5432,
                    source: "postgres-archive".into(),
                    autostart: false,
                    installed_at: 1,
                })?;
                s.add_service(ServiceDef {
                    name: "mysql".into(),
                    command: mysql_bin.join("mysqld").to_string_lossy().into_owned(),
                    args: vec![],
                    port: Some(3306),
                    workdir: None,
                    kind: Some("mysql".into()),
                    env: vec![],
                })?;
                s.add_service(ServiceDef {
                    name: "postgres".into(),
                    command: postgres_bin.join("postgres").to_string_lossy().into_owned(),
                    args: vec![],
                    port: Some(5432),
                    workdir: None,
                    kind: Some("postgres".into()),
                    env: vec![],
                })
            })
            .unwrap();
    }

    let mut client = start_daemon(config.path()).await;

    // Uninstalled state and caller errors.
    let status = client.ok("db.admin_status", json!({})).await;
    assert_eq!(status["installed"], false);
    assert_eq!(status["running"], false);
    assert_eq!(status["port"], 8081);
    assert_eq!(status["user"], "herd_admin");
    assert_eq!(status["databases"].as_array().unwrap().len(), 2);
    assert_eq!(client.err_code("db.admin_start", json!({})).await, -32602);
    assert_eq!(client.err_code("db.admin_uninstall", json!({})).await, -32602);

    // Start the databases, then install takes the managed
    // branch and creates the login user in both.
    client.ok("services.start", json!({"name": "mysql"})).await;
    client.ok("services.start", json!({"name": "postgres"})).await;
    let installed = client.ok("db.admin_install", json!({})).await;
    assert_eq!(installed["source"], "managed");
    assert_eq!(installed["version"], "6.3.2");
    assert_eq!(installed["php_extensions"]["mysqli"], true);
    assert_eq!(installed["php_extensions"]["pgsql"], true);
    assert_eq!(installed["user_errors"].as_array().unwrap().len(), 0, "{installed}");
    assert_eq!(client.err_code("db.admin_install", json!({})).await, -32602);

    let config_result = client.ok("db.admin_config", json!({})).await;
    let password = config_result["password"].as_str().unwrap().to_string();
    assert_eq!(password.len(), 48);
    assert_eq!(config_result["user"], "herd_admin");

    // The creation SQL reached both clients on stdin, with
    // the password. Argv never carries it.
    let mysql_sql = fs::read_to_string(tools.path().join("mysql-client-stdin.txt")).unwrap();
    assert!(
        mysql_sql.contains("CREATE USER IF NOT EXISTS 'herd_admin'@'127.0.0.1'"),
        "{mysql_sql}"
    );
    assert!(mysql_sql.contains(&password), "password in stdin SQL");
    let postgres_sql = fs::read_to_string(tools.path().join("postgres-client-stdin.txt")).unwrap();
    assert!(postgres_sql.contains("CREATE ROLE herd_admin LOGIN SUPERUSER"), "{postgres_sql}");
    assert!(postgres_sql.contains(&password), "password in stdin SQL");
    for record in ["mysql-client-argv.txt", "postgres-client-argv.txt"] {
        let argv = fs::read_to_string(tools.path().join(record)).unwrap();
        assert!(!argv.contains(&password), "password leaked into {record} argv");
    }

    // Status: both databases ready, login URLs prefilled,
    // password absent.
    let status = client.ok("db.admin_status", json!({})).await;
    assert_eq!(status["installed"], true);
    for row in status["databases"].as_array().unwrap() {
        assert_eq!(row["running"], true, "{row}");
        assert_eq!(row["user_ready"], true, "{row}");
        let url = row["login_url"].as_str().unwrap();
        assert!(url.contains("username=herd_admin"), "{url}");
        assert!(!url.contains(&password), "password in login URL");
    }

    // Start serves the login page on 8081.
    let started = client.ok("db.admin_start", json!({})).await;
    assert_eq!(started["running"], true);
    assert!(http_get(8081, "/").await.contains("Adminer login"));
    assert_eq!(client.ok("db.admin_status", json!({})).await["running"], true);

    // Password never lands in state.db or supervisor logs.
    let state_db = fs::read(config.path().join("state.db")).unwrap();
    assert!(
        !String::from_utf8_lossy(&state_db).contains(&password),
        "password leaked into state.db"
    );
    let log =
        fs::read_to_string(config.path().join("logs").join("db-admin.log")).unwrap_or_default();
    assert!(!log.contains(&password), "password leaked into db-admin.log");
    let mode =
        fs::metadata(config.path().join("db-admin-password")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Stop, uninstall without delete_data: password kept,
    // Adminer file removed.
    assert_eq!(client.ok("db.admin_stop", json!({})).await["running"], false);
    assert_eq!(client.ok("db.admin_uninstall", json!({})).await["removed"], true);
    assert!(config.path().join("db-admin-password").exists(), "password kept");
    assert!(!config.path().join("adminer").join("index.php").exists(), "file removed");
    assert_eq!(client.ok("db.admin_status", json!({})).await["installed"], false);

    // Reinstall keeps the same password. Delete-data
    // uninstall removes password and dir.
    fs::write(config.path().join("adminer").join("index.php"), adminer_content).unwrap();
    client.ok("db.admin_install", json!({})).await;
    let config_result = client.ok("db.admin_config", json!({})).await;
    assert_eq!(config_result["password"], password, "password survives reinstall");
    client.ok("db.admin_uninstall", json!({"delete_data": true})).await;
    assert!(!config.path().join("db-admin-password").exists(), "password removed");
    assert!(!config.path().join("adminer").exists(), "adminer dir removed");

    client.ok("services.stop", json!({"name": "mysql"})).await;
    client.ok("services.stop", json!({"name": "postgres"})).await;
}
