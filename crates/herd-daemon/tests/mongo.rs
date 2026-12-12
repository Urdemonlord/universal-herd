//! End-to-end tests for managed MongoDB (protocol 1.22,
//! `mongo.*`) against a real daemon on a port 0 listener
//! with a temp config dir. Follows the `search_storage.rs`
//! pattern.
//!
//! No test touches the network. The managed binary path is
//! seeded with a fake Python TCP server, so install takes
//! the managed branch. The fake records its argv and drops
//! a marker in the dbpath, which proves the loopback bind,
//! the WiredTiger cache cap, and data surviving uninstall.
//!
//! Unix only: the fake binary is a shell script.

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

/// Fake mongod: `--version` answers like the real binary,
/// otherwise it records argv next to the dbpath, drops a
/// data marker inside the dbpath, and accepts TCP
/// connections on 27017 until killed.
fn fake_mongod(dir: &std::path::Path) {
    fs::create_dir_all(dir).unwrap();
    let script = r#"#!/usr/bin/python3
import os, socket, sys
if "--version" in sys.argv:
    print("db version v8.3.18")
    print("Build Info: {}")
    sys.exit(0)
args = sys.argv[1:]
dbpath = args[args.index("--dbpath") + 1]
os.makedirs(dbpath, exist_ok=True)
with open(os.path.join(dbpath, "marker"), "w") as f:
    f.write("data")
with open(os.path.join(os.path.dirname(dbpath), "argv.txt"), "w") as f:
    f.write("\n".join(args))
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 27017))
srv.listen(5)
while True:
    conn, _ = srv.accept()
    conn.close()
"#;
    let path = dir.join("mongod");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn make_laravel_project(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    let project = root.join(name);
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("artisan"), "<?php // fake artisan\n").unwrap();
    fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    fs::write(project.join(".env"), "APP_NAME=shop\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\n")
        .unwrap();
    project
}

#[tokio::test]
async fn mongo_lifecycle_with_fake_binary() {
    let config = TempDirGuard::new("herd-mongo");
    let mut client = start_daemon(config.path()).await;

    // Uninstalled state and caller errors.
    let status = client.ok("mongo.status", json!({})).await;
    assert_eq!(status["installed"], false);
    assert_eq!(status["running"], false);
    assert_eq!(status["port"], 27017);
    assert_eq!(status["uri"], "mongodb://127.0.0.1:27017/herd");
    assert_eq!(status["version"], "8.3.18");
    assert!(status["install_hint"].as_str().unwrap().contains("laravel/mongodb"));
    assert_eq!(client.err_code("mongo.start", json!({})).await, -32602);
    assert_eq!(client.err_code("mongo.uninstall", json!({})).await, -32602);

    // Config is static and carries no secret.
    let config_result = client.ok("mongo.config", json!({})).await;
    assert_eq!(config_result["env"], json!(["MONGODB_URI=mongodb://127.0.0.1:27017/herd"]));
    assert!(config_result["install_hint"].as_str().unwrap().contains("DB_CONNECTION"));

    // Seed the managed binary, then install takes the
    // managed branch and registers the definition.
    fake_mongod(&config.path().join("mongodb"));
    let installed = client.ok("mongo.install", json!({})).await;
    assert_eq!(installed["source"], "managed");
    assert_eq!(installed["version"], "8.3.18");
    assert_eq!(installed["port"], 27017);
    assert_eq!(client.err_code("mongo.install", json!({})).await, -32602);

    // Start is idempotent, readiness is a real TCP accept,
    // and argv proves loopback, no auth, and the cache cap.
    assert_eq!(client.ok("mongo.start", json!({})).await["running"], true);
    TcpStream::connect(("127.0.0.1", 27017)).await.unwrap();
    assert_eq!(client.ok("mongo.start", json!({})).await["running"], true);
    assert_eq!(client.ok("mongo.status", json!({})).await["running"], true);
    let argv = fs::read_to_string(config.path().join("mongodb").join("argv.txt")).unwrap();
    assert!(argv.contains("--bind_ip\n127.0.0.1"), "{argv}");
    assert!(argv.contains("--port\n27017"), "{argv}");
    assert!(argv.contains("--wiredTigerCacheSizeGB\n0.25"), "{argv}");
    assert!(!argv.contains("--auth"), "no auth: {argv}");

    // Wire into a known Laravel project. Only MONGODB_URI
    // is written; DB_CONNECTION stays mysql. Backup once:
    // the second wire keeps the first backup.
    let projects_root = TempDirGuard::new("herd-mongo-projects");
    let project = make_laravel_project(projects_root.path(), "shop");
    client.ok("projects.park", json!({"path": projects_root.path().to_string_lossy()})).await;
    let wired = client.ok("mongo.wire_env", json!({"path": project.to_string_lossy()})).await;
    assert_eq!(wired["keys"], json!(["MONGODB_URI"]));
    assert!(wired["hint"].as_str().unwrap().contains("laravel/mongodb"));
    let backup = wired["backup"].as_str().unwrap().to_string();
    let wired = client.ok("mongo.wire_env", json!({"path": project.to_string_lossy()})).await;
    assert!(
        wired["backup"].is_null() || wired["backup"].as_str() == Some(backup.as_str()),
        "second wire takes no new backup: {wired}"
    );
    let env_text = fs::read_to_string(project.join(".env")).unwrap();
    assert!(env_text.contains("MONGODB_URI=mongodb://127.0.0.1:27017/herd"), "{env_text}");
    assert!(env_text.contains("DB_CONNECTION=mysql"), "DB_CONNECTION untouched: {env_text}");
    assert!(!env_text.contains("DB_CONNECTION=mongodb"), "{env_text}");
    assert!(env_text.contains("DB_HOST=127.0.0.1"), "unrelated keys stay: {env_text}");
    let backup_text = fs::read_to_string(&backup).unwrap();
    assert!(!backup_text.contains("MONGODB_URI"), "backup holds the original .env");
    assert!(backup_text.contains("DB_CONNECTION=mysql"), "{backup_text}");

    // Unknown project is refused before any write.
    let stray = TempDirGuard::new("herd-mongo-stray");
    let stray_project = make_laravel_project(stray.path(), "stray");
    assert_eq!(
        client.err_code("mongo.wire_env", json!({"path": stray_project.to_string_lossy()})).await,
        -32602
    );
    let stray_env = fs::read_to_string(stray_project.join(".env")).unwrap();
    assert!(!stray_env.contains("MONGODB_URI"), "refused wire wrote nothing: {stray_env}");

    // Stop is idempotent. Uninstall without delete_data
    // keeps the data marker, removes binary and definition.
    assert_eq!(client.ok("mongo.stop", json!({})).await["running"], false);
    assert_eq!(client.ok("mongo.stop", json!({})).await["running"], false);
    assert_eq!(client.ok("mongo.uninstall", json!({})).await["removed"], true);
    assert!(
        config.path().join("mongodb").join("data").join("marker").exists(),
        "data kept without delete_data"
    );
    assert!(!config.path().join("mongodb").join("mongod").exists(), "binary removed");
    assert_eq!(client.ok("mongo.status", json!({})).await["installed"], false);

    // Reinstall against the kept data, then uninstall with
    // delete_data removes the whole directory.
    fake_mongod(&config.path().join("mongodb"));
    client.ok("mongo.install", json!({})).await;
    assert_eq!(client.ok("mongo.start", json!({})).await["running"], true);
    assert_eq!(client.ok("mongo.stop", json!({})).await["running"], false);
    client.ok("mongo.uninstall", json!({"delete_data": true})).await;
    assert!(!config.path().join("mongodb").exists(), "delete_data removes the dir");
}
