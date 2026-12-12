//! End-to-end tests for managed search and storage
//! (protocol 1.19, `search.*` and `storage.*`) against a
//! real daemon on a port 0 listener with a temp config dir.
//! Follows the `mail_pr1.rs` pattern.
//!
//! No test touches the network. The managed binary path is
//! seeded with a fake Python HTTP server, so install takes
//! the managed branch. The fake answers the health endpoint
//! and echoes whether the secret env reached it, which
//! proves start-time secret injection without the secret
//! ever landing in `state.db`.
//!
//! Unix only: the fake binaries are shell scripts.

#![cfg(unix)]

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

/// Fake service binary: `--version` answers, otherwise it
/// serves HTTP on the fixed port and reports whether the
/// secret env var named by FAKE_SECRET_ENV reached it.
fn fake_binary(dir: &std::path::Path, name: &str, version_line: &str, port: u16, secret_env: &str) {
    fs::create_dir_all(dir).unwrap();
    let script = format!(
        r#"#!/usr/bin/python3
import http.server, os, sys
if "--version" in sys.argv:
    print("{version_line}")
    sys.exit(0)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("secret=" + ("yes" if os.environ.get("{secret_env}") else "no")).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", {port}), H).serve_forever()
"#
    );
    let path = dir.join(name);
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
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

fn make_laravel_project(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    let project = root.join(name);
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("artisan"), "<?php // fake artisan\n").unwrap();
    fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    fs::write(project.join(".env"), "APP_NAME=shop\nDB_HOST=127.0.0.1\n").unwrap();
    project
}

#[tokio::test]
async fn search_and_storage_lifecycle_with_fake_binaries() {
    let config = TempDirGuard::new("herd-search-storage");
    let mut client = start_daemon(config.path()).await;

    // Uninstalled state and caller errors.
    let status = client.ok("search.status", json!({})).await;
    assert_eq!(status["installed"], false);
    assert_eq!(status["running"], false);
    assert_eq!(status["port"], 7700);
    let status = client.ok("storage.status", json!({})).await;
    assert_eq!(status["installed"], false);
    assert_eq!(status["api_port"], 9000);
    assert_eq!(status["console_port"], 9001);
    assert_eq!(client.err_code("search.start", json!({})).await, -32602);
    assert_eq!(client.err_code("storage.start", json!({})).await, -32602);
    assert_eq!(client.err_code("search.uninstall", json!({})).await, -32602);
    assert_eq!(client.err_code("storage.uninstall", json!({})).await, -32602);

    // Seed managed binaries, then install takes the managed
    // branch and registers the definitions.
    fake_binary(
        &config.path().join("meilisearch"),
        "meilisearch",
        "meilisearch 1.60.1",
        7700,
        "MEILI_MASTER_KEY",
    );
    fake_binary(
        &config.path().join("minio"),
        "silo",
        "silo version RELEASE.2026-12-07T07-00-00Z (commit-id=fake)",
        9000,
        "MINIO_ROOT_PASSWORD",
    );
    let installed = client.ok("search.install", json!({})).await;
    assert_eq!(installed["source"], "managed");
    assert_eq!(installed["version"], "1.60.1");
    let installed = client.ok("storage.install", json!({})).await;
    assert_eq!(installed["source"], "managed");
    assert_eq!(client.err_code("search.install", json!({})).await, -32602);
    assert_eq!(client.err_code("storage.install", json!({})).await, -32602);

    // Start both. Health probes pass and the secret env
    // reached each child.
    assert_eq!(client.ok("search.start", json!({})).await["running"], true);
    assert!(http_get(7700, "/health").await.contains("secret=yes"));
    assert_eq!(client.ok("storage.start", json!({})).await["running"], true);
    assert!(http_get(9000, "/minio/health/live").await.contains("secret=yes"));
    assert_eq!(client.ok("search.status", json!({})).await["running"], true);
    assert_eq!(client.ok("storage.status", json!({})).await["running"], true);

    // Secrets never land in state.db or the supervisor logs.
    let search_config = client.ok("search.config", json!({})).await;
    let master_key = search_config["env"][1]
        .as_str()
        .unwrap()
        .strip_prefix("MEILISEARCH_KEY=")
        .unwrap()
        .to_string();
    assert_eq!(master_key.len(), 64);
    let storage_config = client.ok("storage.config", json!({})).await;
    let root_password = storage_config["env"][1]
        .as_str()
        .unwrap()
        .strip_prefix("AWS_SECRET_ACCESS_KEY=")
        .unwrap()
        .to_string();
    let state_db = fs::read(config.path().join("state.db")).unwrap();
    let state_text = String::from_utf8_lossy(&state_db);
    assert!(!state_text.contains(&master_key), "master key leaked into state.db");
    assert!(!state_text.contains(&root_password), "root password leaked into state.db");
    for log in ["meilisearch.log", "minio.log"] {
        let text = fs::read_to_string(config.path().join("logs").join(log)).unwrap_or_default();
        assert!(!text.contains(&master_key), "master key leaked into {log}");
        assert!(!text.contains(&root_password), "root password leaked into {log}");
    }

    // Wire both into a known Laravel project. Backup once:
    // the second wire keeps the first backup.
    let projects_root = TempDirGuard::new("herd-search-storage-projects");
    let project = make_laravel_project(projects_root.path(), "shop");
    client.ok("projects.park", json!({"path": projects_root.path().to_string_lossy()})).await;
    let wired = client.ok("search.wire_env", json!({"path": project.to_string_lossy()})).await;
    assert_eq!(wired["keys"], json!(["MEILISEARCH_HOST", "MEILISEARCH_KEY"]));
    let backup = wired["backup"].as_str().unwrap().to_string();
    let wired = client.ok("storage.wire_env", json!({"path": project.to_string_lossy()})).await;
    assert_eq!(
        wired["keys"],
        json!([
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_DEFAULT_REGION",
            "AWS_BUCKET",
            "AWS_ENDPOINT",
            "AWS_USE_PATH_STYLE_ENDPOINT"
        ])
    );
    let env_text = fs::read_to_string(project.join(".env")).unwrap();
    assert!(env_text.contains("MEILISEARCH_HOST=http://127.0.0.1:7700"), "{env_text}");
    assert!(env_text.contains(&format!("MEILISEARCH_KEY={master_key}")), "{env_text}");
    assert!(env_text.contains("AWS_ENDPOINT=http://127.0.0.1:9000"), "{env_text}");
    assert!(env_text.contains("AWS_USE_PATH_STYLE_ENDPOINT=true"), "{env_text}");
    assert!(env_text.contains("DB_HOST=127.0.0.1"), "unrelated keys stay: {env_text}");
    let backup_text = fs::read_to_string(&backup).unwrap();
    assert!(!backup_text.contains("MEILISEARCH_KEY"), "backup holds the original .env");

    // Unknown project is refused before any write.
    let stray = TempDirGuard::new("herd-search-storage-stray");
    let stray_project = make_laravel_project(stray.path(), "stray");
    assert_eq!(
        client.err_code("search.wire_env", json!({"path": stray_project.to_string_lossy()})).await,
        -32602
    );

    // Stop, uninstall without delete_data: data and secrets
    // survive, definitions and managed binaries go away.
    assert_eq!(client.ok("search.stop", json!({})).await["running"], false);
    assert_eq!(client.ok("storage.stop", json!({})).await["running"], false);
    fs::write(config.path().join("meilisearch").join("marker"), "index").unwrap();
    fs::create_dir_all(config.path().join("minio").join("data")).unwrap();
    fs::write(config.path().join("minio").join("data").join("marker"), "object").unwrap();
    assert_eq!(client.ok("search.uninstall", json!({})).await["removed"], true);
    assert_eq!(client.ok("storage.uninstall", json!({})).await["removed"], true);
    assert!(config.path().join("meilisearch").join("marker").exists(), "search data kept");
    assert!(config.path().join("meilisearch").join("master-key").exists(), "key kept");
    assert!(config.path().join("minio").join("data").join("marker").exists(), "storage data kept");
    assert!(config.path().join("minio").join("credentials").exists(), "credentials kept");
    assert!(!config.path().join("meilisearch").join("meilisearch").exists(), "binary removed");
    assert!(!config.path().join("minio").join("silo").exists(), "binary removed");
    assert_eq!(client.ok("search.status", json!({})).await["installed"], false);
    assert_eq!(client.ok("storage.status", json!({})).await["installed"], false);

    // Reinstall keeps the same secrets, so wired projects
    // stay valid. Then uninstall with delete_data removes all.
    fake_binary(
        &config.path().join("meilisearch"),
        "meilisearch",
        "meilisearch 1.60.1",
        7700,
        "MEILI_MASTER_KEY",
    );
    client.ok("search.install", json!({})).await;
    let search_config = client.ok("search.config", json!({})).await;
    assert_eq!(
        search_config["env"][1].as_str().unwrap(),
        format!("MEILISEARCH_KEY={master_key}"),
        "master key survives reinstall"
    );
    client.ok("search.uninstall", json!({"delete_data": true})).await;
    assert!(!config.path().join("meilisearch").exists(), "delete_data removes the dir");
}
