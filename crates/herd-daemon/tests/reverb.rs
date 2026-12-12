//! End-to-end tests for per-project Reverb (protocol
//! 1.21, `reverb.*`) against a real daemon on a port 0
//! listener with a temp config dir. Follows the
//! `db_admin.rs` fake-php pattern.
//!
//! The fake `php` answers `--version` and serves HTTP for
//! `artisan reverb:start --port=<port>`, so start,
//! readiness, port shifting, and stop run for real. No
//! test touches the network beyond loopback. Real Reverb
//! needs the package inside a Laravel project and is not
//! exercised here.
//!
//! Unix only: the fake php is a shell script.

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

    async fn err(&mut self, method: &str, params: Value) -> (i32, String) {
        let response = self.call(method, params).await;
        let error = response.error.expect("expected an error");
        (error.code, error.message)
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

/// Fake `php`: `--version` like PHP 8.3.12,
/// `artisan reverb:start --host=127.0.0.1 --port=<port>`
/// serves HTTP on that port.
fn fake_php(dir: &std::path::Path) {
    fs::create_dir_all(dir).unwrap();
    let path = dir.join("php");
    fs::write(
        &path,
        r#"#!/usr/bin/python3
import http.server, sys
if "--version" in sys.argv:
    print("PHP 8.3.12 (cli) (built: Dec  3 2026 00:00:00) (NTS)")
    sys.exit(0)
assert sys.argv[1:3] == ["artisan", "reverb:start"], sys.argv
assert "--host=127.0.0.1" in sys.argv, sys.argv
port = int([a for a in sys.argv if a.startswith("--port=")][0].split("=")[1])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"reverb-fake-ok"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#,
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

struct Guard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl Guard {
    fn new(php_dir: std::path::PathBuf) -> Self {
        let lock = herd_daemon::runtimes::TEST_PATH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        herd_daemon::runtimes::set_test_path_prepend(vec![php_dir]);
        Self { _lock: lock }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        herd_daemon::runtimes::clear_test_path_prepend();
    }
}

fn make_project(root: &std::path::Path, name: &str, reverb: bool) -> std::path::PathBuf {
    let project = root.join(name);
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("artisan"), "<?php // fake artisan\n").unwrap();
    let composer = if reverb {
        r#"{"require": {"laravel/framework": "^12.0", "laravel/reverb": "^1.0"}}"#
    } else {
        r#"{"require": {"laravel/framework": "^12.0"}}"#
    };
    fs::write(project.join("composer.json"), composer).unwrap();
    fs::write(
        project.join(".env"),
        "APP_NAME=shop\nREVERB_APP_ID=123456\nREVERB_APP_KEY=key-abc\nREVERB_APP_SECRET=secret-xyz\nVITE_REVERB_HOST=example.test\n",
    )
    .unwrap();
    project
}

#[tokio::test]
async fn reverb_lifecycle_with_fake_artisan() {
    let config = TempDirGuard::new("herd-reverb-config");
    let tools = TempDirGuard::new("herd-reverb-tools");
    let projects_root = TempDirGuard::new("herd-reverb-projects");
    let php_dir = tools.path().join("php-bin");
    fake_php(&php_dir);
    let _guard = Guard::new(php_dir);

    let shop = make_project(projects_root.path(), "shop", true);
    let plain = make_project(projects_root.path(), "plain", false);
    let shop_path = shop.to_string_lossy().into_owned();
    let plain_path = plain.to_string_lossy().into_owned();

    let mut client = start_daemon(config.path()).await;
    client.ok("projects.park", json!({"path": projects_root.path().to_string_lossy()})).await;

    // Status before anything runs.
    let status = client.ok("reverb.status", json!({"path": shop_path})).await;
    assert_eq!(status["laravel"], true);
    assert_eq!(status["detected"], true);
    assert_eq!(status["running"], false);
    assert_eq!(status["port"], Value::Null);
    assert_eq!(status["default_port"], 8080);
    assert_eq!(status["install_hint"], Value::Null);

    let status = client.ok("reverb.status", json!({"path": plain_path})).await;
    assert_eq!(status["detected"], false);
    assert!(status["install_hint"].as_str().unwrap().contains("composer require laravel/reverb"));

    // Start without the package refuses with the hint.
    let (code, message) = client.err("reverb.start", json!({"path": plain_path})).await;
    assert_eq!(code, -32602);
    assert!(message.contains("composer require laravel/reverb"), "{message}");

    // Unknown project refuses.
    let (code, _) = client.err("reverb.status", json!({"path": "/nonexistent-herd-reverb"})).await;
    assert_eq!(code, -32602);

    // Occupy 8080 when free, so start must shift. When
    // something else already holds it, the shift is still
    // what start must do.
    let _blocker = TcpListener::bind("127.0.0.1:8080").await.ok();

    let started = client.ok("reverb.start", json!({"path": shop_path})).await;
    assert_eq!(started["running"], true);
    let port = started["port"].as_u64().unwrap() as u16;
    assert_ne!(port, 8080, "8080 is held, start must shift");
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_ok());

    // Idempotent start keeps the same port.
    let again = client.ok("reverb.start", json!({"path": shop_path})).await;
    assert_eq!(again["running"], true);
    assert_eq!(again["port"].as_u64().unwrap() as u16, port);

    // projects.list carries the row status, and Reverb is
    // never reported as the site server.
    let listed = client.ok("projects.list", json!({})).await;
    let row = listed["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "shop")
        .expect("shop row");
    assert_eq!(row["reverb"]["detected"], true);
    assert_eq!(row["reverb"]["running"], true);
    assert_eq!(row["reverb"]["port"].as_u64().unwrap() as u16, port);
    assert_eq!(row["serving"], Value::Null);

    // Wire writes host, the shifted port, and scheme only.
    // Credentials and VITE keys stay byte-identical.
    let wired = client.ok("reverb.wire_env", json!({"path": shop_path})).await;
    let keys: Vec<&str> =
        wired["keys"].as_array().unwrap().iter().map(|k| k.as_str().unwrap()).collect();
    assert_eq!(keys, vec!["REVERB_HOST", "REVERB_PORT", "REVERB_SCHEME"]);
    let env = fs::read_to_string(shop.join(".env")).unwrap();
    assert!(env.contains("REVERB_HOST=127.0.0.1\n"), "{env}");
    assert!(env.contains(&format!("REVERB_PORT={port}\n")), "{env}");
    assert!(env.contains("REVERB_SCHEME=http\n"), "{env}");
    assert!(env.contains("REVERB_APP_ID=123456\n"), "{env}");
    assert!(env.contains("REVERB_APP_KEY=key-abc\n"), "{env}");
    assert!(env.contains("REVERB_APP_SECRET=secret-xyz\n"), "{env}");
    assert!(env.contains("VITE_REVERB_HOST=example.test\n"), "{env}");
    let backup = shop.join(".env.universal-herd.bak");
    let backup_text = fs::read_to_string(&backup).unwrap();
    assert!(!backup_text.contains("\nREVERB_HOST="), "backup is the original: {backup_text}");

    // Second wire keeps the one-time backup.
    client.ok("reverb.wire_env", json!({"path": shop_path})).await;
    assert_eq!(fs::read_to_string(&backup).unwrap(), backup_text);

    // Stop is idempotent and keeps the stored port.
    let stopped = client.ok("reverb.stop", json!({"path": shop_path})).await;
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["port"].as_u64().unwrap() as u16, port);
    let stopped = client.ok("reverb.stop", json!({"path": shop_path})).await;
    assert_eq!(stopped["running"], false);

    // Restart reuses the stored port, so the wired .env
    // stays true.
    let restarted = client.ok("reverb.start", json!({"path": shop_path})).await;
    assert_eq!(restarted["running"], true);
    assert_eq!(restarted["port"].as_u64().unwrap() as u16, port);
    client.ok("reverb.stop", json!({"path": shop_path})).await;
}
