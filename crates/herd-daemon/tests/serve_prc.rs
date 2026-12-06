//! End-to-end test of the PR-C serve methods against a real daemon
//! served on a port 0 listener, with the state file pointed at a
//! temp dir. Follows the `proxy_pr1.rs` pattern: one test function
//! runs the whole flow sequentially.
//!
//! A fake `php` (a Python script) answers `--version` like PHP
//! 8.3.12 and mimics `php -S` by binding the requested loopback
//! address and answering every GET with 200. That proves resolve
//! -> ServiceDef -> supervisor -> proxy route -> HTTP 200 through
//! the proxy. It does NOT prove real PHP executes `.php` files:
//! the sandbox has no PHP, so that stays a live-verify step on a
//! machine with real PHP (design section 6.3, DIAGNOSIS.md).
//!
//! Unix-only: the fake `php` is an extensionless script, which
//! Windows detection would not resolve as `php.exe`.

#![cfg(unix)]

use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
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
        let line = match tokio::time::timeout(Duration::from_secs(30), async {
            self.stream.write_all(&bytes).await.unwrap();
            let mut line = String::new();
            self.reader.read_line(&mut line).await.unwrap();
            line
        })
        .await
        {
            Ok(line) => line,
            Err(_) => panic!("RPC call {method} timed out after 30s"),
        };
        serde_json::from_str(&line).unwrap()
    }

    async fn ok(&mut self, method: &str, params: Value) -> Value {
        let response = self.call(method, params).await;
        assert!(response.error.is_none(), "{method} failed: {:?}", response.error);
        response.result.unwrap()
    }
}

/// Exclusive temp dir, removed on drop. Duplicated per file
/// because each integration test is its own crate (precedent
/// R2A-17).
struct TempDirGuard {
    path: PathBuf,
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

    fn path(&self) -> &PathBuf {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A bound loopback listener held open so its port cannot be
/// handed out again while a second port is chosen (R2A-22).
async fn reserve_port() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

/// Wait until something accepts TCP on `port` (an upstream that is
/// still starting up), up to ~2s.
async fn wait_for_tcp(port: u16) {
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nothing listening on 127.0.0.1:{port} after 2s");
}

/// One raw HTTP GET through the proxy. Returns (status, body).
async fn http_get(port: u16, host: &str, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// Fake `php`: `--version` like PHP 8.3.12, `php -S` by binding
/// the requested loopback address and answering every GET with 200.
const FAKE_PHP_SCRIPT: &str = r#"#!/usr/bin/env python3
import http.server
import socketserver
import sys

if "--version" in sys.argv:
    print("PHP 8.3.12 (cli) (built: Dec  3 2026 00:00:00) (NTS)")
    sys.exit(0)

# Mimic `php -S 127.0.0.1:PORT -t DOCROOT [ROUTER]`.
addr = sys.argv[sys.argv.index("-S") + 1]
host, port = addr.rsplit(":", 1)
docroot = sys.argv[sys.argv.index("-t") + 1]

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
    # HTTPServer.server_bind calls socket.getfqdn(), a reverse-DNS
    # lookup that stalls 30-60+ s on macOS CI runners (CPython issue
    # 35164); nothing here reads server_name, so skip it (PR #35
    # round 6: the g1_g4 failure was this stall, proved by the
    # round-5 ps+lsof snapshot).
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


NoLookupHTTPServer((host, int(port)), Handler).serve_forever()
"#;

/// Holds TEST_PATH_LOCK and the fake-PHP path prepend for the
/// whole test body, clearing the prepend on drop, so a failing
/// assert cannot poison later tests in this binary. The lock is
/// held in a struct field (like `ServePathLock` in the lib
/// tests) so the guard can be held across awaits: the daemon
/// tasks never take this lock, so no deadlock is possible, and
/// the lock only serializes the two serve tests against each
/// other on the process-global path.
struct FakePhpGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl FakePhpGuard {
    fn new(dir: PathBuf) -> Self {
        let lock =
            herd_daemon::runtimes::TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        herd_daemon::runtimes::set_test_path_prepend(vec![dir]);
        Self { _lock: lock }
    }
}

impl Drop for FakePhpGuard {
    fn drop(&mut self) {
        herd_daemon::runtimes::clear_test_path_prepend();
    }
}

/// One synchronous JSON-RPC call over a blocking TCP
/// connection, for use in Drop (which cannot await). Best
/// effort: every failure is swallowed, the daemon may already
/// be gone.
fn rpc_sync(port: u16, method: &str, params: Value) {
    let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else { return };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let request = Request {
        jsonrpc: "2.0".into(),
        id: json!(0),
        method: method.into(),
        params,
        token: Some("test-token".to_string()),
    };
    let Ok(mut bytes) = serde_json::to_vec(&request) else { return };
    bytes.push(b'\n');
    if stream.write_all(&bytes).is_err() {
        return;
    }
    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf);
}

/// Stops a served project and the proxy when dropped, so a
/// failing assertion after `projects.serve` cannot leak the
/// fake PHP process (the supervisor runs it with
/// `kill_on_drop(false)`, so only an explicit stop ends it).
/// Disarm after an explicit unserve.
struct ServeGuard {
    port: u16,
    web: PathBuf,
    armed: bool,
}

impl ServeGuard {
    fn new(port: u16, web: PathBuf) -> Self {
        Self { port, web, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ServeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        rpc_sync(self.port, "projects.unserve", json!({"path": self.web}));
        rpc_sync(self.port, "proxy.stop", json!({}));
    }
}

/// Wait until nothing accepts TCP on `port` (a process that was
/// listening is gone), up to ~2s.
async fn wait_for_port_free(port: u16) {
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("127.0.0.1:{port} still listening after 2s");
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_routes_through_proxy_and_unserve_falls_back() {
    let guard = TempDirGuard::new("herd-serve-prc-test");
    let base = guard.path();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // Fake php on the test PATH.
    let fakebin = base.join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    let php = fakebin.join("php");
    fs::write(&php, FAKE_PHP_SCRIPT).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&php).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&php, perms).unwrap();
    }
    let _fake_php = FakePhpGuard::new(fakebin);

    // A PHP project: composer.json marker, Laravel-style
    // public/index.php front controller, no static index.html
    // (so the unserved route is the placeholder, not static).
    let web = base.join("web");
    fs::create_dir_all(web.join("public")).unwrap();
    fs::write(web.join("composer.json"), "{}").unwrap();
    fs::write(web.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
    let web = fs::canonicalize(&web).unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.10");

    client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;

    let served = client.ok("projects.serve", json!({"path": web})).await;
    assert_eq!(served["domain"], "myapp.test");
    assert_eq!(served["url"], "http://myapp.test");
    assert_eq!(served["runtime"], "php");
    assert_eq!(served["version"], "8.3.12");
    let serve_port = served["port"].as_u64().expect("serve must report a port") as u16;
    assert_ne!(serve_port, 0);
    // Panic-safe cleanup: a failing assertion below must not
    // leak the fake PHP process.
    let mut serve_guard = ServeGuard::new(port, web.clone());

    // The route for the domain is the proxy to the php service.
    let routes = client.ok("proxy.routes", json!({})).await;
    let route = routes["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["domain"] == "myapp.test")
        .cloned()
        .unwrap_or_else(|| panic!("no route for myapp.test: {routes}"));
    assert_eq!(route["target"], "proxy");
    assert_eq!(route["service"], "php-myapp-0test");
    assert_eq!(route["port"], serve_port);

    // The synthesized router (PR #36 F4a) lives in the config
    // dir, not in the project.
    let router = config_dir.join("routers").join("php-myapp-0test.php");
    assert!(router.is_file(), "serve must write the synthesized router");

    // Start the proxy and prove a real HTTP request reaches the
    // fake php through it.
    let proxy_reservation = reserve_port().await;
    let tls_reservation = reserve_port().await;
    let proxy_port = proxy_reservation.local_addr().unwrap().port();
    let tls_port = tls_reservation.local_addr().unwrap().port();
    assert_ne!(proxy_port, tls_port, "reserved HTTP and TLS ports must differ");
    drop(proxy_reservation);
    drop(tls_reservation);
    client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
    wait_for_tcp(serve_port).await;
    let (status, body) = http_get(proxy_port, "myapp.test", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, "fake-php-ok");

    // Unserve: the service stops, its definition is gone, and
    // the route falls back to the placeholder (no index.html).
    let unserved = client.ok("projects.unserve", json!({"path": web})).await;
    assert_eq!(unserved["serving"], false);
    assert!(!router.exists(), "unserve must remove the synthesized router");
    let routes = client.ok("proxy.routes", json!({})).await;
    let route = routes["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["domain"] == "myapp.test")
        .cloned()
        .unwrap();
    assert_eq!(route["target"], "placeholder");

    client.ok("proxy.stop", json!({})).await;
    serve_guard.disarm();
}

/// Round 1 PR #35: a failing assertion after serve must not
/// leak the fake PHP process. The guard is dropped while the
/// test unwinds, and its Drop unserves, so the serve port is
/// free again afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn serve_guard_cleans_up_when_the_test_panics_after_serve() {
    let guard = TempDirGuard::new("herd-serve-panic-cleanup-test");
    let base = guard.path();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    let fakebin = base.join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    let php = fakebin.join("php");
    fs::write(&php, FAKE_PHP_SCRIPT).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&php).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&php, perms).unwrap();
    }
    let _fake_php = FakePhpGuard::new(fakebin);

    let web = base.join("web");
    fs::create_dir_all(web.join("public")).unwrap();
    fs::write(web.join("composer.json"), "{}").unwrap();
    fs::write(web.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
    let web = fs::canonicalize(&web).unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;
    client.ok("projects.link", json!({"path": web, "domain": "cleanup"})).await;
    let served = client.ok("projects.serve", json!({"path": web})).await;
    let serve_port = served["port"].as_u64().expect("serve must report a port") as u16;
    wait_for_tcp(serve_port).await;

    // The guard is dropped while this closure unwinds.
    let serve_guard = ServeGuard::new(port, web.clone());
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = serve_guard;
        panic!("simulated test failure after serve");
    }));
    assert!(panicked.is_err());
    wait_for_port_free(serve_port).await;
}
