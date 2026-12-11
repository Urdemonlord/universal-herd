//! End-to-end test of the Dumps methods (PR Dumps, v0.4.0)
//! against a real daemon: a fake ServerDumper client sends real
//! Symfony payloads (the S1 fixtures) to the dump server on
//! 127.0.0.1:9912, and the test asserts they land in `dumps.list`
//! with the right site/file/line, that capture ON/OFF re-serves
//! the fake php with/without the prepend arg, and that the ring
//! buffer clear-per-request + Keep semantics hold.
//!
//! Unix-only: the fake `php` is an extensionless script, which
//! Windows detection would not resolve as `php.exe` (same
//! constraint as `serve_prc.rs`).

#![cfg(unix)]

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream as StdTcpStream,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const DUMP_PORT: u16 = 9912;
const FIXTURE_001: &str = include_str!("fixtures/dumps/001.b64");
const FIXTURE_002: &str = include_str!("fixtures/dumps/002.b64");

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
/// Every invocation appends its argv to $FAKE_PHP_ARGV_LOG, so the
/// test can assert the capture prepend appears and disappears.
const FAKE_PHP_SCRIPT: &str = r#"#!/usr/bin/env python3
import http.server
import os
import socketserver
import sys

log = os.environ.get("FAKE_PHP_ARGV_LOG")
if log:
    with open(log, "a") as f:
        f.write(repr(sys.argv) + "\n")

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
/// assert cannot poison later tests in this binary. The lock
/// also serializes the tests in this file against each other:
/// they share the single dump-server port 9912.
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

/// Holds TEST_PATH_LOCK for a whole test body, for the tests
/// that need the lock but not the fake-php prepend (same shape
/// as FakePhpGuard: the guard lives in a struct field, so it is
/// held across awaits without tripping clippy's
/// await_holding_lock lint on a bare `let _lock`).
struct TestLockGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl TestLockGuard {
    fn new() -> Self {
        Self {
            _lock: herd_daemon::runtimes::TEST_PATH_LOCK
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        }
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

/// Decode a fixture payload, replace the serialized source file
/// path with `new_path` (fixing the `s:NN:` length prefix), and
/// re-encode. The payload's source file is
/// `s:4:"file";s:NN:"<path>";` inside the source context.
fn payload_with_file(fixture_b64: &str, new_path: &str) -> String {
    let decoded = BASE64.decode(fixture_b64.trim()).unwrap();
    let marker = b"s:4:\"file\";s:";
    let at = decoded
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("fixture payload must carry a source file");
    let num_start = at + marker.len();
    let mut num_end = num_start;
    while decoded[num_end].is_ascii_digit() {
        num_end += 1;
    }
    assert_eq!(decoded[num_end], b':');
    assert_eq!(decoded[num_end + 1], b'"');
    let val_start = num_end + 2;
    let old_len: usize =
        std::str::from_utf8(&decoded[num_start..num_end]).unwrap().parse().unwrap();
    let new_bytes = new_path.as_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(&decoded[..num_start]);
    out.extend_from_slice(new_bytes.len().to_string().as_bytes());
    out.extend_from_slice(&decoded[num_end..val_start]);
    out.extend_from_slice(new_bytes);
    out.extend_from_slice(&decoded[val_start + old_len..]);
    BASE64.encode(out)
}

/// Replace the 8-hex cli identifier in a fixture payload with
/// `new_id` (same length, so no length prefix changes). The
/// identifier is the request-group key for clear-per-request.
fn payload_with_identifier(fixture_b64: &str, new_id: &str) -> String {
    assert_eq!(new_id.len(), 8);
    let decoded = BASE64.decode(fixture_b64.trim()).unwrap();
    let marker = b"s:10:\"identifier\";s:8:\"";
    let at = decoded
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("fixture payload must carry a cli identifier");
    let val_start = at + marker.len();
    let mut out = decoded.clone();
    out[val_start..val_start + 8].copy_from_slice(new_id.as_bytes());
    BASE64.encode(out)
}

/// A fake ServerDumper client: one base64 line to the dump
/// server, then close. The server sends nothing back.
fn send_dump(payload_b64: &str) {
    let mut stream = StdTcpStream::connect(("127.0.0.1", DUMP_PORT)).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(payload_b64.trim().as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();
}

/// Poll `dumps.list` until `total` equals `want`, up to ~5s.
/// Returns the final list result.
async fn wait_for_total(client: &mut Client, want: usize) -> Value {
    for _ in 0..100 {
        let list = client.ok("dumps.list", json!({})).await;
        if list["total"].as_u64().unwrap_or(999) as usize == want {
            return list;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("dumps.list total did not reach {want} after 5s");
}

/// Poll the fake-php argv log until a `-S` line satisfies
/// `want_prepend` (true: line contains the prepend arg; false:
/// line has no prepend arg), up to ~5s.
async fn wait_for_serve_argv(log: &PathBuf, want_prepend: bool, bootstrap: &str) {
    let needle = format!("auto_prepend_file={bootstrap}");
    for _ in 0..100 {
        let text = fs::read_to_string(log).unwrap_or_default();
        for line in text.lines() {
            // Python repr() quotes argv with single quotes.
            if !line.contains("'-S'") {
                continue;
            }
            if line.contains(&needle) == want_prepend {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "fake php never served with prepend={want_prepend} after 5s; log:\n{}",
        fs::read_to_string(log).unwrap_or_default()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dumps_flow_capture_list_clear_status() {
    let guard = TempDirGuard::new("herd-dumps-pr1-test");
    let base = guard.path();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // Fake php on the test PATH, logging every argv.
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
    let argv_log = base.join("php-argv.log");
    // The fake php is a child of the daemon process, which
    // inherits this test process's env.
    unsafe { std::env::set_var("FAKE_PHP_ARGV_LOG", &argv_log) };
    let _fake_php = FakePhpGuard::new(fakebin);

    // A PHP project: composer.json marker, Laravel-style
    // public/index.php front controller.
    let web = base.join("web");
    fs::create_dir_all(web.join("public")).unwrap();
    fs::write(web.join("composer.json"), "{}").unwrap();
    fs::write(web.join("public").join("index.php"), "<?php echo 'hi';").unwrap();
    let web = fs::canonicalize(&web).unwrap();
    let index_php = web.join("public").join("index.php");
    let index_php = index_php.to_string_lossy().into_owned();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.16");

    // Status before any capture: the server is up (lazy ensure),
    // nothing is capturing, the ring is empty. Poll: a previous
    // test's daemon may still hold 9912 while its runtime tears
    // down, and each status call retries the bind.
    let mut status = client.ok("dumps.status", json!({})).await;
    for _ in 0..100 {
        if status["server_running"].as_bool().unwrap_or(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        status = client.ok("dumps.status", json!({})).await;
    }
    assert_eq!(status["server_running"], true, "server never came up: {status}");
    assert_eq!(status["port"], DUMP_PORT);
    assert_eq!(status["sites_capturing"], json!([]));
    assert_eq!(status["entries"], 0);
    assert_eq!(status["keep_entries"], false);

    client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    let served = client.ok("projects.serve", json!({"path": web})).await;
    assert_eq!(served["domain"], "myapp.test");
    let serve_port = served["port"].as_u64().expect("serve must report a port") as u16;
    assert_ne!(serve_port, 0);
    let mut serve_guard = ServeGuard::new(port, web.clone());

    // Capture ON re-serves with the prepend, and the bootstrap
    // file lands in the config dir.
    let captured = client.ok("dumps.capture", json!({"site": "myapp.test", "on": true})).await;
    assert_eq!(captured["site"], "myapp.test");
    assert_eq!(captured["capturing"], true);
    let bootstrap = config_dir.join("dump-bootstrap.php");
    assert!(bootstrap.is_file(), "capture must write the bootstrap");
    let bootstrap_text = fs::read_to_string(&bootstrap).unwrap();
    assert!(bootstrap_text.contains("VAR_DUMPER_FORMAT"));
    assert!(bootstrap_text.contains("VAR_DUMPER_SERVER"));
    assert!(
        !bootstrap_text.contains("register();"),
        "the bootstrap must never call VarDumper::register()"
    );
    let bootstrap = bootstrap.to_string_lossy().into_owned();
    wait_for_serve_argv(&argv_log, true, &bootstrap).await;
    // The prepend sits before `-S`: `-d` options come first.
    let log = fs::read_to_string(&argv_log).unwrap();
    let line = log.lines().rev().find(|l| l.contains("'-S'")).unwrap();
    assert!(
        line.find("'-d'").unwrap() < line.find("'-S'").unwrap(),
        "prepend must come before -S: {line}"
    );

    // The page still serves 200 while capture is on (the S5
    // fallback: an app without var-dumper answers normally).
    let proxy_reservation = reserve_port().await;
    let tls_reservation = reserve_port().await;
    let proxy_port = proxy_reservation.local_addr().unwrap().port();
    let tls_port = tls_reservation.local_addr().unwrap().port();
    drop(proxy_reservation);
    drop(tls_reservation);
    client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
    wait_for_tcp(serve_port).await;
    let (http_status, body) = http_get(proxy_port, "myapp.test", "/").await;
    assert_eq!(http_status, 200);
    assert_eq!(body, "fake-php-ok");

    // A real Symfony payload, source path under the served
    // project, lands in the list attributed to myapp.test.
    let payload_a =
        payload_with_file(&payload_with_identifier(FIXTURE_001, "aaaaaaa1"), &index_php);
    send_dump(&payload_a);
    let list = wait_for_total(&mut client, 1).await;
    let entry = &list["entries"][0];
    assert_eq!(entry["site"], "myapp.test");
    assert_eq!(entry["kind"], "dump");
    assert_eq!(entry["file"], index_php);
    assert_eq!(entry["line"], 18);
    assert!(entry["text"].as_str().unwrap().contains("\"hello world\""));

    // Same request identifier, different payload: the request
    // accumulates (both dumps are from one request, so both
    // stay; only a NEW request clears).
    let payload_a2 =
        payload_with_file(&payload_with_identifier(FIXTURE_002, "aaaaaaa1"), &index_php);
    send_dump(&payload_a2);
    let list = wait_for_total(&mut client, 2).await;
    let texts: Vec<&str> =
        list["entries"].as_array().unwrap().iter().map(|e| e["text"].as_str().unwrap()).collect();
    assert!(texts.iter().any(|t| t.contains("\"hello world\"")), "{texts:?}");
    assert!(texts.contains(&"1 42"), "{texts:?}");

    // New request identifier: the previous request's entries are
    // cleared first (total stays 1, text is the new payload's).
    let payload_b =
        payload_with_file(&payload_with_identifier(FIXTURE_001, "bbbbbbb2"), &index_php);
    send_dump(&payload_b);
    let list = wait_for_total(&mut client, 1).await;
    assert!(list["entries"][0]["text"].as_str().unwrap().contains("\"hello world\""));

    // Keep ON: a new request no longer clears the old entries.
    let kept = client.ok("dumps.list", json!({"keep": true})).await;
    assert_eq!(kept["keep_entries"], true);
    let payload_c =
        payload_with_file(&payload_with_identifier(FIXTURE_002, "ccccccc3"), &index_php);
    send_dump(&payload_c);
    let list = wait_for_total(&mut client, 2).await;
    assert_eq!(list["total"], 2);
    // Filters: site, search, type, limit.
    let list = client.ok("dumps.list", json!({"site": "myapp.test"})).await;
    assert_eq!(list["total"], 2);
    let list = client.ok("dumps.list", json!({"site": "other.test"})).await;
    assert_eq!(list["total"], 0);
    let list = client.ok("dumps.list", json!({"search": "hello"})).await;
    assert_eq!(list["total"], 1);
    let list = client.ok("dumps.list", json!({"search": "nomatch"})).await;
    assert_eq!(list["total"], 0);
    let list = client.ok("dumps.list", json!({"type": "dump"})).await;
    assert_eq!(list["total"], 2);
    let list = client.ok("dumps.list", json!({"type": "dd"})).await;
    assert_eq!(list["total"], 0);
    let list = client.ok("dumps.list", json!({"limit": 1})).await;
    assert_eq!(list["entries"].as_array().unwrap().len(), 1);
    assert_eq!(list["total"], 2);

    // Keep OFF again: the next request clears.
    let kept = client.ok("dumps.list", json!({"keep": false})).await;
    assert_eq!(kept["keep_entries"], false);
    let payload_d =
        payload_with_file(&payload_with_identifier(FIXTURE_001, "ddddddd4"), &index_php);
    send_dump(&payload_d);
    let list = wait_for_total(&mut client, 1).await;
    assert_eq!(list["total"], 1);

    // Clear per site, then clear all.
    let cleared = client.ok("dumps.clear", json!({"site": "myapp.test"})).await;
    assert_eq!(cleared["cleared"], 1);
    let list = client.ok("dumps.list", json!({})).await;
    assert_eq!(list["total"], 0);
    send_dump(&payload_d);
    wait_for_total(&mut client, 1).await;
    let cleared = client.ok("dumps.clear", json!({})).await;
    assert_eq!(cleared["cleared"], 1);
    let list = client.ok("dumps.list", json!({})).await;
    assert_eq!(list["total"], 0);

    // A payload whose source file is under no known project
    // lands in the "unknown" bucket.
    let payload_unknown = payload_with_identifier(FIXTURE_001, "eeeeeee5");
    send_dump(&payload_unknown);
    let list = wait_for_total(&mut client, 1).await;
    assert_eq!(list["entries"][0]["site"], "unknown");

    // Malformed lines are dropped, never crash the server or
    // the list: not base64, then base64 of non-serialize data.
    send_dump("not-base64!!!");
    send_dump(&BASE64.encode("a:2:{garbage"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let list = client.ok("dumps.list", json!({})).await;
    assert_eq!(list["total"], 1);
    let status = client.ok("dumps.status", json!({})).await;
    assert_eq!(status["server_running"], true);
    assert_eq!(status["entries"], 1);

    // Capture OFF re-serves without the prepend.
    let captured = client.ok("dumps.capture", json!({"site": "myapp.test", "on": false})).await;
    assert_eq!(captured["capturing"], false);
    wait_for_serve_argv(&argv_log, false, &bootstrap).await;
    let status = client.ok("dumps.status", json!({})).await;
    assert_eq!(status["sites_capturing"], json!([]));

    client.ok("projects.unserve", json!({"path": web})).await;
    client.ok("proxy.stop", json!({})).await;
    serve_guard.disarm();
}

/// The dump server cannot bind when its port is already taken:
/// `dumps.status` reports the failure instead of crashing, and
/// the server comes up once the port is free again.
#[tokio::test(flavor = "multi_thread")]
async fn dumps_server_conflict_reports_error_and_recovers() {
    // Serialize against the flow test: both share port 9912.
    let _lock = TestLockGuard::new();
    // Retry the bind: the other test's daemon may still hold
    // 9912 while its runtime tears down after releasing the lock.
    let mut holder = None;
    for _ in 0..100 {
        match std::net::TcpListener::bind(("127.0.0.1", DUMP_PORT)) {
            Ok(listener) => {
                holder = Some(listener);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let holder = holder.expect("port 9912 must free up for this test");
    let guard = TempDirGuard::new("herd-dumps-conflict-test");
    let config_dir = guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;
    let status = client.ok("dumps.status", json!({})).await;
    assert_eq!(status["server_running"], false);
    assert!(status["server_error"].is_string(), "the bind error must be reported");
    drop(holder);
    let status = client.ok("dumps.status", json!({})).await;
    assert_eq!(status["server_running"], true);
    assert_eq!(status["server_error"], Value::Null);
}

/// Live only: a real PHP with symfony/var-dumper installed, serving
/// a real app page that calls `dump()`, must land the entry in
/// `dumps.list`. Run with:
///   HERD_LIVE_DUMPS=1 HERD_LIVE_DUMPS_APP=/path/to/laravel-app \
///     cargo test -p herd-daemon --test dumps_pr1 live_ -- --ignored
/// The app must have a public/index.php that calls `dump()` on
/// every request (or a route that does). This test never runs in
/// CI: it needs real PHP, a real app, and a real composer install.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn live_real_php_dump_lands_in_list() {
    if std::env::var("HERD_LIVE_DUMPS").as_deref() != Ok("1") {
        panic!("HERD_LIVE_DUMPS=1 required for the live dumps test");
    }
    let app = std::env::var("HERD_LIVE_DUMPS_APP")
        .expect("HERD_LIVE_DUMPS_APP must point at a real PHP app with var-dumper");
    let app = PathBuf::from(app);
    assert!(app.join("public").join("index.php").is_file(), "app has no public/index.php");
    // Real php must resolve on PATH (no fake prepend here).
    let _lock = TestLockGuard::new();

    let guard = TempDirGuard::new("herd-dumps-live-test");
    let config_dir = guard.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    client.ok("projects.link", json!({"path": app, "domain": "livedump"})).await;
    let served = client.ok("projects.serve", json!({"path": app})).await;
    let serve_port = served["port"].as_u64().unwrap() as u16;
    let mut serve_guard = ServeGuard::new(port, app.clone());

    let captured = client.ok("dumps.capture", json!({"site": "livedump.test", "on": true})).await;
    assert_eq!(captured["capturing"], true);

    let proxy_reservation = reserve_port().await;
    let tls_reservation = reserve_port().await;
    let proxy_port = proxy_reservation.local_addr().unwrap().port();
    let tls_port = tls_reservation.local_addr().unwrap().port();
    drop(proxy_reservation);
    drop(tls_reservation);
    client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
    wait_for_tcp(serve_port).await;
    let (http_status, _body) = http_get(proxy_port, "livedump.test", "/").await;
    assert_eq!(http_status, 200, "the page must still answer 200 while capturing");

    let mut list = client.ok("dumps.list", json!({})).await;
    for _ in 0..100 {
        if list["total"].as_u64().unwrap_or(0) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        list = client.ok("dumps.list", json!({})).await;
    }
    assert!(list["total"].as_u64().unwrap_or(0) >= 1, "no dump landed after 5s: {list}");
    let entry = &list["entries"][0];
    assert_eq!(entry["site"], "livedump.test");
    assert_eq!(entry["kind"], "dump");

    client.ok("dumps.capture", json!({"site": "livedump.test", "on": false})).await;
    client.ok("projects.unserve", json!({"path": app})).await;
    client.ok("proxy.stop", json!({})).await;
    serve_guard.disarm();
}
