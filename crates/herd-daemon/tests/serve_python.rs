//! End-to-end test of generic serve for Python projects
//! against a real daemon on a port 0 listener. A fake
//! `python3` answers `--version` and binds the port from its
//! arguments (Django) or the `PORT` env (script). That proves
//! plan resolution -> ServiceDef with env -> supervisor ->
//! readiness -> proxy route -> HTTP 200 through the proxy,
//! plus the refusals: no marker, pin to another runtime, and
//! the venv beating PATH. It does not prove a real framework
//! honors PORT.
//!
//! Unix-only: the fakes are extensionless scripts.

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

/// Fake `python3`: `--version` answers like Python 3.12.
/// `manage.py runserver 127.0.0.1:<port>` binds that port.
/// `main.py`/`app.py` binds the `PORT` env. The body names
/// the mode and port, proving the plan and env reached it.
const FAKE_PYTHON_SCRIPT: &str = r#"#!/usr/bin/python3
import http.server
import os
import socketserver
import sys

if "--version" in sys.argv:
    print("Python 3.12.3")
    sys.exit(0)

args = sys.argv[1:]
if args[:2] == ["manage.py", "runserver"]:
    mode = "django"
    port = int(args[2].rsplit(":", 1)[1])
elif args and args[0] in ("main.py", "app.py"):
    mode = args[0]
    port = int(os.environ["PORT"])
else:
    sys.exit(1)
host = os.environ.get("HOST", "127.0.0.1")
unbuffered = os.environ.get("PYTHONUNBUFFERED", "")

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"fake-python-ok mode={mode} port={port} unbuffered={unbuffered}".encode()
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


NoLookupHTTPServer((host, port), Handler).serve_forever()
"#;

/// Holds TEST_PATH_LOCK and the fake python path prepend for the
/// whole test body, clearing the prepend on drop, so a failing
/// assert cannot poison later tests in this binary. The lock is
/// held in a struct field (like `ServePathLock` in the lib
/// tests) so the guard can be held across awaits: the daemon
/// tasks never take this lock, so no deadlock is possible, and
/// the lock only serializes the two serve tests against each
/// other on the process-global path.
struct FakePythonGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl FakePythonGuard {
    fn new(dir: PathBuf) -> Self {
        let lock =
            herd_daemon::runtimes::TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        herd_daemon::runtimes::set_test_path_prepend(vec![dir]);
        Self { _lock: lock }
    }
}

impl Drop for FakePythonGuard {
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
/// fake python process (the supervisor runs it with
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

fn write_executable(path: &std::path::Path, script: &str) {
    fs::write(path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_python_routes_through_proxy_and_unserve_closes_port() {
    let guard = TempDirGuard::new("herd-serve-python-test");
    let base = guard.path();
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    let fakebin = base.join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    write_executable(&fakebin.join("python3"), FAKE_PYTHON_SCRIPT);
    let _fake_python = FakePythonGuard::new(fakebin);

    // A Django project: pyproject.toml makes the kind Python,
    // manage.py picks the Django plan.
    let web = base.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("pyproject.toml"), "[project]\nname = \"web\"\n").unwrap();
    fs::write(web.join("manage.py"), "").unwrap();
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
    assert_eq!(status["protocol"], "1.18");

    client.ok("projects.link", json!({"path": web, "domain": "api"})).await;

    // The command is visible before first serve.
    let listed = client.ok("projects.list", json!({})).await;
    let project = listed["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["domain"] == "api.test")
        .cloned()
        .unwrap_or_else(|| panic!("no api.test project: {listed}"));
    assert_eq!(project["kind"], "Python");
    assert_eq!(project["serve_command"], "python manage.py runserver 127.0.0.1:PORT --noreload");

    // A pin to another runtime is refused.
    client.ok("projects.set_runtime", json!({"path": web, "runtime": "node"})).await;
    let refused = client.call("projects.serve", json!({"path": web})).await;
    let message = refused.error.expect("pin mismatch must refuse").message;
    assert!(message.contains("pinned to node"), "{message}");
    client.ok("projects.clear_runtime", json!({"path": web})).await;

    let served = client.ok("projects.serve", json!({"path": web})).await;
    assert_eq!(served["domain"], "api.test");
    assert_eq!(served["runtime"], "python");
    assert_eq!(served["version"], "3.12.3");
    assert_eq!(served["command"], "python manage.py runserver 127.0.0.1:PORT --noreload");
    assert!(served.get("warning").is_none(), "{served}");
    let serve_port = served["port"].as_u64().expect("serve must report a port") as u16;
    assert_ne!(serve_port, 0);
    let mut serve_guard = ServeGuard::new(port, web.clone());

    let proxy_reservation = reserve_port().await;
    let tls_reservation = reserve_port().await;
    let proxy_port = proxy_reservation.local_addr().unwrap().port();
    let tls_port = tls_reservation.local_addr().unwrap().port();
    drop(proxy_reservation);
    drop(tls_reservation);
    client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
    let (status, body) = http_get(proxy_port, "api.test", "/").await;
    assert_eq!(status, 200);
    assert_eq!(body, format!("fake-python-ok mode=django port={serve_port} unbuffered=1"));

    // Unserve stops the process and closes the port.
    let unserved = client.ok("projects.unserve", json!({"path": web})).await;
    assert_eq!(unserved["serving"], false);
    wait_for_port_free(serve_port).await;
    client.ok("proxy.stop", json!({})).await;
    serve_guard.disarm();

    // No marker: refuse and name what was looked for.
    fs::remove_file(web.join("manage.py")).unwrap();
    let refused = client.call("projects.serve", json!({"path": web})).await;
    let message = refused.error.expect("missing marker must refuse").message;
    assert!(message.contains("no Python entry"), "{message}");

    // Script plan through the project venv: the venv python
    // beats PATH, so version is absent and main.py runs.
    fs::write(web.join("main.py"), "").unwrap();
    let venv_bin = web.join(".venv").join("bin");
    fs::create_dir_all(&venv_bin).unwrap();
    write_executable(&venv_bin.join("python"), FAKE_PYTHON_SCRIPT);
    let served = client.ok("projects.serve", json!({"path": web})).await;
    assert_eq!(served["command"], "python main.py");
    assert!(served["version"].is_null(), "{served}");
    let serve_port = served["port"].as_u64().unwrap() as u16;
    let mut serve_guard = ServeGuard::new(port, web.clone());
    let (status, body) = {
        let proxy_reservation = reserve_port().await;
        let tls_reservation = reserve_port().await;
        let proxy_port = proxy_reservation.local_addr().unwrap().port();
        let tls_port = tls_reservation.local_addr().unwrap().port();
        drop(proxy_reservation);
        drop(tls_reservation);
        client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
        http_get(proxy_port, "api.test", "/").await
    };
    assert_eq!(status, 200);
    assert_eq!(body, format!("fake-python-ok mode=main.py port={serve_port} unbuffered=1"));
    let unserved = client.ok("projects.unserve", json!({"path": web})).await;
    assert_eq!(unserved["serving"], false);
    wait_for_port_free(serve_port).await;
    client.ok("proxy.stop", json!({})).await;
    serve_guard.disarm();
}
