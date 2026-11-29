//! End-to-end test of the PR-1 proxy methods against a real daemon
//! served on a port 0 listener, with the state file pointed at a temp
//! dir. Follows the `g2_g3.rs` pattern: one test function runs the
//! whole flow sequentially.
//!
//! A tiny Python HTTP server is the upstream service (it answers a
//! fixed body, so a proxied response is provably not the daemon's own
//! static serving). Static files, placeholder, and 404 are exercised
//! through the same proxy with different Host headers.

use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// `python3` on Unix, `python.exe` on Windows: windows-latest ships
/// Python, but the binary is `python.exe`, not `python3`.
#[cfg(unix)]
const PYTHON: &str = "python3";
#[cfg(windows)]
const PYTHON: &str = "python.exe";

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

/// A free loopback port (bind port 0, read, release).
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// A bound loopback listener held open so its port cannot be
/// handed out again while a second port is chosen. Two sequential
/// `free_port()` calls can return the same port (R2A-22): hold
/// both reservations until both ports are known, then release
/// them immediately before `proxy.start` binds them.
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

/// One raw HTTP GET through the proxy with one extra request
/// header. Returns (status, body).
async fn http_get_with_header(
    port: u16,
    host: &str,
    path: &str,
    extra_header: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra_header}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// One raw HTTP GET through the proxy. Returns (status,
/// content-type, body).
async fn http_get_headers(port: u16, host: &str, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let content_type = head
        .lines()
        .find_map(|line| line.strip_prefix("content-type:"))
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    (status, content_type, body.to_string())
}

/// A rustls client that trusts only the daemon's CA.
fn tls_client_config(ca_crt: &PathBuf) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(ca_crt).unwrap().collect::<Result<_, _>>().unwrap();
    assert!(!certs.is_empty(), "CA file has no certificate");
    for cert in certs {
        roots.add(cert).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// One TLS handshake to the proxy with the given SNI name.
async fn tls_handshake(
    config: &Arc<ClientConfig>,
    port: u16,
    sni: &str,
) -> Result<TlsStream<TcpStream>, String> {
    let connector = TlsConnector::from(Arc::clone(config));
    let stream =
        TcpStream::connect(("127.0.0.1", port)).await.map_err(|error| error.to_string())?;
    let name = ServerName::try_from(sni.to_string()).map_err(|error| error.to_string())?;
    connector.connect(name, stream).await.map_err(|error| error.to_string())
}

/// One raw HTTPS GET through the proxy with one extra request
/// header. Returns (status, body).
async fn https_get_with_header(
    config: &Arc<ClientConfig>,
    port: u16,
    sni: &str,
    path: &str,
    extra_header: &str,
) -> (u16, String) {
    let mut stream = tls_handshake(config, port, sni).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {sni}\r\n{extra_header}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// One raw HTTP GET over a keep-alive connection. Returns
/// (status, body, stream): the caller keeps the stream open to prove
/// `proxy.stop` closes it.
async fn http_get_keepalive(port: u16, host: &str, path: &str) -> (u16, String, TcpStream) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before response");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let content_length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed mid-body");
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length]).to_string();
    (status, body, stream)
}

const UPSTREAM_PY: &str = r#"
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello-from-upstream"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"#;

/// Same tiny server, but it echoes the `X-Forwarded-Proto` header
/// it received, so a proxied response proves which scheme the
/// proxy told the upstream about (R2B-2).
const ECHO_PROTO_PY: &str = r#"
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.headers.get("X-Forwarded-Proto", "missing").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"#;

#[tokio::test]
async fn proxy_http_routes_start_stop_and_serve() {
    let base = std::env::temp_dir().join(format!("herd-proxy-pr1-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // Three linked projects: web has a static site, api gets a running
    // service, blog has neither (placeholder). Directories are created
    // before canonicalizing, so the stored link path and the service
    // workdir match on machines where /tmp is a symlink.
    for name in ["web", "api", "blog"] {
        fs::create_dir_all(base.join(name)).unwrap();
        fs::write(base.join(name).join("package.json"), "{}").unwrap();
    }
    let web = fs::canonicalize(base.join("web")).unwrap();
    let api = fs::canonicalize(base.join("api")).unwrap();
    let blog = fs::canonicalize(base.join("blog")).unwrap();
    fs::create_dir_all(web.join("public")).unwrap();
    fs::write(web.join("public").join("index.html"), "static-marker-web").unwrap();
    fs::write(web.join("public").join("hello world.html"), "spaced-marker").unwrap();
    // R2A-18: `theme.css` is a symlink to an extensionless file;
    // it must still be served as text/css, not octet-stream.
    fs::write(web.join("public").join("theme"), "css-marker").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        web.join("public").join("theme"),
        web.join("public").join("theme.css"),
    )
    .unwrap();
    // A directory outside the docroot, reachable only through a
    // symlink planted inside it: static serving must never leak it.
    fs::create_dir_all(base.join("outside")).unwrap();
    fs::write(base.join("outside").join("secret.txt"), "secret-marker-outside").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(base.join("outside"), web.join("public").join("private")).unwrap();
    fs::write(api.join("upstream.py"), UPSTREAM_PY).unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.6");

    // Proxy starts stopped; stopping a stopped proxy is -32602.
    let proxy_status = client.ok("proxy.status", json!({})).await;
    assert_eq!(proxy_status["running"], false);
    assert_eq!(client.err("proxy.stop", json!({})).await.0, -32602);

    client.ok("projects.link", json!({"path": web, "domain": "web"})).await;
    client.ok("projects.link", json!({"path": api, "domain": "api"})).await;
    client.ok("projects.link", json!({"path": blog, "domain": "blog"})).await;

    // Routes before any service runs: web static, api + blog placeholder.
    let routes = client.ok("proxy.routes", json!({})).await;
    let by_domain = |domain: &str| {
        routes["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["domain"] == domain)
            .cloned()
            .unwrap_or_else(|| panic!("no route for {domain}: {routes}"))
    };
    assert_eq!(by_domain("web.test")["target"], "static");
    assert!(by_domain("web.test")["docroot"].as_str().unwrap().ends_with("public"));
    assert_eq!(by_domain("api.test")["target"], "placeholder");
    assert_eq!(by_domain("blog.test")["target"], "placeholder");

    // Start the upstream service, then api.test routes to it.
    let upstream_port = free_port().await;
    client
        .ok(
            "services.create",
            json!({
                "name": "api",
                "command": PYTHON,
                "args": ["upstream.py", upstream_port.to_string()],
                "port": upstream_port,
                "workdir": api,
            }),
        )
        .await;
    let started = client.ok("services.start", json!({"name": "api"})).await;
    assert_eq!(started["status"], "running");
    wait_for_tcp(upstream_port).await;
    let routes = client.ok("proxy.routes", json!({})).await;
    let api_route = routes["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["domain"] == "api.test")
        .cloned()
        .unwrap();
    assert_eq!(api_route["target"], "proxy");
    assert_eq!(api_route["service"], "api");
    assert_eq!(api_route["port"], upstream_port);

    // Port 80 is the default, but tests use a free port. Same for
    // TLS: the default is 443, which needs privilege a CI runner
    // does not have, so tests use a free port for that too. Both
    // reservations are held until both ports are chosen (R2A-22),
    // then released immediately before `proxy.start` binds them.
    let proxy_reservation = reserve_port().await;
    let tls_reservation = reserve_port().await;
    let proxy_port = proxy_reservation.local_addr().unwrap().port();
    let tls_port = tls_reservation.local_addr().unwrap().port();
    assert_ne!(proxy_port, tls_port, "reserved HTTP and TLS ports must differ");
    drop(proxy_reservation);
    drop(tls_reservation);
    let started = client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
    assert_eq!(started["running"], true);
    assert_eq!(started["port"], proxy_port);
    assert_eq!(started["tls_port"], tls_port);
    // A second start is -32010.
    let (code, message) = client.err("proxy.start", json!({"port": free_port().await})).await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains("already running"), "{message}");

    // All four serving branches, plus subdomain routing.
    let (code, body) = http_get(proxy_port, "api.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "hello-from-upstream");
    let (code, body) = http_get(proxy_port, "sub.api.test", "/foo?x=1").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "hello-from-upstream");
    let (code, body) = http_get(proxy_port, "web.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "static-marker-web");
    // Percent-encoded paths resolve to the real file, and encoded
    // traversal is rejected like plain traversal.
    let (code, body) = http_get(proxy_port, "web.test", "/hello%20world.html").await;
    assert_eq!(code, 200);
    assert_eq!(body, "spaced-marker");
    // R2A-18: the symlinked stylesheet keeps its logical MIME.
    #[cfg(unix)]
    {
        let (code, content_type, body) =
            http_get_headers(proxy_port, "web.test", "/theme.css").await;
        assert_eq!(code, 200);
        assert_eq!(body, "css-marker");
        assert!(
            content_type.starts_with("text/css"),
            "theme.css served as {content_type}, expected text/css"
        );
    }
    let (code, body) = http_get(proxy_port, "web.test", "/%2e%2e/Cargo.toml").await;
    assert_eq!(code, 200);
    assert!(body.contains("web.test"), "{body}");
    #[cfg(unix)]
    {
        let (code, body) = http_get(proxy_port, "web.test", "/private/secret.txt").await;
        assert_eq!(code, 200);
        assert!(body.contains("web.test"), "{body}");
        assert!(!body.contains("secret-marker-outside"), "{body}");
    }
    let (code, body) = http_get(proxy_port, "web.test", "/missing.html").await;
    assert_eq!(code, 200);
    assert!(body.contains("web.test"), "{body}");
    assert!(body.contains("no service is running"), "{body}");
    let (code, body) = http_get(proxy_port, "blog.test", "/").await;
    assert_eq!(code, 200);
    assert!(body.contains("blog.test"), "{body}");
    let (code, body) = http_get(proxy_port, "stranger.test", "/").await;
    assert_eq!(code, 404);
    assert!(body.contains("not linked"), "{body}");

    // Status while running, then stop: the port closes.
    let proxy_status = client.ok("proxy.status", json!({})).await;
    assert_eq!(proxy_status["running"], true);
    assert_eq!(proxy_status["port"], proxy_port);
    let stopped = client.ok("proxy.stop", json!({})).await;
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["port"], proxy_port);
    assert!(TcpStream::connect(("127.0.0.1", proxy_port)).await.is_err());
    let proxy_status = client.ok("proxy.status", json!({})).await;
    assert_eq!(proxy_status["running"], false);

    // Restart after stop works, and stop closes an open keep-alive
    // connection: no request can be served on it after stop returns.
    // The TLS port is free again after stop, so the same one is reused.
    let started = client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
    assert_eq!(started["running"], true);
    assert_eq!(started["tls_port"], tls_port);
    let (code, body, mut kept) = http_get_keepalive(proxy_port, "web.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "static-marker-web");
    let stopped = client.ok("proxy.stop", json!({})).await;
    assert_eq!(stopped["running"], false);
    let mut probe = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(2), kept.read(&mut probe)).await;
    assert!(
        matches!(closed, Ok(Ok(0))),
        "keep-alive connection should be closed by proxy.stop, got {closed:?}"
    );

    // -32010 when the port is already taken, naming the owner when
    // it can be detected (the test process owns this listener).
    let taken_port = free_port().await;
    let _holder = TcpListener::bind(("127.0.0.1", taken_port)).await.unwrap();
    let (code, message) = client.err("proxy.start", json!({"port": taken_port})).await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains(&taken_port.to_string()), "{message}");
    assert!(message.contains("Address already in use"), "{message}");
    let owner = herd_daemon::proxy::port_owner(taken_port);
    #[cfg(target_os = "linux")]
    assert!(owner.is_some(), "port_owner should find the test process");
    #[cfg(not(target_os = "linux"))]
    assert!(owner.is_none(), "port_owner always returns None off Linux");
    drop(_holder);

    // Bad port values are -32602.
    assert_eq!(client.err("proxy.start", json!({"port": 0})).await.0, -32602);
    assert_eq!(client.err("proxy.start", json!({"port": 70000})).await.0, -32602);

    // A service workdir spelled with a trailing "/." is stored
    // canonicalized, so it matches the linked project.
    let created = client
        .ok(
            "services.create",
            json!({
                "name": "dotsvc",
                "command": PYTHON,
                "args": ["upstream.py"],
                "port": free_port().await,
                "workdir": format!("{}/.", blog.to_str().unwrap()),
            }),
        )
        .await;
    assert_eq!(created["workdir"], blog.to_str().unwrap());
    client.ok("services.remove", json!({"name": "dotsvc"})).await;

    client.ok("services.stop", json!({"name": "api"})).await;
    fs::remove_dir_all(base).unwrap();
}

/// R2B-2: the proxy replaces `X-Forwarded-Proto`, it does not
/// append to the client's value. A client that sends
/// `X-Forwarded-Proto: http` to the TLS listener must still see
/// the upstream report `https`; before the fix the upstream's
/// `get` returned the client's value first.
#[tokio::test]
async fn x_forwarded_proto_is_replaced_not_appended() {
    let base = std::env::temp_dir().join(format!("herd-proxy-pr1-xfp-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let api = fs::canonicalize({
        fs::create_dir_all(base.join("api")).unwrap();
        fs::write(base.join("api").join("package.json"), "{}").unwrap();
        base.join("api")
    })
    .unwrap();
    fs::write(api.join("upstream.py"), ECHO_PROTO_PY).unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;
    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.6");

    // Securing a domain needs the OpenSSL CLI; skip like the TLS
    // tests when it is missing.
    if herd_daemon::runtimes::find_program("openssl", &herd_daemon::runtimes::path_dirs()).is_none()
    {
        eprintln!("skipping x-forwarded-proto test: openssl not found");
        let _ = fs::remove_dir_all(&base);
        return;
    }

    client.ok("projects.link", json!({"path": api, "domain": "api"})).await;
    let secured = client.ok("domains.secure", json!({"domain": "api.test"})).await;
    assert_eq!(secured["secured"], true);

    let upstream_port = free_port().await;
    client
        .ok(
            "services.create",
            json!({
                "name": "api",
                "command": PYTHON,
                "args": ["upstream.py", upstream_port.to_string()],
                "port": upstream_port,
                "workdir": api,
            }),
        )
        .await;
    let started = client.ok("services.start", json!({"name": "api"})).await;
    assert_eq!(started["status"], "running");
    wait_for_tcp(upstream_port).await;

    let proxy_reservation = reserve_port().await;
    let tls_reservation = reserve_port().await;
    let proxy_port = proxy_reservation.local_addr().unwrap().port();
    let tls_port = tls_reservation.local_addr().unwrap().port();
    assert_ne!(proxy_port, tls_port, "reserved HTTP and TLS ports must differ");
    drop(proxy_reservation);
    drop(tls_reservation);
    let started = client.ok("proxy.start", json!({"port": proxy_port, "tls_port": tls_port})).await;
    assert_eq!(started["running"], true);

    let tls_config = tls_client_config(&config_dir.join("certs").join("ca.crt"));

    // Spoofed `http` on the TLS listener: the upstream must see
    // the listener's `https`, not the client's value.
    let (code, body) =
        https_get_with_header(&tls_config, tls_port, "api.test", "/", "X-Forwarded-Proto: http")
            .await;
    assert_eq!(code, 200);
    assert_eq!(body, "https", "upstream should see x-forwarded-proto: https, got {body}");
    // And the mirror case on the HTTP listener.
    let (code, body) =
        http_get_with_header(proxy_port, "api.test", "/", "X-Forwarded-Proto: https").await;
    assert_eq!(code, 200);
    assert_eq!(body, "http", "upstream should see x-forwarded-proto: http, got {body}");

    client.ok("proxy.stop", json!({})).await;
    client.ok("services.stop", json!({"name": "api"})).await;
    fs::remove_dir_all(base).unwrap();
}
