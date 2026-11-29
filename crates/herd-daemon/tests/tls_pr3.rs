//! End-to-end test of the PR-3 TLS termination and trust methods
//! against a real daemon served on a port 0 listener, with the
//! state file pointed at a temp dir. Follows the `proxy_pr1.rs`
//! pattern: one test function runs the whole flow sequentially.
//!
//! A tiny Python HTTP server is the upstream service; it echoes
//! the `X-Forwarded-Proto` header, so a proxied response proves
//! which scheme the proxy told the upstream about.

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

/// One raw HTTPS GET through the proxy. Returns (status, body).
async fn https_get(config: &Arc<ClientConfig>, port: u16, sni: &str, path: &str) -> (u16, String) {
    let mut stream = tls_handshake(config, port, sni).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

const UPSTREAM_PY: &str = r#"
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
async fn tls_terminates_and_trust_reports() {
    let base = std::env::temp_dir().join(format!("herd-tls-pr3-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    for name in ["web", "api", "blog"] {
        fs::create_dir_all(base.join(name)).unwrap();
        fs::write(base.join(name).join("package.json"), "{}").unwrap();
    }
    let web = fs::canonicalize(base.join("web")).unwrap();
    let api = fs::canonicalize(base.join("api")).unwrap();
    let blog = fs::canonicalize(base.join("blog")).unwrap();
    fs::create_dir_all(web.join("public")).unwrap();
    fs::write(web.join("public").join("index.html"), "static-marker-web").unwrap();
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

    // Trust with no CA yet: install refuses before touching the
    // system store. Uninstall is NOT called here: on Linux it
    // removes /usr/local/share/ca-certificates/herd-ca.crt when
    // present, so a default test run could delete the real Herd
    // CA of the user's own daemon. The no-op path (nothing
    // installed) is pinned by the `linux_uninstall_noop_when_
    // dest_absent` unit test in trust.rs, and the real uninstall
    // runs only behind HERD_TEST_LIVE_TRUST=1 below.
    let (code, message) = client.err("trust.install", json!({})).await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains("no Herd CA yet"), "{message}");

    // The rest needs a real CA: skip when openssl is missing, the
    // same pattern as the certs unit tests.
    if herd_daemon::runtimes::find_program("openssl", &herd_daemon::runtimes::path_dirs()).is_none()
    {
        eprintln!("skipping TLS flow: openssl not found");
        let _ = fs::remove_dir_all(&base);
        return;
    }

    client.ok("projects.link", json!({"path": web, "domain": "web"})).await;
    client.ok("projects.link", json!({"path": api, "domain": "api"})).await;
    client.ok("projects.link", json!({"path": blog, "domain": "blog"})).await;

    let secured = client.ok("domains.secure", json!({"domain": "web.test"})).await;
    assert_eq!(secured["secured"], true);
    client.ok("domains.secure", json!({"domain": "api.test"})).await;

    // The CA exists now but is not trusted: doctor reports it.
    let doctor = client.ok("system.doctor", json!({})).await;
    assert_eq!(doctor["ca"]["exists"], true, "{doctor}");
    assert_eq!(doctor["ca"]["trusted"], "no", "{doctor}");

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

    // Start HTTP + TLS together.
    let http_port = free_port().await;
    let tls_port = free_port().await;
    let started = client.ok("proxy.start", json!({"port": http_port, "tls_port": tls_port})).await;
    assert_eq!(started["running"], true);
    assert_eq!(started["port"], http_port);
    assert_eq!(started["tls_port"], tls_port);
    // A second start is -32010.
    let (code, message) = client.err("proxy.start", json!({"port": free_port().await})).await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains("already running"), "{message}");

    let tls_config = tls_client_config(&config_dir.join("certs").join("ca.crt"));

    // HTTPS serves the same routes as HTTP, and the upstream sees
    // the https scheme.
    let (code, body) = https_get(&tls_config, tls_port, "web.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "static-marker-web");
    let (code, body) = https_get(&tls_config, tls_port, "api.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "https", "upstream should see x-forwarded-proto: https, got {body}");
    // Plain HTTP still works, and the upstream sees http there.
    let (code, body) = http_get(http_port, "web.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "static-marker-web");
    let (code, body) = http_get(http_port, "api.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "http", "upstream should see x-forwarded-proto: http, got {body}");

    // No leaf, no handshake: a linked-but-unsecured domain and an
    // unlinked domain both fail the handshake instead of being
    // served another domain's certificate.
    let error = tls_handshake(&tls_config, tls_port, "blog.test").await.unwrap_err();
    assert!(!error.is_empty(), "blog.test handshake should fail");
    let error = tls_handshake(&tls_config, tls_port, "stranger.test").await.unwrap_err();
    assert!(!error.is_empty(), "stranger.test handshake should fail");

    // Plain HTTP on the TLS port gets no HTTP response: the
    // handshake fails and the connection closes.
    let mut stream = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: web.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert!(
        !String::from_utf8_lossy(&buf).starts_with("HTTP/"),
        "plain HTTP on the TLS port must not get an HTTP response"
    );

    // Status while running, then stop: both ports close.
    let proxy_status = client.ok("proxy.status", json!({})).await;
    assert_eq!(proxy_status["running"], true);
    assert_eq!(proxy_status["port"], http_port);
    assert_eq!(proxy_status["tls_port"], tls_port);
    let stopped = client.ok("proxy.stop", json!({})).await;
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["port"], http_port);
    assert_eq!(stopped["tls_port"], tls_port);
    assert!(TcpStream::connect(("127.0.0.1", http_port)).await.is_err());
    assert!(TcpStream::connect(("127.0.0.1", tls_port)).await.is_err());
    let proxy_status = client.ok("proxy.status", json!({})).await;
    assert_eq!(proxy_status["running"], false);
    assert_eq!(proxy_status["tls_port"], Value::Null);

    // A taken TLS port fails the whole start: the HTTP listener is
    // dropped too, never left running on its own.
    let taken_tls = free_port().await;
    let _holder = TcpListener::bind(("127.0.0.1", taken_tls)).await.unwrap();
    let http_port2 = free_port().await;
    let (code, message) =
        client.err("proxy.start", json!({"port": http_port2, "tls_port": taken_tls})).await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains(&taken_tls.to_string()), "{message}");
    assert!(message.contains("Address already in use"), "{message}");
    assert!(
        TcpStream::connect(("127.0.0.1", http_port2)).await.is_err(),
        "HTTP listener must not survive a failed TLS bind"
    );
    drop(_holder);

    // TLS off: tls_port null disables the TLS listener, and the
    // proxy still serves HTTP.
    let http_port3 = free_port().await;
    let started = client.ok("proxy.start", json!({"port": http_port3, "tls_port": null})).await;
    assert_eq!(started["running"], true);
    assert_eq!(started["tls_port"], Value::Null);
    let (code, body) = http_get(http_port3, "web.test", "/").await;
    assert_eq!(code, 200);
    assert_eq!(body, "static-marker-web");
    let proxy_status = client.ok("proxy.status", json!({})).await;
    assert_eq!(proxy_status["tls_port"], Value::Null);
    client.ok("proxy.stop", json!({})).await;

    // Bad tls_port values are -32602.
    assert_eq!(
        client.err("proxy.start", json!({"port": free_port().await, "tls_port": 0})).await.0,
        -32602
    );
    assert_eq!(
        client.err("proxy.start", json!({"port": free_port().await, "tls_port": 70000})).await.0,
        -32602
    );

    // Live trust install/uninstall is opt-in (HERD_TEST_LIVE_TRUST=1):
    // with privilege these RPCs change the host trust store, so the
    // default test never touches it. In CI the calls fail -32010
    // before any mutation (no privilege), so the opt-in run is safe
    // there; on a privileged dev machine it is a deliberate choice.
    if std::env::var("HERD_TEST_LIVE_TRUST").is_ok_and(|value| value == "1") {
        live_trust_install_uninstall(&mut client).await;
    }

    client.ok("services.stop", json!({"name": "api"})).await;
    let _ = fs::remove_dir_all(&base);
}

/// The live trust install/uninstall shape, only called when
/// HERD_TEST_LIVE_TRUST=1 (see the call site). Without privilege
/// install fails -32010 with a clear message; with privilege it
/// really installs the CA, and doctor must report it trusted
/// until uninstall removes it again. Uninstall runs before the
/// doctor assertions, so a probe failure cannot leak an install.
async fn live_trust_install_uninstall(client: &mut Client) {
    let install = client.call("trust.install", json!({})).await;
    match install.error {
        Some(error) => {
            assert_eq!(error.code, -32010, "{}", error.message);
            assert!(trust_install_error_matches(&error.message), "{}", error.message);
        }
        None => {
            assert_eq!(install.result.unwrap()["installed"], true);
            let doctor = client.ok("system.doctor", json!({})).await;
            let uninstall = client.ok("trust.uninstall", json!({})).await;
            assert_eq!(doctor["ca"]["trusted"], "yes", "{doctor}");
            assert_eq!(uninstall["installed"], false);
            let doctor = client.ok("system.doctor", json!({})).await;
            assert_eq!(doctor["ca"]["trusted"], "no", "{doctor}");
        }
    }
    // Uninstall is idempotent: a second call after either path
    // above reports not installed instead of failing.
    let removed = client.ok("trust.uninstall", json!({})).await;
    assert_eq!(removed["installed"], false);
}

/// True when a trust install/uninstall error is the expected
/// no-privilege (or unsupported-store) shape, rather than an
/// unexpected failure. Pure over the message so it is
/// unit-testable without a trust store.
fn trust_install_error_matches(message: &str) -> bool {
    message.contains("update-ca-certificates")
        || message.contains("privilege")
        || message.contains("elevated")
        || message.contains("not implemented")
}

/// A silent TLS peer must not wedge `proxy.stop`: a handshake
/// task spawned after the shutdown signal used to wait forever
/// (its `changed()` never fired), so `stop` never returned.
/// Several attempts: one attempt only races the shutdown signal
/// about half the time, so a single green run proves nothing.
#[tokio::test]
async fn silent_tls_peer_does_not_block_proxy_stop() {
    if herd_daemon::runtimes::find_program("openssl", &herd_daemon::runtimes::path_dirs()).is_none()
    {
        eprintln!("skipping silent-TLS stop test: openssl not found");
        return;
    }
    let base = std::env::temp_dir().join(format!("herd-tls-stop-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let web = base.join("web");
    fs::create_dir_all(web.join("public")).unwrap();
    fs::write(web.join("public").join("index.html"), "static-marker-web").unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;
    client.ok("projects.link", json!({"path": web, "domain": "web"})).await;
    client.ok("domains.secure", json!({"domain": "web.test"})).await;

    for attempt in 0..8 {
        let http_port = free_port().await;
        let tls_port = free_port().await;
        let started =
            client.ok("proxy.start", json!({"port": http_port, "tls_port": tls_port})).await;
        assert_eq!(started["running"], true, "attempt {attempt}: {started}");
        // Burst silent peers on both listeners while stop runs,
        // and hold them until stop returns: dropping a peer would
        // unblock its handshake with an error and hide the hang.
        // The burst keeps connections queued in the accept queue,
        // so the accept loop's `select!` has a live accept branch
        // racing the ready shutdown branch; a connection accepted
        // after the shutdown signal is the one that used to hang
        // the drain.
        let flood = tokio::spawn(async move {
            // Concurrent connects, so the SYNs land as one burst
            // the accept loop needs real time to drain: a
            // sequential flood is accepted as fast as it connects
            // and leaves nothing queued at the shutdown moment.
            let mut joins = tokio::task::JoinSet::new();
            for i in 0..400 {
                let port = if i % 2 == 0 { tls_port } else { http_port };
                joins.spawn(async move { TcpStream::connect(("127.0.0.1", port)).await.ok() });
            }
            let mut held = Vec::new();
            while let Some(joined) = joins.join_next().await {
                if let Ok(Some(stream)) = joined {
                    held.push(stream);
                }
            }
            held
        });
        // Let the burst build a backlog before signalling stop.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut stop_client = Client::connect(port).await;
        let stopped =
            tokio::time::timeout(Duration::from_secs(8), stop_client.call("proxy.stop", json!({})))
                .await;
        let held = flood.await.unwrap();
        let response = stopped
            .unwrap_or_else(|_| panic!("attempt {attempt}: proxy.stop hung with silent TLS peers"));
        drop(held);
        assert!(response.error.is_none(), "attempt {attempt}: {:?}", response.error);
        assert_eq!(response.result.unwrap()["running"], false, "attempt {attempt}");
        assert!(
            TcpStream::connect(("127.0.0.1", tls_port)).await.is_err(),
            "attempt {attempt}: TLS port still open after stop"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", http_port)).await.is_err(),
            "attempt {attempt}: HTTP port still open after stop"
        );
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn trust_install_error_message_matches_every_platform() {
    assert!(trust_install_error_matches(
        "cannot copy the Herd CA: Permission denied. Trust install needs privilege: run as root"
    ));
    assert!(trust_install_error_matches(
        "update-ca-certificates was not found; this machine does not use the Debian CA store"
    ));
    assert!(trust_install_error_matches(
        "Trust install needs an elevated PowerShell: run PowerShell as Administrator"
    ));
    assert!(trust_install_error_matches("CA trust install is not implemented for this OS yet"));
    assert!(!trust_install_error_matches("something else went wrong"));
}
