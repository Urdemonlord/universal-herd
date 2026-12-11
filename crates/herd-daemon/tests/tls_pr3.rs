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

/// How long one RPC may take before the test gives up instead of
/// hanging forever on a daemon that never answers (M-35). 30s is
/// generous for key generation and proxy starts; a silent daemon
/// must still fail the test instead of wedging the suite.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

impl Client {
    async fn connect(port: u16) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (read, write) = stream.into_split();
        Self { stream: write, reader: BufReader::new(read), next_id: 1 }
    }

    async fn call(&mut self, method: &str, params: Value) -> Response {
        self.call_with_timeout(method, params, CALL_TIMEOUT).await.unwrap_or_else(|_| {
            panic!(
                "{method} timed out after {}s waiting for a daemon response",
                CALL_TIMEOUT.as_secs()
            )
        })
    }

    /// The same exchange with an explicit deadline, returning the
    /// timeout instead of panicking so tests can assert on it.
    async fn call_with_timeout(
        &mut self,
        method: &str,
        params: Value,
        deadline: Duration,
    ) -> Result<Response, tokio::time::error::Elapsed> {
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
        tokio::time::timeout(deadline, async {
            self.stream.write_all(&bytes).await.unwrap();
            let mut line = String::new();
            self.reader.read_line(&mut line).await.unwrap();
            serde_json::from_str(&line).unwrap()
        })
        .await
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

/// A temp dir that is removed on drop, including when a test
/// panics: the PID-based dirs this replaces were only removed on
/// the happy path, so a mid-test panic left CA and leaf private
/// keys behind in the temp dir. The name is exclusive (pid +
/// timestamp + a counter), so a stale dir from an earlier run can
/// never be mistaken for this run's dir.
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

/// A loopback port held bound until both ports of a pair are
/// chosen. `free_port` binds port 0 and releases immediately, so
/// the allocator can hand the same port back twice and the second
/// bind in `proxy.start` fails; holding both reservations until
/// both ports are known keeps them distinct. Release both just
/// before `proxy.start`.
struct ReservedPort {
    listener: Option<TcpListener>,
    port: u16,
}

impl ReservedPort {
    async fn reserve() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        Self { listener: Some(listener), port }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn release(mut self) -> u16 {
        drop(self.listener.take());
        self.port
    }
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
/// Returns the typed `rustls::Error` on failure, so the caller
/// can tell a server alert (no leaf for the name) apart from a
/// client-side certificate validation failure: both used to
/// collapse into the same error string.
async fn tls_handshake(
    config: &Arc<ClientConfig>,
    port: u16,
    sni: &str,
) -> Result<TlsStream<TcpStream>, rustls::Error> {
    let connector = TlsConnector::from(Arc::clone(config));
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| rustls::Error::General(format!("TCP connect failed: {error}")))?;
    let name = ServerName::try_from(sni.to_string())
        .map_err(|error| rustls::Error::General(format!("invalid SNI name {sni}: {error}")))?;
    // tokio-rustls wraps the rustls failure as the inner error of
    // an io::Error; unwrap it so the caller can match on the typed
    // error. A genuine transport failure has no rustls error
    // inside and stays General.
    connector.connect(name, stream).await.map_err(|error| match error.into_inner() {
        Some(inner) => match inner.downcast::<rustls::Error>() {
            Ok(rustls_error) => *rustls_error,
            Err(inner) => rustls::Error::General(format!("TLS handshake failed: {inner}")),
        },
        None => rustls::Error::General("TLS handshake failed".into()),
    })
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
    // The guard owns the temp dir: it is removed on drop even if
    // an assert panics mid-test, so no CA or leaf key is left
    // behind. Everything below uses `base` borrowed from it.
    let dir_guard = TempDirGuard::new("herd-tls-pr3-test");
    let base = dir_guard.path().clone();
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
    assert_eq!(status["protocol"], "1.19");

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

    // Start HTTP + TLS together. Both reservations are held
    // until both ports are chosen, so the allocator cannot hand
    // the same port back twice; they are released just before
    // the start below.
    let http_reserved = ReservedPort::reserve().await;
    let tls_reserved = ReservedPort::reserve().await;
    assert_ne!(
        http_reserved.port(),
        tls_reserved.port(),
        "reserved HTTP and TLS ports must differ"
    );
    let http_port = http_reserved.release();
    let tls_port = tls_reserved.release();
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
    // served another domain's certificate. The failure must be a
    // server alert: the server has no leaf for these names, so it
    // refuses the handshake itself. A client-side certificate
    // validation error is a different error and must not satisfy
    // this assert.
    for name in ["blog.test", "stranger.test"] {
        let error = tls_handshake(&tls_config, tls_port, name).await.unwrap_err();
        assert!(
            matches!(error, rustls::Error::AlertReceived(_)),
            "{name} handshake should fail with a server alert, got {error:?}"
        );
    }

    // Discriminator: a client trusting an unrelated CA fails the
    // same handshake with a validation error, not a server alert.
    // This proves the assert above would catch a client-side
    // failure instead of mistaking it for the server refusing.
    let other_ca_key = base.join("other-ca.key");
    let other_ca_crt = base.join("other-ca.crt");
    let openssl = std::process::Command::new("openssl")
        .arg("req")
        .args(["-x509", "-newkey", "rsa:2048"])
        .arg("-keyout")
        .arg(&other_ca_key)
        .arg("-out")
        .arg(&other_ca_crt)
        .args(["-days", "1", "-nodes", "-subj", "/CN=Other Test CA"])
        .output()
        .unwrap();
    assert!(openssl.status.success(), "openssl could not create the unrelated CA");
    let other_config = tls_client_config(&other_ca_crt);
    let error = tls_handshake(&other_config, tls_port, "web.test").await.unwrap_err();
    assert!(
        matches!(error, rustls::Error::InvalidCertificate(_)),
        "web.test with an unrelated CA should fail client validation, got {error:?}"
    );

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
    // The temp dir (CA + leaf keys) is removed by `dir_guard` on
    // drop, including on a mid-test panic.
}

/// Whether the host trust store already holds a Herd CA before
/// this test runs. Installing would overwrite a developer's own CA
/// and uninstalling would delete it, so the live test stays out:
/// it may only install a CA it created itself. The destination is
/// the one `install_ca_trust` / `uninstall_ca_trust` use per OS.
///
/// Returns `Some(true)` when a Herd CA is confirmed present,
/// `Some(false)` only on a confirmed absence, and `None` when the
/// store could not be queried at all (R3N-19). A failed query must
/// never collapse into "absent": on Windows the test would then
/// install and uninstall by subject, deleting the developer's own
/// Herd CA. The caller skips the test on `None`.
fn live_trust_dest_preexists() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        // `is_file` has no query-failure mode: a missing anchor
        // file is a confirmed absence.
        Some(std::path::Path::new("/usr/local/share/ca-certificates/herd-ca.crt").is_file())
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("security")
            .args(["find-certificate", "-c", "Herd Local CA", "/Library/Keychains/System.keychain"])
            .output();
        match output {
            Err(_) => None,
            Ok(output) if output.status.success() => Some(true),
            // `security find-certificate` exits non-zero when no
            // matching certificate exists; that, and only that,
            // is a confirmed absence. Any other failure (locked
            // keychain, bad path, ...) leaves the store unknown.
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.contains("could not be found") { Some(false) } else { None }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        // Any Herd CA in the Local Machine Root store counts: the
        // test cannot tell whose it is, so it stays out.
        let list = "$ErrorActionPreference = 'Stop'; $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine'); $store.Open('ReadOnly'); $store.Certificates | Where-Object { $_.Subject -eq 'CN=Herd Local CA' } | Select-Object -ExpandProperty Thumbprint";
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", list])
            .output()
        {
            // No match prints nothing and still exits 0: that is
            // the only confirmed absence. A spawn failure or a
            // non-zero exit is an unanswered query, not an empty
            // store.
            Err(_) => None,
            Ok(output) if !output.status.success() => None,
            Ok(output) => Some(!output.stdout.is_empty()),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Some(false)
    }
}

/// The doctor checks after a live install, as a `Result` instead
/// of asserts: the caller runs `trust.uninstall` before
/// propagating a failure, so a failing doctor response cannot
/// leave the test CA in the host trust store.
async fn check_live_trust_after_install(client: &mut Client) -> Result<(), String> {
    let doctor = client.call("system.doctor", json!({})).await;
    if let Some(error) = doctor.error {
        return Err(format!("system.doctor failed after live install: {error:?}"));
    }
    let doctor = doctor.result.unwrap();
    if doctor["ca"]["trusted"] != "yes" {
        return Err(format!("doctor should report the installed CA trusted: {doctor}"));
    }
    Ok(())
}

/// The live trust install/uninstall shape, only called when
/// HERD_TEST_LIVE_TRUST=1 (see the call site). Without privilege
/// install fails -32010 with a clear message; with privilege it
/// really installs the CA, and doctor must report it trusted
/// until uninstall removes it again. Uninstall runs before the
/// doctor assertions, so a probe failure cannot leak an install.
async fn live_trust_install_uninstall(client: &mut Client) {
    // Never touch a store that already holds a Herd CA: that CA
    // belongs to the developer's own daemon, and this test would
    // overwrite it on install and delete it on uninstall. And
    // never touch a store whose contents could not be confirmed:
    // an unanswered query is not an empty store (R3N-19).
    match live_trust_dest_preexists() {
        Some(true) => {
            eprintln!("skipping live trust test: a Herd CA is already in the host trust store");
            return;
        }
        Some(false) => {}
        None => {
            eprintln!(
                "skipping live trust test: could not query the host trust store, refusing to guess it is empty"
            );
            return;
        }
    }
    let install = client.call("trust.install", json!({})).await;
    match install.error {
        Some(error) => {
            assert_eq!(error.code, -32010, "{}", error.message);
            if !trust_install_error_matches(&error.message) {
                // An unexpected failure: the anchor may already
                // have been copied before the updater failed, so
                // try to remove whatever the install left behind
                // before failing, instead of leaving a test CA in
                // the host store (M-37).
                let cleanup = client.call("trust.uninstall", json!({})).await;
                panic!(
                    "unexpected trust.install failure: {}. Cleanup uninstall: {}",
                    error.message,
                    cleanup.error.map_or("ok".to_string(), |e| format!("{e:?}")),
                );
            }
            // A confirmed pre-mutation failure (no privilege, or
            // an unsupported store): install refused before
            // copying or registering anything, so there is
            // nothing to uninstall. Do NOT assert uninstall
            // idempotence here: since R2B-10 uninstall always
            // refreshes the bundle, and without privilege that
            // refresh fails (R3N-20).
            //
            // One exception: when the failure came from the
            // updater step itself, the anchor may already have
            // been copied before the updater ran, so try the
            // cleanup and report its outcome instead of silently
            // accepting the failure. The cleanup is best-effort:
            // it refreshes the bundle too, so without privilege
            // it fails the same way, and that is reported, not
            // asserted.
            if trust_install_may_have_mutated(&error.message) {
                let cleanup = client.call("trust.uninstall", json!({})).await;
                eprintln!(
                    "live trust install failed after a possible copy; cleanup uninstall: {}",
                    cleanup.error.map_or("ok".to_string(), |e| format!("{e:?}")),
                );
            } else {
                eprintln!("live trust install refused as expected: {}", error.message);
            }
            return;
        }
        None => {
            assert_eq!(install.result.unwrap()["installed"], true);
            // Capture the doctor outcome without asserting, then
            // uninstall, then report: `client.ok` panics on an RPC
            // error, and that panic would skip the uninstall and
            // leave the test CA in the host store.
            let checks = check_live_trust_after_install(client).await;
            // C-5: same pattern as the doctor check above: do not
            // assert the first uninstall and panic with the CA
            // still installed. Retry the cleanup first (uninstall
            // is idempotent), and only report failure once the
            // retries are exhausted.
            let mut uninstall = client.call("trust.uninstall", json!({})).await;
            for _ in 0..2 {
                if uninstall.error.is_none() {
                    break;
                }
                uninstall = client.call("trust.uninstall", json!({})).await;
            }
            assert!(uninstall.error.is_none(), "trust.uninstall failed: {:?}", uninstall.error);
            assert_eq!(uninstall.result.unwrap()["installed"], false);
            checks.unwrap();
            let doctor = client.ok("system.doctor", json!({})).await;
            assert_eq!(doctor["ca"]["trusted"], "no", "{doctor}");
        }
    }
    // Uninstall is idempotent, but only on this path: install
    // really ran and its uninstall really succeeded, so a second
    // call reports not installed instead of failing.
    let removed = client.ok("trust.uninstall", json!({})).await;
    assert_eq!(removed["installed"], false);
}

/// True when a trust install/uninstall error is the expected
/// no-privilege (or unsupported-store) shape, rather than an
/// unexpected failure. Only the part of the message before the
/// appended "Trust install needs ..." advice is matched: that
/// advice always mentions privilege/elevation, so matching the
/// whole message would accept any updater failure, including a
/// copy that succeeded followed by a broken updater (M-37).
/// Pure over the message so it is unit-testable without a trust
/// store.
fn trust_install_error_matches(message: &str) -> bool {
    let head = message.split("Trust install needs").next().unwrap_or(message);
    let lower = head.to_ascii_lowercase();
    ["denied", "not permitted", "user interaction is not allowed", "not found", "not implemented"]
        .iter()
        .any(|pattern| lower.contains(pattern))
}

/// True when an install error may have left the anchor behind:
/// the failure came from the updater step, which runs after the
/// copy (Linux `update-ca-certificates`, macOS
/// `add-trusted-cert`, Windows `Import-Certificate`). A missing
/// updater is a pre-flight refusal before any copy, so it is not
/// a mutation even though it names the updater.
fn trust_install_may_have_mutated(message: &str) -> bool {
    let head = message.split("Trust install needs").next().unwrap_or(message);
    let lower = head.to_ascii_lowercase();
    if lower.contains("not found") {
        return false;
    }
    lower.contains("update-ca-certificates")
        || lower.contains("add-trusted-cert")
        || lower.contains("import-certificate")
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
    let dir_guard = TempDirGuard::new("herd-tls-stop-test");
    let base = dir_guard.path().clone();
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
        // Both reservations are held until both ports are chosen,
        // so the allocator cannot hand the same port back twice;
        // they are released just before the start below.
        let http_reserved = ReservedPort::reserve().await;
        let tls_reserved = ReservedPort::reserve().await;
        assert_ne!(
            http_reserved.port(),
            tls_reserved.port(),
            "reserved HTTP and TLS ports must differ"
        );
        let http_port = http_reserved.release();
        let tls_port = tls_reserved.release();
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
        // Report a stop timeout at once: awaiting the flood first
        // would let a still-pending connect hold the report past
        // the 8 second budget. On success, hold the peers until
        // the stop response arrived (dropping them earlier would
        // unblock their handshakes and hide a hang), then let the
        // flood finish draining.
        let response = match stopped {
            Ok(response) => response,
            Err(_) => {
                flood.abort();
                panic!("attempt {attempt}: proxy.stop hung with silent TLS peers");
            }
        };
        let held = flood.await.unwrap();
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
    // The temp dir is removed by `dir_guard` on drop, including
    // on a mid-test panic.
}

#[test]
fn temp_dir_guard_removes_dir_on_panic() {
    // The guard exists so a mid-test panic cannot leave CA and
    // leaf keys behind: prove the removal happens on unwind, not
    // only on the happy path.
    let path = {
        let guard = TempDirGuard::new("herd-tls-guard-proof");
        let path = guard.path().clone();
        assert!(path.is_dir());
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = guard;
            panic!("intentional panic to prove the guard cleans up");
        }));
        path
    };
    assert!(!path.exists(), "temp dir must be removed after a panic");
}

#[test]
fn trust_install_error_message_matches_every_platform() {
    assert!(trust_install_error_matches(
        "cannot copy the Herd CA: Permission denied. Trust install needs privilege: run as root"
    ));
    assert!(trust_install_error_matches(
        "update-ca-certificates was not found; this machine does not use the Debian CA store"
    ));
    // The Windows advice alone is not evidence: the underlying
    // error must name the denial. A real import failure carries
    // it before the advice.
    assert!(trust_install_error_matches(
        "powershell -NoProfile -Command Import-Certificate failed: Access is denied. Trust install needs an elevated PowerShell: run PowerShell as Administrator"
    ));
    assert!(trust_install_error_matches("CA trust install is not implemented for this OS yet"));
    assert!(!trust_install_error_matches("something else went wrong"));
    // M-37: an updater failure for a non-privilege reason must
    // NOT match, even though the appended advice mentions
    // privilege and update-ca-certificates. The old matcher
    // accepted this and the test passed with no install verified.
    assert!(!trust_install_error_matches(
        "update-ca-certificates failed: exit status 1. Trust install needs privilege: run `sudo update-ca-certificates` yourself"
    ));
    assert!(!trust_install_error_matches(
        "security add-trusted-cert failed: CSSMERR_TP_INVALID_CERTIFICATE. Trust install needs privilege: run as root"
    ));
}

#[test]
fn trust_install_may_have_mutated_marks_only_post_copy_failures() {
    // Copy failure: nothing was written yet.
    assert!(!trust_install_may_have_mutated(
        "cannot copy the Herd CA: Permission denied. Trust install needs privilege: run as root"
    ));
    // Missing updater: a pre-flight refusal before any copy.
    assert!(!trust_install_may_have_mutated(
        "update-ca-certificates was not found; this machine does not use the Debian CA store"
    ));
    // Updater ran after the copy: the anchor may be in place.
    assert!(trust_install_may_have_mutated(
        "update-ca-certificates failed: Permission denied. Trust install needs privilege: run `sudo update-ca-certificates` yourself"
    ));
    assert!(trust_install_may_have_mutated(
        "security add-trusted-cert failed: User interaction is not allowed. Trust install needs privilege: run as root"
    ));
}

/// M-35: a daemon that accepts the connection but never answers
/// must surface as a timeout, not hang the test forever. The
/// production `call` panics on timeout, so the test exercises
/// `call_with_timeout` with a short deadline against a blackhole
/// listener.
#[tokio::test]
async fn client_call_times_out_on_a_silent_daemon() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Accept and hold the connection open without ever replying,
    // like a wedged daemon. (Dropping the accepted stream would
    // reset the connection instead, and the write would fail
    // before any timeout could fire.)
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(stream);
        }
    });
    let mut client = Client::connect(port).await;
    let result =
        client.call_with_timeout("system.status", json!({}), Duration::from_millis(200)).await;
    assert!(result.is_err(), "a silent daemon must time out, got {result:?}");
}
