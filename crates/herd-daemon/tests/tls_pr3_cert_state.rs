//! Regression tests for CodeRabbit PR #13 findings #1 and #2:
//! a failed `domains.unsecure` / re-`domains.secure` must not destroy
//! the certificate pair that was working before the call.
//!
//! Save failure is forced by replacing `state.json` with a directory:
//! `StateStore::save` writes its temp file fine, then the rename over
//! the directory fails, while certificate creation (which only writes
//! under `certs/`) keeps working. The in-memory state rolls back via
//! `StateStore::apply`, so the file pair is what decides the verdict.

use herd_daemon::{
    DaemonState,
    certs::{leaf_crt_path, leaf_key_path},
    serve,
};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, sync::Arc};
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

    async fn err_code(&mut self, method: &str, params: Value) -> i32 {
        let response = self.call(method, params).await;
        response.error.expect("expected an error").code
    }
}

fn openssl_present() -> bool {
    std::process::Command::new("openssl").arg("version").output().is_ok()
}

/// A temp dir that is removed on drop, including when a test
/// panics. `Fixture::start` used to create the dir and run
/// `client.ok` calls that can panic before the `Fixture` (and
/// its `Drop`) existed, leaving CA keys behind in the temp dir.
/// The guard is created first and moved into the fixture only
/// after setup succeeds, so it always cleans up. The name is
/// exclusive (pid + timestamp + a counter), so a stale dir from
/// an earlier run can never be mistaken for this run's dir.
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

struct Fixture {
    config_dir: std::path::PathBuf,
    client: Client,
    // Declared last so it drops last, after the client: the dir
    // must outlive every RPC the fixture makes. Only read for its
    // `Drop`, never for its value.
    _guard: TempDirGuard,
}

impl Fixture {
    async fn start(tag: &str) -> Self {
        // The guard exists before any setup that can panic, and
        // moves into the fixture once setup succeeds.
        let guard = TempDirGuard::new(&format!("herd-cert-state-test-{tag}"));
        let base = guard.path().clone();
        let config_dir = base.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let web = base.join("web");
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("package.json"), "{}").unwrap();

        let state = DaemonState::load(&config_dir).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve_state = Arc::clone(&state);
        tokio::spawn(async move {
            serve(listener, serve_state, "test-token".to_string()).await.unwrap();
        });
        let mut client = Client::connect(port).await;
        client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
        client.ok("domains.secure", json!({"domain": "myapp.test"})).await;
        Self { config_dir, client, _guard: guard }
    }

    /// Make every state save fail (rename over a directory) and keep
    /// the previous state text, so the fixture can be repaired after
    /// the failing call. Returns the saved state text.
    fn break_state_save(&self) -> String {
        let state_path = self.config_dir.join("state.json");
        let text = fs::read_to_string(&state_path).unwrap();
        fs::remove_file(&state_path).unwrap();
        fs::create_dir(&state_path).unwrap();
        text
    }

    fn repair_state_save(&self, text: &str) {
        let state_path = self.config_dir.join("state.json");
        fs::remove_dir(&state_path).unwrap();
        fs::write(&state_path, text).unwrap();
    }
}

// No manual `Drop` for `Fixture`: the `TempDirGuard` field owns
// the temp dir and removes it, including on a mid-test panic.

#[test]
fn temp_dir_guard_removes_dir_on_panic() {
    // The guard exists so a mid-test panic cannot leave CA keys
    // behind: prove the removal happens on unwind, not only on
    // the happy path.
    let path = {
        let guard = TempDirGuard::new("herd-cert-state-guard-proof");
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

/// #1: unsecure whose record save fails must leave the pair in place,
/// so the domain stays secured and the operation can be retried.
#[tokio::test]
async fn unsecure_failure_preserves_certificate_files() {
    if !openssl_present() {
        return;
    }
    let mut fx = Fixture::start("unsecure").await;
    let certs = fx.config_dir.join("certs");
    let key_before = fs::read(leaf_key_path(&certs, "myapp.test")).unwrap();
    let crt_before = fs::read(leaf_crt_path(&certs, "myapp.test")).unwrap();

    let saved = fx.break_state_save();
    assert_eq!(
        fx.client.err_code("domains.unsecure", json!({"domain": "myapp.test"})).await,
        -32010
    );
    // The files must survive the failed save: the record is still
    // there, so `domains.list` must still report the domain secured.
    assert_eq!(fs::read(leaf_key_path(&certs, "myapp.test")).unwrap(), key_before);
    assert_eq!(fs::read(leaf_crt_path(&certs, "myapp.test")).unwrap(), crt_before);
    let listed = fx.client.ok("domains.list", json!({})).await;
    let domain =
        listed["domains"].as_array().unwrap().iter().find(|d| d["domain"] == "myapp.test").unwrap();
    assert_eq!(domain["secured"], true);

    // Repair the state file: the retry now succeeds.
    fx.repair_state_save(&saved);
    assert_eq!(
        fx.client.ok("domains.unsecure", json!({"domain": "myapp.test"})).await["secured"],
        false
    );
    assert!(!leaf_key_path(&certs, "myapp.test").exists());
    assert!(!leaf_crt_path(&certs, "myapp.test").exists());
}

/// #2: a re-secure whose record save fails must leave the previous
/// pair in place, so the domain keeps serving its old certificate.
#[tokio::test]
async fn resecure_failure_preserves_previous_certificate() {
    if !openssl_present() {
        return;
    }
    let mut fx = Fixture::start("resecure").await;
    let certs = fx.config_dir.join("certs");
    let key_before = fs::read(leaf_key_path(&certs, "myapp.test")).unwrap();
    let crt_before = fs::read(leaf_crt_path(&certs, "myapp.test")).unwrap();

    let saved = fx.break_state_save();
    assert_eq!(fx.client.err_code("domains.secure", json!({"domain": "myapp.test"})).await, -32010);
    // The previous pair must be byte-identical: it was working before
    // the call, and the failed re-secure must not destroy it.
    assert_eq!(fs::read(leaf_key_path(&certs, "myapp.test")).unwrap(), key_before);
    assert_eq!(fs::read(leaf_crt_path(&certs, "myapp.test")).unwrap(), crt_before);
    let listed = fx.client.ok("domains.list", json!({})).await;
    let domain =
        listed["domains"].as_array().unwrap().iter().find(|d| d["domain"] == "myapp.test").unwrap();
    assert_eq!(domain["secured"], true);

    // Repair the state file: the retry now succeeds with a fresh pair.
    fx.repair_state_save(&saved);
    fx.client.ok("domains.secure", json!({"domain": "myapp.test"})).await;
    assert_ne!(fs::read(leaf_key_path(&certs, "myapp.test")).unwrap(), key_before);
    assert_ne!(fs::read(leaf_crt_path(&certs, "myapp.test")).unwrap(), crt_before);
}
