//! Regression tests for CodeRabbit PR #13 findings #1 and #2:
//! a failed `domains.unsecure` / re-`domains.secure` must not destroy
//! the certificate pair that was working before the call.
//!
//! Save failure is forced by replacing `state.json` with a directory:
//! `StateStore::save` writes its temp file fine, then the rename over
//! the directory fails, while certificate creation (which only writes
//! under `certs/`) keeps working. The in-memory state rolls back via
//! `StateStore::apply`, so the file pair is what decides the verdict.

use herd_daemon::{DaemonState, serve};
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

struct Fixture {
    base: std::path::PathBuf,
    config_dir: std::path::PathBuf,
    client: Client,
}

impl Fixture {
    async fn start(tag: &str) -> Self {
        let base =
            std::env::temp_dir().join(format!("herd-cert-state-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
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
        Self { base, config_dir, client }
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

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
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
    let key_before = fs::read(certs.join("myapp.test.key")).unwrap();
    let crt_before = fs::read(certs.join("myapp.test.crt")).unwrap();

    let saved = fx.break_state_save();
    assert_eq!(
        fx.client.err_code("domains.unsecure", json!({"domain": "myapp.test"})).await,
        -32010
    );
    // The files must survive the failed save: the record is still
    // there, so `domains.list` must still report the domain secured.
    assert_eq!(fs::read(certs.join("myapp.test.key")).unwrap(), key_before);
    assert_eq!(fs::read(certs.join("myapp.test.crt")).unwrap(), crt_before);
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
    assert!(!certs.join("myapp.test.key").exists());
    assert!(!certs.join("myapp.test.crt").exists());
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
    let key_before = fs::read(certs.join("myapp.test.key")).unwrap();
    let crt_before = fs::read(certs.join("myapp.test.crt")).unwrap();

    let saved = fx.break_state_save();
    assert_eq!(fx.client.err_code("domains.secure", json!({"domain": "myapp.test"})).await, -32010);
    // The previous pair must be byte-identical: it was working before
    // the call, and the failed re-secure must not destroy it.
    assert_eq!(fs::read(certs.join("myapp.test.key")).unwrap(), key_before);
    assert_eq!(fs::read(certs.join("myapp.test.crt")).unwrap(), crt_before);
    let listed = fx.client.ok("domains.list", json!({})).await;
    let domain =
        listed["domains"].as_array().unwrap().iter().find(|d| d["domain"] == "myapp.test").unwrap();
    assert_eq!(domain["secured"], true);

    // Repair the state file: the retry now succeeds with a fresh pair.
    fx.repair_state_save(&saved);
    fx.client.ok("domains.secure", json!({"domain": "myapp.test"})).await;
    assert_ne!(fs::read(certs.join("myapp.test.key")).unwrap(), key_before);
    assert_ne!(fs::read(certs.join("myapp.test.crt")).unwrap(), crt_before);
}
