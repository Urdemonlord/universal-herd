//! `system.shutdown` stops a real daemon process. This lives in the
//! CLI package (not `herd-daemon`'s tests) so it can use
//! `env!("CARGO_BIN_EXE_herd")`: the old location hard-coded
//! `../../target/debug`, which missed the binary entirely under a
//! different `CARGO_TARGET_DIR` (M-16).
//!
//! A real process (not the in-process `serve`, whose exit would kill
//! the test binary): spawn the `herd` binary with a temp config dir,
//! shut it down over RPC, and prove the process exits and the port
//! closes.

use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

struct Client {
    stream: tokio::net::tcp::OwnedWriteHalf,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    next_id: u64,
    token: String,
}

impl Client {
    async fn connect_with_token(port: u16, token: String) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (read, write) = stream.into_split();
        Self { stream: write, reader: BufReader::new(read), next_id: 1, token }
    }

    async fn call(&mut self, method: &str, params: Value) -> Response {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            jsonrpc: "2.0".into(),
            id: json!(id),
            method: method.into(),
            params,
            token: Some(self.token.clone()),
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
}

/// One poll attempt for the daemon token file: `Some` only when the
/// file exists AND holds a non-empty token. The daemon creates the
/// file empty first (`create_new`) and writes the token after, so a
/// bare "read succeeded" check races: it breaks on the empty file
/// and the caller then fails on a healthy daemon.
fn read_token_if_ready(token_path: &Path) -> Option<String> {
    let contents = fs::read_to_string(token_path).ok()?;
    let token = contents.trim().to_string();
    if token.is_empty() { None } else { Some(token) }
}

#[tokio::test]
async fn system_shutdown_stops_real_daemon() {
    assert!(
        TcpStream::connect("127.0.0.1:47831").await.is_err(),
        "a daemon is already running on 127.0.0.1:47831; stop it before running this test"
    );
    // Cargo builds this package's binary for its integration tests
    // and hands its path over, whatever CARGO_TARGET_DIR is set to.
    let herd = env!("CARGO_BIN_EXE_herd");
    assert!(Path::new(herd).is_file(), "herd binary not built at {herd}");
    let base = std::env::temp_dir().join(format!("herd-shutdown-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    let child = tokio::process::Command::new(herd)
        .arg("daemon")
        .env("HERD_CONFIG_DIR", &config_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("failed to spawn herd daemon");
    // Kill the child if any later assertion panics, so a failed run
    // never leaves a daemon behind on port 47831.
    struct ChildGuard(tokio::process::Child);
    impl ChildGuard {
        fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            self.0.try_wait()
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.start_kill();
        }
    }
    let mut child = ChildGuard(child);
    // Wait for the token file (the daemon writes it at startup) and
    // for the port to answer (the token is written before bind).
    // Poll until the token is non-empty: the daemon creates the file
    // empty first (`create_new`) and writes the token after
    // (`load_or_create_token`), so breaking on the first successful
    // read races with the empty file and fails a healthy daemon.
    let token_path = config_dir.join("daemon.token");
    let mut token = String::new();
    for _ in 0..50 {
        if let Some(ready) = read_token_if_ready(&token_path) {
            token = ready;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!token.is_empty(), "daemon did not write daemon.token in 5s");
    for _ in 0..50 {
        if TcpStream::connect("127.0.0.1:47831").await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut client = Client::connect_with_token(47831, token).await;
    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["status"], "running");
    // Guard against a stale binary: a filtered `cargo test` run does
    // not rebuild the `herd` binary, so an old one would fail the
    // shutdown call with -32601 instead of this clear message.
    // This literal tracks `PROTOCOL_VERSION` (1.12 since managed
    // databases v2, `.env` wiring); bump it with every protocol bump.
    assert_eq!(
        status["protocol"], "1.20",
        "stale herd binary: rebuild it with `cargo build -p herd` first"
    );
    let result = client.ok("system.shutdown", json!({})).await;
    assert_eq!(result["shutdown"], true);
    // The process must exit on its own within 5 seconds.
    let mut exited = false;
    for _ in 0..50 {
        if let Ok(Some(status)) = child.try_wait() {
            assert!(status.success(), "daemon exited with {status}");
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(exited, "daemon did not exit within 5s of system.shutdown");
    assert!(
        TcpStream::connect("127.0.0.1:47831").await.is_err(),
        "port 47831 still listening after shutdown"
    );
    let _ = fs::remove_dir_all(&base);
}
