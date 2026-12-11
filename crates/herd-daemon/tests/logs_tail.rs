//! Live tail integration: a fake service writes log lines in
//! stages, `services.logs` with a byte offset returns each line
//! exactly once. Unix-only: the fake is a shell script.

#![cfg(unix)]

use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};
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

    async fn ok(&mut self, method: &str, params: Value) -> Value {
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
        tokio::time::timeout(Duration::from_secs(30), self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        let response: Response = serde_json::from_str(&line).unwrap();
        assert!(response.error.is_none(), "{method} failed: {:?}", response.error);
        response.result.unwrap()
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "herd-logs-tail-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_offset_poll_returns_each_line_once() {
    let guard = TempDirGuard::new();
    let config_dir = guard.path.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let script = guard.path.join("writer.sh");
    fs::write(&script, "#!/bin/sh\necho first\necho second\nsleep 1\necho third\nsleep 30\n")
        .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    client
        .ok("services.create", json!({"name": "writer", "command": script.to_string_lossy()}))
        .await;
    client.ok("services.start", json!({"name": "writer"})).await;

    // Wait for the first two lines, then take the tail snapshot.
    let mut first = Value::Null;
    for _ in 0..100 {
        first = client.ok("services.logs", json!({"name": "writer", "lines": 100})).await;
        if first["lines"].as_array().is_some_and(|lines| lines.len() >= 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(first["lines"], json!(["first", "second"]));
    assert_eq!(first["truncated"], json!(false));
    let mut offset = first["next_offset"].as_u64().unwrap();
    assert!(offset > 0);

    // Poll until "third" arrives. It must arrive exactly once.
    let mut seen: Vec<String> = Vec::new();
    for _ in 0..100 {
        let next = client.ok("services.logs", json!({"name": "writer", "offset": offset})).await;
        assert_eq!(next["truncated"], json!(false));
        offset = next["next_offset"].as_u64().unwrap();
        for line in next["lines"].as_array().unwrap() {
            seen.push(line.as_str().unwrap().to_string());
        }
        if seen.iter().any(|line| line == "third") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(seen, ["third"]);

    // One more poll: nothing new, no duplicates.
    let next = client.ok("services.logs", json!({"name": "writer", "offset": offset})).await;
    assert_eq!(next["lines"], json!([]));

    client.ok("services.stop", json!({"name": "writer"})).await;
}
