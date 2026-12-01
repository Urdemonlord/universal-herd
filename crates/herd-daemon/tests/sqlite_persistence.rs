//! SQLite persistence end-to-end: a daemon restart reloads the
//! persisted state from `state.db`, and a config dir holding only a
//! legacy `state.json` migrates once on first load.
//!
//! The tests serve a real daemon on a port 0 listener, mutate state
//! through RPC, then load a fresh `DaemonState` from the same config
//! dir and read the state back through a second daemon. That is the
//! restart round-trip through the real store, not just through the
//! in-memory struct.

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
    token: String,
}

impl Client {
    async fn connect(port: u16) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (read, write) = stream.into_split();
        Self {
            stream: write,
            reader: BufReader::new(read),
            next_id: 1,
            token: "test-token".to_string(),
        }
    }

    async fn ok(&mut self, method: &str, params: Value) -> Value {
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
        let response: Response = serde_json::from_str(&line).unwrap();
        assert!(response.error.is_none(), "{method} failed: {:?}", response.error);
        response.result.unwrap()
    }
}

async fn serve_on(config_dir: &std::path::Path) -> (u16, Client) {
    let state = DaemonState::load(config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    // The loaded `state` Arc is dropped here: the spawned task owns
    // the only remaining clone, so dropping this test-side handle is
    // the daemon-restart half of the round-trip.
    drop(state);
    (port, Client::connect(port).await)
}

#[tokio::test]
async fn daemon_restart_reloads_persisted_state() {
    let base = std::env::temp_dir().join(format!("herd-sqlite-restart-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let root = base.join("parked");
    let web = root.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();

    // First daemon: park, link, create a service, all via RPC.
    let (port, mut client) = serve_on(&config_dir).await;
    let _ = port;
    client.ok("projects.park", json!({"path": root})).await;
    let linked = client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    assert_eq!(linked["domain"], "myapp.test");
    let created = client
        .ok("services.create", json!({"name": "redis", "command": "redis-server", "port": 6379}))
        .await;
    assert_eq!(created["name"], "redis");
    drop(client);

    // The database file exists; no JSON store was ever written.
    assert!(config_dir.join("state.db").exists());
    assert!(!config_dir.join("state.json").exists());

    // Second daemon, same config dir: the restart round-trip.
    let (_port2, mut client2) = serve_on(&config_dir).await;
    let listed = client2.ok("projects.list", json!({})).await;
    let projects = listed["projects"].as_array().unwrap();
    assert!(
        projects.iter().any(|p| p["domain"] == "myapp.test"),
        "link must survive a daemon restart: {projects:?}"
    );
    let services = client2.ok("services.list", json!({})).await;
    let services = services["services"].as_array().unwrap();
    assert!(
        services.iter().any(|s| s["name"] == "redis" && s["port"] == 6379),
        "service definition must survive a daemon restart: {services:?}"
    );
    drop(client2);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn legacy_json_migrates_on_first_load() {
    let base = std::env::temp_dir().join(format!("herd-sqlite-migrate-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let root = base.join("parked");
    let web = root.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();

    // A config dir as main 02f1a7e would have left it: only state.json.
    let json = serde_json::json!({
        "version": 1,
        "parked_paths": [root.to_string_lossy()],
        "links": [{ "path": web.to_string_lossy(), "domain": "myapp.test" }],
        "services": [
            { "name": "redis", "command": "redis-server", "args": [], "port": 6379,
              "workdir": null, "kind": "redis" }
        ],
        "runtime_pins": [],
        "domains": []
    });
    let json_text = serde_json::to_string_pretty(&json).unwrap();
    fs::write(config_dir.join("state.json"), &json_text).unwrap();

    let (_port, mut client) = serve_on(&config_dir).await;
    let listed = client.ok("projects.list", json!({})).await;
    let projects = listed["projects"].as_array().unwrap();
    assert!(
        projects.iter().any(|p| p["domain"] == "myapp.test"),
        "migrated link must be visible: {projects:?}"
    );
    let services = client.ok("services.list", json!({})).await;
    let services = services["services"].as_array().unwrap();
    assert!(
        services.iter().any(|s| s["name"] == "redis"),
        "migrated service must be visible: {services:?}"
    );
    drop(client);

    // Marker written, JSON untouched, database created.
    assert!(config_dir.join("state.json.migrated").exists());
    assert_eq!(fs::read_to_string(config_dir.join("state.json")).unwrap(), json_text);
    assert!(config_dir.join("state.db").exists());
    let _ = fs::remove_dir_all(&base);
}
