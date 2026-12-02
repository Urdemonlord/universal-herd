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
        // Bound the whole call: a handler that never answers must
        // fail the test after a deadline, not hang the suite
        // forever. The method name goes in the error so a timeout
        // points at the call that stuck.
        let line = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            self.stream.write_all(&bytes).await.unwrap();
            let mut line = String::new();
            self.reader.read_line(&mut line).await.unwrap();
            line
        })
        .await
        .unwrap_or_else(|_| panic!("{method} timed out after 30s"));
        let response: Response = serde_json::from_str(&line).unwrap();
        assert!(response.error.is_none(), "{method} failed: {:?}", response.error);
        response.result.unwrap()
    }
}

async fn serve_on(
    config_dir: &std::path::Path,
) -> (u16, Client, Arc<DaemonState>, tokio::task::JoinHandle<()>) {
    let state = DaemonState::load(config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    // The test keeps its own `Arc` clone: dropping it after the
    // server stops is what finally releases the config-dir lock.
    // The spawned task owns the other clone while it serves.
    (port, Client::connect(port).await, state, task)
}

/// Stop a server started by `serve_on` and wait until its task has
/// really exited. Awaiting the aborted task guarantees its
/// `Arc<DaemonState>` clone is dropped, which releases the
/// config-dir lock, so the next `serve_on` on the same dir can
/// start.
async fn stop_server(task: tokio::task::JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

/// Wait until only `expected` strong references to the daemon state
/// remain. Each client connection spawns a handler task holding an
/// `Arc` clone, and the lock is only released once the last clone
/// drops: dropping the client closes the socket, but the handler
/// needs a scheduler tick to observe the EOF and exit, so the
/// restart must wait for it instead of racing the second load.
async fn wait_for_refs(state: &Arc<DaemonState>, expected: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while Arc::strong_count(state) != expected {
        if std::time::Instant::now() > deadline {
            panic!(
                "daemon state refs did not drain to {expected} (still {})",
                Arc::strong_count(state)
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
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
    let (port, mut client, state, task) = serve_on(&config_dir).await;
    let _ = port;
    client.ok("projects.park", json!({"path": root})).await;
    let linked = client.ok("projects.link", json!({"path": web, "domain": "myapp"})).await;
    assert_eq!(linked["domain"], "myapp.test");
    let created = client
        .ok("services.create", json!({"name": "redis", "command": "redis-server", "port": 6379}))
        .await;
    assert_eq!(created["name"], "redis");
    drop(client);
    // A real restart: wait for the connection handler to exit
    // (2 refs left: this handle plus the accept loop), stop the
    // first daemon, drop the last handle so its config-dir lock
    // is released, and only then start the second daemon on the
    // same dir.
    wait_for_refs(&state, 2).await;
    stop_server(task).await;
    drop(state);

    // The database file exists; no JSON store was ever written.
    assert!(config_dir.join("state.db").exists());
    assert!(!config_dir.join("state.json").exists());

    // Second daemon, same config dir: the restart round-trip.
    let (_port2, mut client2, state2, task2) = serve_on(&config_dir).await;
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
    wait_for_refs(&state2, 2).await;
    stop_server(task2).await;
    drop(state2);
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

    let (_port, mut client, state, task) = serve_on(&config_dir).await;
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
    wait_for_refs(&state, 2).await;
    stop_server(task).await;
    drop(state);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn second_daemon_fails_while_first_holds_config_lock() {
    let base = std::env::temp_dir().join(format!("herd-sqlite-lock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // First daemon serving: a second load in the same config dir
    // must fail fast with a clear error, not race the first
    // daemon's migration and overwrite its database.
    let (_port, mut client, state, task) = serve_on(&config_dir).await;
    let err = match DaemonState::load(&config_dir) {
        Ok(_) => panic!("second daemon must fail while the first holds the lock"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("already running"), "unexpected error: {err}");
    // The first daemon is unaffected by the failed second start.
    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["status"], "running");
    drop(client);
    wait_for_refs(&state, 2).await;
    stop_server(task).await;
    drop(state);

    // Once the first daemon has really stopped, the lock is
    // released and a second daemon starts normally.
    let (_port2, mut client2, state2, task2) = serve_on(&config_dir).await;
    let status = client2.ok("system.status", json!({})).await;
    assert_eq!(status["status"], "running");
    drop(client2);
    wait_for_refs(&state2, 2).await;
    stop_server(task2).await;
    drop(state2);
    let _ = fs::remove_dir_all(&base);
}
