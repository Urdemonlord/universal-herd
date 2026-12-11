//! End-to-end test of the G1 (park/link) and G4 (services) methods
//! against a real daemon served on a port 0 listener, with the state
//! file pointed at a temp dir via `HERD_CONFIG_DIR` semantics (the
//! test builds the `DaemonState` directly, so no env override is needed
//! here; the env override exists for manual testing).
//!
//! One test function runs the whole flow sequentially so the spawned
//! services are always stopped again at the end.

use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

/// `python3` on Unix, `python.exe` on Windows: windows-latest ships
/// Python, but the binary is `python.exe`, not `python3`.
#[cfg(unix)]
const PYTHON: &str = "python3";
#[cfg(windows)]
const PYTHON: &str = "python.exe";

/// Minimal `python3 -m http.server` replacement for daemon tests.
///
/// CPython's `HTTPServer.server_bind` calls `socket.getfqdn()` on the
/// bind address just to fill `server_name`, which nothing here reads.
/// That reverse-DNS lookup stalls 30-60+ s on macOS CI runners
/// (CPython issue 35164; ~35 s measured for 127.0.0.1 on macos-15),
/// so the server sits bound-but-not-listening past the health wait:
/// the round-5 `ps`+`lsof` snapshot proved it (pid alive, socket
/// `TCP *:PORT (CLOSED)`, never LISTEN). This server skips the lookup
/// and binds 127.0.0.1 explicitly, so neither the DNS nor the
/// getaddrinfo family order (IPv6 first on macOS) can stall it.
/// Verified in the sandbox with a sitecustomize that makes getfqdn
/// sleep 10 s: `-m http.server` took 10.15 s to listen (and
/// `--bind 127.0.0.1` took 10.15 s too, the lookup itself is slow),
/// this server 0.1 s.
const MINI_HTTP_PY: &str = r#"#!/usr/bin/env python3
import http.server
import socketserver
import sys


class TestHTTPServer(http.server.ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


TestHTTPServer(("127.0.0.1", int(sys.argv[1])), http.server.SimpleHTTPRequestHandler).serve_forever()
"#;

/// A service that prints one line then sleeps: `sh -c` on Unix,
/// PowerShell in-process sleep on Windows (no grandchild left
/// behind, unlike `cmd /c ping`).
#[cfg(unix)]
const LOGGER_CMD: &str = "sh";
#[cfg(unix)]
const LOGGER_ARGS: &[&str] = &["-c", "echo herd-log-line; sleep 60"];
#[cfg(windows)]
const LOGGER_CMD: &str = "powershell.exe";
#[cfg(windows)]
const LOGGER_ARGS: &[&str] =
    &["-NoProfile", "-Command", "echo herd-log-line; Start-Sleep -Seconds 60"];

struct Client {
    stream: tokio::net::tcp::OwnedWriteHalf,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    next_id: u64,
    token: String,
}

impl Client {
    async fn connect(port: u16) -> Self {
        Self::connect_with_token(port, "test-token".to_string()).await
    }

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

    async fn err_code(&mut self, method: &str, params: Value) -> i32 {
        let response = self.call(method, params).await;
        response.error.expect("expected an error").code
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Run a command and return its stdout, trimmed and truncated.
/// Best-effort diagnostics only: a command that cannot spawn
/// reports as unavailable, and a non-zero exit with empty stdout
/// is an empty answer (lsof exits 1 when nothing matches), not
/// an error. Never panics.
fn run_capture(program: &str, args: &[&str]) -> String {
    let output = std::process::Command::new(program).args(args).output();
    match output {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            text.chars().take(1500).collect()
        }
        Err(error) => format!("unavailable: {error}"),
    }
}

/// `lsof` for one pid's TCP sockets: `-a` is required, without
/// it lsof ORs `-p` and `-i` and lists other processes' sockets
/// too. Tried as `lsof` first, then `/usr/sbin/lsof` (its system
/// location on macOS) when the bare name cannot spawn. An empty
/// answer means the pid holds no TCP sockets.
fn run_capture_lsof(pid: u64) -> String {
    let pid_string = pid.to_string();
    let args = ["-a", "-p", pid_string.as_str(), "-n", "-P", "-i", "TCP"];
    let first = run_capture("lsof", &args);
    if !first.starts_with("unavailable: ") {
        return if first.is_empty() { "(no TCP sockets)".to_string() } else { first };
    }
    let second = run_capture("/usr/sbin/lsof", &args);
    if second.starts_with("unavailable: ") {
        return second;
    }
    if second.is_empty() { "(no TCP sockets)".to_string() } else { second }
}

#[tokio::test]
async fn g1_park_link_list_and_g4_service_lifecycle() {
    let base = std::env::temp_dir().join(format!("herd-g1g4-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let root = base.join("parked");
    let web = root.join("web");
    let api = root.join("api");
    fs::create_dir_all(&web).unwrap();
    fs::create_dir_all(&api).unwrap();
    fs::write(web.join("package.json"), "{}").unwrap();
    fs::write(api.join("Cargo.toml"), "[package]").unwrap();
    let outside = base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("package.json"), "{}").unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    // Old methods still behave.
    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.18");
    assert_eq!(status["status"], "running");

    // G1: park, link, list.
    assert_eq!(client.err_code("projects.park", json!({"path": base.join("nope")})).await, -32602);
    let parked = client.ok("projects.park", json!({"path": root})).await;
    assert_eq!(parked["parked"], true);
    assert_eq!(client.err_code("projects.park", json!({"path": root})).await, -32602);
    let linked = client.ok("projects.link", json!({"path": outside, "domain": "myapp"})).await;
    assert_eq!(linked["domain"], "myapp.test");
    assert_eq!(
        client.err_code("projects.link", json!({"path": outside, "domain": "bad_domain"})).await,
        -32602
    );
    assert_eq!(
        client.err_code("projects.link", json!({"path": outside, "domain": "other.test"})).await,
        -32602
    );

    let listed = client.ok("projects.list", json!({})).await;
    let projects = listed["projects"].as_array().unwrap();
    assert_eq!(projects.len(), 3, "{projects:?}");
    let by_name = |name: &str| projects.iter().find(|p| p["name"] == name).unwrap().clone();
    assert_eq!(by_name("web")["domain"], "web.test");
    assert_eq!(by_name("web")["source"], "Parked");
    assert_eq!(by_name("api")["domain"], "api.test");
    assert_eq!(by_name("outside")["domain"], "myapp.test");
    assert_eq!(by_name("outside")["source"], "Linked");

    // State survives a reload from disk. Only the store is
    // reloaded, not a second DaemonState: the serving daemon holds
    // the config-dir lock for its lifetime, so a second
    // DaemonState::load here would fail, and the reload check only
    // needs the persisted rows.
    let state_file = config_dir.join("state.db");
    assert!(state_file.exists());
    let store = herd_daemon::state::StateStore::load(&config_dir).unwrap();
    assert!(store.state.links.iter().any(|l| l.domain == "myapp.test"));

    // G4: create, start, health, logs, stop, remove.
    // Registering a service does not check the binary; starting does.
    let ghost = client
        .ok(
            "services.create",
            json!({"name": "ghost", "command": "herd-definitely-not-a-binary-xyz"}),
        )
        .await;
    assert_eq!(ghost["name"], "ghost");
    assert_eq!(client.err_code("services.start", json!({"name": "ghost"})).await, -32010);
    assert_eq!(
        client.err_code("services.create", json!({"name": "ghost", "command": "sleep"})).await,
        -32602
    );
    assert_eq!(
        client.err_code("services.create", json!({"name": "Bad Name", "command": "sleep"})).await,
        -32602
    );
    // Catalog default: redis without a command fills in redis-server:6379.
    let redis = client.ok("services.create", json!({"name": "redis"})).await;
    assert_eq!(redis["command"], "redis-server");
    assert_eq!(redis["port"], 6379);

    let mini_http = base.join("mini_http.py");
    fs::write(&mini_http, MINI_HTTP_PY).unwrap();
    let port = free_port();
    let web = client
        .ok(
            "services.create",
            json!({"name": "websvc", "command": PYTHON, "args": [mini_http.to_str().unwrap(), port.to_string()], "port": port}),
        )
        .await;
    assert_eq!(web["port"], port);
    let started = client.ok("services.start", json!({"name": "websvc"})).await;
    assert_eq!(started["status"], "running");
    assert!(started["pid"].as_u64().unwrap() > 0);
    assert_eq!(client.err_code("services.start", json!({"name": "websvc"})).await, -32602);
    // Health: the http server answers on its port, so healthy becomes
    // true. Binding takes a moment after spawn, so poll briefly.
    // Round 2 PR #35: 100 polls (~10 s), not 30 (~3 s).
    // Round 6 PR #35, CORRECTION of the round-2 story: the wait
    // was not a cold `python3` start. The server never reached
    // listen() because `HTTPServer.server_bind` calls
    // `socket.getfqdn()`, a reverse-DNS lookup that stalls 30-60+ s
    // on macOS CI runners (CPython issue 35164). The test now spawns
    // MINI_HTTP_PY, which skips that lookup (see its comment).
    // Round 4 PR #35: time each poll so the next failure says
    // WHERE the ~60 s went. Two stories fit "100 polls, ~60 s"
    // and they point at different causes: if each `services.list`
    // RPC takes ~500 ms (worst_rpc), the daemon-side TCP connect
    // is burning its whole timeout every time; if the RPC is fast
    // and the 100 ms sleep fires ~500 ms late (worst_sleep), the
    // single-threaded test runtime is starved and the connect
    // itself was never the slow part.
    let mut healthy = false;
    let mut worst_rpc = Duration::ZERO;
    let mut worst_sleep = Duration::ZERO;
    let loop_start = std::time::Instant::now();
    for _ in 0..100 {
        let rpc_start = std::time::Instant::now();
        let listed = client.ok("services.list", json!({})).await;
        let rpc_elapsed = rpc_start.elapsed();
        if rpc_elapsed > worst_rpc {
            worst_rpc = rpc_elapsed;
        }
        let services = listed["services"].as_array().unwrap();
        let websvc = services.iter().find(|s| s["name"] == "websvc").unwrap();
        assert_eq!(websvc["status"], "running");
        if websvc["healthy"] == true {
            healthy = true;
            break;
        }
        let sleep_start = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let sleep_elapsed = sleep_start.elapsed();
        if sleep_elapsed > worst_sleep {
            worst_sleep = sleep_elapsed;
        }
    }
    let loop_elapsed = loop_start.elapsed();
    if !healthy {
        // Round 3 PR #35: two rounds of diagnosis failed for lack
        // of evidence (the child stays "running" while its port
        // never answers). Surface the child's own log, pid, and
        // last exit code so the next failure explains itself.
        // CORRECTION (round 4): the round-3 comment's three-way
        // reading was wrong for the banner case. CPython prints
        // the "Serving HTTP" banner to stdout, which is
        // block-buffered when redirected to a file: a bound, idle
        // server leaves a 0-byte log (verified in the sandbox: 0
        // bytes after 2 s idle, only the stderr request line
        // appears after a request). So an empty log rules out a
        // bind traceback (stderr, unbuffered) and served requests
        // only; it cannot distinguish "never bound" from "bound
        // and idle". The probes below are what split those two.
        let logs = client.ok("services.logs", json!({"name": "websvc", "lines": 50})).await;
        let listed = client.ok("services.list", json!({})).await;
        let entry = listed["services"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "websvc")
            .cloned()
            .unwrap_or(Value::Null);
        // Round 4 PR #35: post-mortem probes from the TEST
        // process, bypassing the daemon's tokio connect path
        // entirely (blocking std calls on a blocking thread, so
        // the current-thread test runtime is not stalled). They
        // sample the port state AFTER the loop, not during it,
        // but the 2x2 is decisive in the common cases:
        // connect ok + bind held = something IS listening, so the
        // daemon's tokio connect/timer path is at fault;
        // connect refused + bind free = nothing ever bound;
        // connect timed out + bind held = a listener exists but
        // the SYN hangs (backlog/filter); connect timed out +
        // bind free = no listener yet the SYN hangs (filter/race).
        let (probe_connect, probe_bind) = tokio::task::spawn_blocking(move || {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let connect =
                match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
                    Ok(stream) => {
                        drop(stream);
                        "ok".to_string()
                    }
                    Err(error) => format!("err({error:?})"),
                };
            let bind = match std::net::TcpListener::bind(addr) {
                Ok(listener) => {
                    drop(listener);
                    "free".to_string()
                }
                Err(error) => format!("held({error:?})"),
            };
            (connect, bind)
        })
        .await
        .unwrap();
        // Round 5 PR #35: inspect the child itself. The round-4
        // probe says "no listener, SYN hangs" but cannot say WHAT
        // the pid is doing. `ps` shows its real command line,
        // parent, and state (T = stopped, Z = zombie, S/R = alive);
        // `lsof -a -p PID -i TCP` shows every TCP socket it holds
        // (a LISTEN line on another address/port proves it bound
        // elsewhere, no lines prove it never bound). Both are
        // best-effort and run on a blocking thread like the probe.
        let child_pid = entry["pid"].as_u64().unwrap_or(0);
        let (child_ps, child_sockets) = if child_pid == 0 {
            ("(no pid)".to_string(), "(no pid)".to_string())
        } else {
            tokio::task::spawn_blocking(move || {
                let ps = run_capture(
                    "ps",
                    &["-p", &child_pid.to_string(), "-o", "pid,ppid,stat,command"],
                );
                let lsof = run_capture_lsof(child_pid);
                (ps, lsof)
            })
            .await
            .unwrap()
        };
        panic!(
            "python http.server never became healthy; pid={} last_exit_code={} log={:?} loop={:?} worst_rpc={:?} worst_sleep={:?} probe_connect={} probe_bind={} child_ps={} child_sockets={}",
            entry["pid"],
            entry["last_exit_code"],
            logs["lines"],
            loop_elapsed,
            worst_rpc,
            worst_sleep,
            probe_connect,
            probe_bind,
            child_ps,
            child_sockets
        );
    }
    assert_eq!(client.err_code("services.remove", json!({"name": "websvc"})).await, -32602);

    // Logs: a service that prints on start leaves the line in its log.
    client
        .ok(
            "services.create",
            json!({"name": "logger", "command": LOGGER_CMD, "args": LOGGER_ARGS}),
        )
        .await;
    client.ok("services.start", json!({"name": "logger"})).await;
    // Poll for the line instead of a fixed delay: PowerShell on
    // Windows takes a moment to start, longer than the old 300 ms.
    let mut found = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let logs = client.ok("services.logs", json!({"name": "logger", "lines": 10})).await;
        let lines = logs["lines"].as_array().unwrap();
        if lines.iter().any(|line| line.as_str().unwrap().contains("herd-log-line")) {
            found = true;
            break;
        }
    }
    assert!(found, "logger never printed herd-log-line");

    // Stop everything, remove, unlink, unpark, list is empty again.
    let stopped = client.ok("services.stop", json!({"name": "websvc"})).await;
    assert_eq!(stopped["status"], "stopped");
    client.ok("services.stop", json!({"name": "logger"})).await;
    let listed = client.ok("services.list", json!({})).await;
    let services = listed["services"].as_array().unwrap();
    assert!(services.iter().find(|s| s["name"] == "websvc").unwrap()["status"] == "stopped");
    assert_eq!(client.ok("services.remove", json!({"name": "websvc"})).await["removed"], true);
    assert_eq!(client.ok("services.remove", json!({"name": "logger"})).await["removed"], true);
    assert_eq!(client.ok("services.remove", json!({"name": "ghost"})).await["removed"], true);
    assert_eq!(client.ok("services.remove", json!({"name": "redis"})).await["removed"], true);
    assert_eq!(client.err_code("services.stop", json!({"name": "ghost"})).await, -32602);
    assert_eq!(client.err_code("services.logs", json!({"name": "ghost"})).await, -32602);

    assert_eq!(client.ok("projects.unlink", json!({"path": outside})).await["linked"], false);
    assert_eq!(client.ok("projects.unpark", json!({"path": root})).await["parked"], false);
    let listed = client.ok("projects.list", json!({})).await;
    assert_eq!(listed["projects"].as_array().unwrap().len(), 0);

    fs::remove_dir_all(&base).unwrap();
}

/// Unpark/unlink must work after the directory was deleted: the stored
/// registration is matched by its canonical path, not by re-validating
/// that the directory still exists.
#[tokio::test]
async fn unpark_unlink_deleted_directories() {
    let base = std::env::temp_dir().join(format!("herd-del-dir-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let root = base.join("parked");
    let outside = base.join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("package.json"), "{}").unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    client.ok("projects.park", json!({"path": root})).await;
    client.ok("projects.link", json!({"path": outside, "domain": "gone"})).await;
    let listed = client.ok("projects.list", json!({})).await;
    assert_eq!(listed["projects"].as_array().unwrap().len(), 1);

    // Delete both directories from the filesystem, then unregister.
    fs::remove_dir_all(&root).unwrap();
    fs::remove_dir_all(&outside).unwrap();
    assert_eq!(client.ok("projects.unlink", json!({"path": outside})).await["linked"], false);
    assert_eq!(client.ok("projects.unpark", json!({"path": root})).await["parked"], false);
    // The domain is released: linking another path to it works again.
    let other = base.join("other");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("package.json"), "{}").unwrap();
    let linked = client.ok("projects.link", json!({"path": other, "domain": "gone"})).await;
    assert_eq!(linked["domain"], "gone.test");
    // And the deleted paths are gone from the list (only `other` left).
    let listed = client.ok("projects.list", json!({})).await;
    let projects = listed["projects"].as_array().unwrap();
    assert_eq!(projects.len(), 1, "{projects:?}");
    assert_eq!(projects[0]["name"], "other");

    fs::remove_dir_all(&base).unwrap();
}

/// Racing `services.start` against `services.remove` must never leave
/// a process running without a definition: either start wins (the
/// service stays registered and running) or remove wins (the start
/// fails). A leaked process is caught by the port it would still hold.
#[tokio::test]
async fn start_remove_race_leaves_no_orphan() {
    let base = std::env::temp_dir().join(format!("herd-race-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });

    let mini_http = base.join("mini_http.py");
    fs::write(&mini_http, MINI_HTTP_PY).unwrap();
    for round in 0..20 {
        let name = format!("racer-{round}");
        let svc_port = free_port();
        let mut client = Client::connect(port).await;
        client
            .ok(
                "services.create",
                json!({"name": name, "command": PYTHON, "args": [mini_http.to_str().unwrap(), svc_port.to_string()], "port": svc_port}),
            )
            .await;
        // Two connections racing: one starts, one removes.
        let mut starter = Client::connect(port).await;
        let mut remover = Client::connect(port).await;
        let name_for_start = name.clone();
        let name_for_remove = name.clone();
        let (start_result, remove_result) = tokio::join!(
            async move { starter.call("services.start", json!({"name": name_for_start})).await },
            async move { remover.call("services.remove", json!({"name": name_for_remove})).await },
        );
        // Exactly one of the two may observe success; a start that
        // succeeded must find the definition still present, and a
        // remove that succeeded must mean no process was spawned.
        let start_ok = start_result.error.is_none();
        let remove_ok = remove_result.error.is_none();
        assert!(
            !(start_ok && remove_ok),
            "round {round}: both start and remove succeeded; definition removed under a running service"
        );
        // Clean up whatever state the race left behind.
        let listed = client.ok("services.list", json!({})).await;
        let services = listed["services"].as_array().unwrap();
        if let Some(entry) = services.iter().find(|s| s["name"] == name) {
            if entry["status"] == "running" {
                client.ok("services.stop", json!({"name": name})).await;
            }
            client.ok("services.remove", json!({"name": name})).await;
        }
        // No leaked process may still hold the port.
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", svc_port)).is_ok(),
            "round {round}: port {svc_port} still held after start/remove race"
        );
    }

    fs::remove_dir_all(&base).unwrap();
}

/// One poll attempt for the daemon token file: `Some` only when the
/// file exists AND holds a non-empty token. The daemon creates the
/// file empty first (`create_new`) and writes the token after, so a
/// bare "read succeeded" check races: it breaks on the empty file
/// and the caller then fails `assert!(!token.is_empty())` on a
/// healthy daemon (CodeRabbit PR #13, #26).
fn read_token_if_ready(token_path: &Path) -> Option<String> {
    let contents = fs::read_to_string(token_path).ok()?;
    let token = contents.trim().to_string();
    if token.is_empty() { None } else { Some(token) }
}

#[test]
fn token_poll_ignores_missing_empty_and_whitespace_files() {
    let dir = std::env::temp_dir().join(format!("herd-token-poll-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("daemon.token");
    assert_eq!(read_token_if_ready(&path), None);
    fs::write(&path, "").unwrap();
    assert_eq!(read_token_if_ready(&path), None);
    fs::write(&path, "  \n").unwrap();
    assert_eq!(read_token_if_ready(&path), None);
    fs::write(&path, "  secret-token\n").unwrap();
    assert_eq!(read_token_if_ready(&path).as_deref(), Some("secret-token"));
    let _ = fs::remove_dir_all(&dir);
}

/// The empty-file race (#26), recreated deterministically without a
/// daemon: the file starts empty (the daemon's window between
/// `create_new` and `write_all`), a writer thread fills it 250 ms
/// later, and the fixed poll must return the real token. The old
/// logic (break on the first successful read) would have returned
/// the empty string at the first read below.
#[tokio::test]
async fn token_poll_waits_for_nonempty_contents() {
    let dir = std::env::temp_dir().join(format!("herd-token-race-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("daemon.token");
    fs::write(&path, "").unwrap();
    let first_read = fs::read_to_string(&path).unwrap();
    assert!(first_read.trim().is_empty(), "test setup: file must start empty");
    let writer_path = path.clone();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        fs::write(&writer_path, "race-token").unwrap();
    });
    let mut token = String::new();
    for _ in 0..50 {
        if let Some(ready) = read_token_if_ready(&path) {
            token = ready;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    writer.join().unwrap();
    assert_eq!(token, "race-token");
    let _ = fs::remove_dir_all(&dir);
}
