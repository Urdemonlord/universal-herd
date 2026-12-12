//! JSON-RPC client for the Herd daemon.
//!
//! Mirrors the CLI client in `apps/cli/src/main.rs`: one NDJSON request
//! over TCP 127.0.0.1:47831, authenticated with the token from
//! `daemon.token`, 3 second connect timeout. Errors are written for a
//! human reader: a missing token means the daemon has never run on
//! this machine, a refused connection means it is not running now.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// How long to wait for the daemon TCP connect before giving up.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long to wait for the daemon's response after sending the
/// request. Same bound as the connect: a silent daemon must not hold
/// the app open forever (`lib.rs` blocks on this call at exit).
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);

/// Longer response bound for `projects.scan` only. A scan walks a
/// whole directory tree (depth 3, no entry cap), so a wide tree can
/// take longer than the 3 second bound above and the scan results
/// would be lost to a timeout. 30 seconds is still bounded, and
/// every other method keeps the 3 second bound, so a silent daemon
/// still cannot hold the app open. The alternative, capping the
/// traversal, would silently drop projects; a longer deadline keeps
/// the scan complete.
pub const SCAN_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Longer response bound for `system.doctor` only. Doctor runs live
/// probes: a direct DNS lookup with a 2 second upstream timeout,
/// plus resolver and CA probes that shell out to the OS. On a slow
/// machine that adds up past 3 seconds, so the same 30 second bound
/// as the scan applies; every other method keeps the 3 second bound.
pub const DOCTOR_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Longer response bound for `proxy.stop` only. Stopping the proxy
/// waits up to the 5 second drain grace in the daemon
/// (`PROXY_SHUTDOWN_GRACE` in proxy.rs) for in-flight requests to
/// finish, plus the accept loops exiting and the abort-await after
/// the grace. 10 seconds is twice the known budget: enough for the
/// worst normal case, still bounded so a wedged daemon cannot hold
/// the app open. Every other method keeps the 3 second bound.
pub const PROXY_STOP_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Longer response bound for install methods. Installing a
/// managed service downloads its binary first: MongoDB is
/// 91,7 MB on Linux and 925 MB on Windows, Meilisearch
/// about 356 MB. The 3 second bound made every desktop
/// install click time out while the daemon kept working.
/// 15 minutes covers a slow connection and stays bounded.
pub const INSTALL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(900);

fn response_deadline(method: &str) -> Duration {
    match method {
        "projects.scan" => SCAN_RESPONSE_TIMEOUT,
        "system.doctor" => DOCTOR_RESPONSE_TIMEOUT,
        "proxy.stop" => PROXY_STOP_RESPONSE_TIMEOUT,
        _ if method.ends_with(".install") || method == "db.admin_install" => {
            INSTALL_RESPONSE_TIMEOUT
        }
        _ => RESPONSE_TIMEOUT,
    }
}

/// Call a daemon method with the token read from `daemon.token`.
pub async fn call(method: &str, params: Value) -> Result<Value> {
    let token = herd_daemon::read_token()
        .context("daemon token not found, the daemon has never run on this machine")?;
    call_with_token(method, params, &token).await
}

/// Call a daemon method with an explicit token (used by tests).
pub async fn call_with_token(method: &str, params: Value, token: &str) -> Result<Value> {
    call_at(method, params, token, ("127.0.0.1", herd_daemon::DEFAULT_PORT)).await
}

/// Call a daemon method at an explicit address (used by tests with a
/// mock TCP server).
pub async fn call_at(method: &str, params: Value, token: &str, addr: (&str, u16)) -> Result<Value> {
    let socket: SocketAddr =
        format!("{}:{}", addr.0, addr.1).parse().context("invalid daemon address")?;
    let connect = TcpStream::connect(socket);
    let mut stream = timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| anyhow::anyhow!("timed out connecting to the Herd daemon after 3 seconds"))?
        .context("cannot connect to the Herd daemon on 127.0.0.1:47831, is it running?")?;
    let request = Request {
        jsonrpc: "2.0".into(),
        id: json!(1),
        method: method.into(),
        params,
        token: Some(token.to_string()),
    };
    let mut bytes = serde_json::to_vec(&request)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    // `projects.scan` walks a whole tree, `system.doctor` runs
    // live probes, and `proxy.stop` waits out the daemon's 5 second
    // drain grace, so all three get a longer deadline; every other
    // method keeps the 3 second bound.
    let response_timeout = response_deadline(method);
    timeout(response_timeout, reader.read_line(&mut line))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "timed out waiting for a response from the Herd daemon after {} seconds",
                response_timeout.as_secs()
            )
        })?
        .context("failed to read the daemon response")?;
    let response: Response = serde_json::from_str(&line)?;
    if let Some(error) = response.error {
        anyhow::bail!("daemon error {}: {}", error.code, error.message);
    }
    Ok(response.result.unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Spawn a mock NDJSON daemon on a random loopback port. The handler
    /// receives the decoded request and returns the result value, or an
    /// (code, message) error. Returns the port to call. The handler is
    /// async: a slow mock must `tokio::time::sleep`, never
    /// `std::thread::sleep`, which would block a runtime worker and
    /// keep the caller's timeout from firing.
    async fn mock_daemon<F, Fut>(handler: F) -> (u16, tokio::task::JoinHandle<()>)
    where
        // The handler takes the request by value: an async handler
        // borrowing it could not satisfy the spawned task's
        // `'static` bound.
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<Value, (i32, String)>> + Send + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = std::sync::Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stream).lines();
                    if let Ok(Some(line)) = lines.next_line().await
                        && let Ok(request) = serde_json::from_str::<Request>(&line)
                    {
                        let id = request.id.clone();
                        let response = match handler(request).await {
                            Ok(result) => Response::success(id, result),
                            Err((code, message)) => Response::error(id, code, message),
                        };
                        let mut bytes = serde_json::to_vec(&response).unwrap();
                        bytes.push(b'\n');
                        let _ = lines.into_inner().write_all(&bytes).await;
                    }
                });
            }
        });
        (port, task)
    }

    #[test]
    fn install_methods_get_the_long_deadline() {
        for method in [
            "mongo.install",
            "search.install",
            "storage.install",
            "mail.install",
            "db.admin_install",
        ] {
            assert_eq!(response_deadline(method), INSTALL_RESPONSE_TIMEOUT, "{method}");
        }
        assert_eq!(response_deadline("mongo.status"), RESPONSE_TIMEOUT);
        assert_eq!(response_deadline("projects.scan"), SCAN_RESPONSE_TIMEOUT);
    }

    #[tokio::test]
    async fn success_response_returns_result() {
        let (port, _task) = mock_daemon(|request| async move {
            assert_eq!(request.method, "system.status");
            assert_eq!(request.token.as_deref(), Some("test-token"));
            Ok(json!({"status": "running", "protocol": "1.4"}))
        })
        .await;
        let result =
            call_at("system.status", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["status"], "running");
        assert_eq!(result["protocol"], "1.4");
    }

    #[tokio::test]
    async fn daemon_error_becomes_readable_error() {
        let (port, _task) =
            mock_daemon(|_| async move { Err((-32602, "params.path is required".into())) }).await;
        let error = call_at("projects.scan", json!({}), "test-token", ("127.0.0.1", port))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("-32602"), "{error}");
        assert!(error.to_string().contains("params.path is required"), "{error}");
    }

    #[tokio::test]
    async fn connection_refused_says_daemon_is_not_running() {
        // Port 1 on loopback refuses immediately; the message must point
        // the user at the daemon, not at a socket detail.
        let error =
            call_at("system.status", json!({}), "test-token", ("127.0.0.1", 1)).await.unwrap_err();
        assert!(error.to_string().contains("is it running?"), "{error}");
    }

    #[tokio::test]
    async fn scan_response_gets_longer_deadline() {
        // A scan that takes 4 seconds (past the 3 second bound for
        // every other method) must still return its results.
        let (port, _task) = mock_daemon(|request| async move {
            if request.method == "projects.scan" {
                tokio::time::sleep(Duration::from_secs(4)).await;
            }
            Ok(json!({"projects": []}))
        })
        .await;
        let start = std::time::Instant::now();
        let result =
            call_at("projects.scan", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["projects"], json!([]));
        assert!(start.elapsed() < SCAN_RESPONSE_TIMEOUT, "scan hit its own deadline");
    }

    #[tokio::test]
    async fn doctor_response_gets_longer_deadline() {
        // `system.doctor` runs live probes (a direct DNS lookup with
        // a 2 second upstream timeout, plus resolver and CA probes
        // that shell out), so a 4 second reply must still return its
        // results instead of hitting the 3 second bound for plain
        // status calls.
        let (port, _task) = mock_daemon(|request| async move {
            if request.method == "system.doctor" {
                tokio::time::sleep(Duration::from_secs(4)).await;
            }
            Ok(json!({"dns": {}, "proxy": {}, "ca": {}}))
        })
        .await;
        let start = std::time::Instant::now();
        let result =
            call_at("system.doctor", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["dns"], json!({}));
        assert!(start.elapsed() < DOCTOR_RESPONSE_TIMEOUT, "doctor hit its own deadline");
    }

    #[tokio::test]
    async fn proxy_stop_response_gets_longer_deadline() {
        // `proxy.stop` waits up to the 5 second shutdown grace in the
        // daemon (PROXY_SHUTDOWN_GRACE in proxy.rs), so a 6 second
        // reply must still return its results instead of hitting the
        // 3 second bound for plain status calls.
        let (port, _task) = mock_daemon(|request| async move {
            if request.method == "proxy.stop" {
                tokio::time::sleep(Duration::from_secs(6)).await;
            }
            Ok(json!({"running": false, "port": 8080, "tls_port": null}))
        })
        .await;
        let start = std::time::Instant::now();
        let result =
            call_at("proxy.stop", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["running"], false);
        assert!(start.elapsed() < PROXY_STOP_RESPONSE_TIMEOUT, "proxy.stop hit its own deadline");
    }

    #[tokio::test]
    async fn other_methods_keep_short_deadline() {
        // Only scan, doctor, and proxy.stop get a longer bound: a 4
        // second reply to any other method must still time out at
        // 3 seconds, so a plain status call cannot hang the UI.
        let (port, _task) = mock_daemon(|_| async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            Ok(json!({}))
        })
        .await;
        let start = std::time::Instant::now();
        let error = call_at("system.status", json!({}), "test-token", ("127.0.0.1", port))
            .await
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(10), "call hung past the timeout");
        assert!(error.to_string().contains("timed out waiting for a response"), "{error}");
        assert!(error.to_string().contains("after 3 seconds"), "{error}");
    }

    #[tokio::test]
    async fn silent_daemon_times_out_waiting_for_response() {
        // A daemon that accepts and reads the request but never replies
        // must not hold the caller forever: exit blocks on this call.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let mut lines = BufReader::new(stream).lines();
                // Read the request, then stay silent.
                let _ = lines.next_line().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let start = std::time::Instant::now();
        let error = call_at("system.status", json!({}), "test-token", ("127.0.0.1", port))
            .await
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(10), "call hung past the timeout");
        assert!(error.to_string().contains("timed out waiting for a response"), "{error}");
    }

    // The shapes below pin the exact JSON the desktop UI reads for
    // PR-4 (status DNS/TLS). They come from the daemon dispatch in
    // `crates/herd-daemon/src/lib.rs` at protocol 1.8, cross-checked
    // against `docs/daemon-dns-pr2.md` and `docs/daemon-proxy-pr1.md`.
    // A mock returning a different shape must fail here first, not
    // silently render wrong in the UI.

    #[tokio::test]
    async fn dns_status_shape_has_the_fields_the_ui_reads() {
        let (port, _task) = mock_daemon(|_| async move {
            Ok(json!({"running": true, "port": 53, "started_at": 1764540000,
                "upstream": "192.168.1.1", "upstream_port": 53, "domains": 2}))
        })
        .await;
        let result =
            call_at("dns.status", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["running"], true);
        assert_eq!(result["port"], 53);
        assert_eq!(result["upstream"], "192.168.1.1");
        assert_eq!(result["domains"], 2);
    }

    #[tokio::test]
    async fn dns_status_stopped_shape_keeps_nulls() {
        let (port, _task) = mock_daemon(|_| async move {
            Ok(json!({"running": false, "port": null, "started_at": null,
                "upstream": null, "upstream_port": null, "domains": 2}))
        })
        .await;
        let result =
            call_at("dns.status", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["running"], false);
        assert!(result["port"].is_null(), "{result}");
        assert!(result["upstream"].is_null(), "{result}");
        assert_eq!(result["domains"], 2);
    }

    #[tokio::test]
    async fn proxy_routes_shape_has_all_three_targets() {
        let (port, _task) = mock_daemon(|_| async move {
            Ok(json!({"routes": [
                {"domain": "api.test", "project": "/srv/api", "target": "proxy",
                 "service": "api", "port": 18081},
                {"domain": "web.test", "project": "/srv/web", "target": "static",
                 "docroot": "/srv/web/public"},
                {"domain": "blog.test", "project": "/srv/blog", "target": "placeholder"},
            ]}))
        })
        .await;
        let result =
            call_at("proxy.routes", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        let routes = result["routes"].as_array().unwrap();
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0]["target"], "proxy");
        assert_eq!(routes[0]["service"], "api");
        assert_eq!(routes[0]["port"], 18081);
        assert_eq!(routes[1]["target"], "static");
        assert_eq!(routes[1]["docroot"], "/srv/web/public");
        assert_eq!(routes[2]["target"], "placeholder");
    }

    #[tokio::test]
    async fn proxy_status_stopped_shape_keeps_nulls() {
        let (port, _task) = mock_daemon(|_| async move {
            Ok(json!({"running": false, "port": null, "tls_port": null, "started_at": null}))
        })
        .await;
        let result =
            call_at("proxy.status", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["running"], false);
        assert!(result["port"].is_null(), "{result}");
        assert!(result["tls_port"].is_null(), "{result}");
    }

    #[tokio::test]
    async fn doctor_shape_has_the_three_layers_the_ui_reads() {
        let (port, _task) = mock_daemon(|_| async move {
            Ok(json!({"dns": {"daemon_running": true, "port": 53, "domains_answered": 2,
                "direct_answer": "ok",
                "direct_detail": "api.test resolves to 127.0.0.1 via the Herd DNS server",
                "resolver_registered": "no",
                "registration_detail": "resolvectl: herd-dns does not route ~test to 127.0.0.1",
                "system_resolves": "no",
                "system_detail": "api.test does not resolve through the system resolver"},
                "proxy": {"running": false, "port": null, "tls_port": null},
                "ca": {"exists": false, "trusted": "no",
                    "detail": "no Herd CA yet; run `herd domains secure <domain>` first"}}))
        })
        .await;
        let result =
            call_at("system.doctor", json!({}), "test-token", ("127.0.0.1", port)).await.unwrap();
        assert_eq!(result["dns"]["daemon_running"], true);
        assert_eq!(result["dns"]["direct_answer"], "ok");
        assert_eq!(result["dns"]["resolver_registered"], "no");
        assert_eq!(result["dns"]["system_resolves"], "no");
        assert_eq!(result["proxy"]["running"], false);
        assert_eq!(result["ca"]["trusted"], "no");
    }
}
