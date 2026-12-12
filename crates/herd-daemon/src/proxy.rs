//! HTTP + HTTPS proxy + static file server for known `.test` domains (PR-1,
//! protocol 1.3; TLS termination PR-3, protocol 1.6). Routes are computed from `state.db` (links,
//! parked auto-domains, services) every time they are needed; no route table is stored.
//!
//! Route order for one domain (plan section 3):
//! 1. A Herd service whose `workdir` is the project, which is
//!    running and declares a port: reverse proxy to 127.0.0.1:port.
//! 2. Otherwise the first docroot under the project (`public/`,
//!    `dist/`, `build/`, `out/`, `static/`, then the project root)
//!    containing an `index.html`: serve static files from it.
//! 3. Otherwise the Herd placeholder page (known, but nothing serves
//!    it yet).
//! 4. A host that is not known at all: the Herd 404 page, not a
//!    connection error. Subdomains `<sub>.name.test` go to the same
//!    site as `name.test`.
//!
//! Both listeners bind 127.0.0.1 only. TLS (PR-3) terminates on 443
//! with the leaf for the SNI name (`tls.rs`); DNS is PR-2. The route
//! computation here is a port of the proven
//! spike code (`spike-pr0/src/route.rs`, 8 tests) adapted to the
//! daemon's `State` and `ServiceDef` types; the HTTP plumbing is a
//! port of `spike-pr0/src/http_server.rs` (HTTP part, plus the TLS
//! acceptor pattern from `spike-pr0/src/tls.rs`).
//! API usage was verified against hyper 1.13.0 / hyper-util 0.1.21 /
//! http-body-util 0.1.5 docs.rs and crate sources (see the spike
//! report, section 0); the versions are pinned exactly in the
//! workspace `Cargo.toml`.

use crate::tls::build_tls_config;
use crate::{DaemonState, KNOWN_SCAN_DEPTH, known_projects_in, same_project, state::State};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Serialize;
use std::{
    collections::HashSet,
    convert::Infallible,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Mutex, watch},
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

/// Default HTTP listen port. `proxy.start` accepts an explicit port
/// for tests and for machines where 80 is taken; production use is
/// port 80.
pub const DEFAULT_PROXY_PORT: u16 = 80;

/// Docroot candidates under a project, in order. The empty candidate
/// is the project root itself.
pub const DOCROOT_CANDIDATES: [&str; 6] = ["public", "dist", "build", "out", "static", ""];

/// What serves one known domain, computed from state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "target", rename_all = "lowercase")]
pub enum RouteTarget {
    /// Reverse proxy to a running service.
    Proxy { service: String, port: u16 },
    /// Serve static files from this docroot (per domain, never shared).
    Static { docroot: PathBuf },
    /// Known, but nothing serves it yet.
    Placeholder,
}

/// One computed route: a known domain and what serves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteInfo {
    pub domain: String,
    pub project: String,
    #[serde(flatten)]
    pub target: RouteTarget,
}

/// The per-request resolution of a Host + path against computed routes.
#[derive(Debug, PartialEq, Eq)]
pub enum ResolvedRoute {
    Proxy { port: u16 },
    Static { file: PathBuf, content_type: &'static str },
    Placeholder { domain: String },
    Unknown,
}

/// True when `host` is `domain` or a subdomain of it. Case-insensitive;
/// a `:port` suffix on the host is ignored.
fn host_matches(host: &str, domain: &str) -> bool {
    let host = host.to_lowercase();
    let host = host.split(':').next().unwrap_or(&host);
    let domain = domain.to_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// The bare host of a Host header value: lowercased, port stripped.
fn bare_host(host: &str) -> String {
    host.split(':').next().unwrap_or(host).to_lowercase()
}

/// First docroot candidate under `project` that contains an
/// `index.html`. `None` when the project serves no static site.
pub fn find_docroot(project: &Path) -> Option<PathBuf> {
    for candidate in DOCROOT_CANDIDATES {
        let dir =
            if candidate.is_empty() { project.to_path_buf() } else { project.join(candidate) };
        if dir.join("index.html").is_file() {
            return Some(dir);
        }
    }
    None
}

/// What serves one project: a running service whose workdir is
/// the project and which declares a port wins, else the first
/// docroot with an `index.html`, else the placeholder. Shared by
/// linked and parked routes so both get the identical rule. When
/// several services match one project, the first in state order
/// wins. Workdirs are compared by canonical identity (with a
/// lexical fallback), so a service stored under the canonical path
/// still matches its symlinked project, and a service stored before
/// the `services.create` boundary canonicalized workdirs (e.g.
/// `/srv/web/.`) still matches the project `/srv/web`.
fn route_target(state: &State, running: &HashSet<String>, project: &Path) -> RouteTarget {
    state
        .services
        .iter()
        .find(|def| {
            // A Reverb websocket server shares the project
            // workdir but never serves the site.
            def.kind.as_deref() != Some(crate::reverb::REVERB_KIND)
                && def
                    .workdir
                    .as_deref()
                    .is_some_and(|workdir| same_project(Path::new(workdir), project))
                && def.port.is_some()
                && running.contains(&def.name)
        })
        .map(|def| RouteTarget::Proxy {
            service: def.name.clone(),
            port: def.port.expect("port checked above"),
        })
        .or_else(|| find_docroot(project).map(|docroot| RouteTarget::Static { docroot }))
        .unwrap_or(RouteTarget::Placeholder)
}

/// Compute the routes for every linked domain in `state`, plus the
/// parked entries passed in (one `(domain, project path)` per
/// known parked project with a domain, from `known_projects_in`).
/// `running` holds the names of services that are currently
/// running; only a running service that declares a port and whose
/// `workdir` is the project becomes a proxy target. Routes are
/// deduped by domain: a linked route always wins over a parked
/// entry with the same domain, and among duplicate parked
/// auto-domains the first entry in the passed-in order (sorted by
/// path, from `known_projects_in`) wins.
pub fn compute_routes(
    state: &State,
    running: &HashSet<String>,
    parked: &[(String, PathBuf)],
) -> Vec<RouteInfo> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut routes: Vec<RouteInfo> = Vec::new();
    for link in &state.links {
        if !seen.insert(link.domain.clone()) {
            continue;
        }
        let project = PathBuf::from(&link.path);
        let target = route_target(state, running, &project);
        routes.push(RouteInfo { domain: link.domain.clone(), project: link.path.clone(), target });
    }
    for (domain, project) in parked {
        if !seen.insert(domain.clone()) {
            continue;
        }
        let target = route_target(state, running, project);
        routes.push(RouteInfo {
            domain: domain.clone(),
            project: project.to_string_lossy().into_owned(),
            target,
        });
    }
    routes.sort_by(|a, b| a.domain.cmp(&b.domain));
    routes
}

/// Percent-decode a URI path (std-only; no new dependency for a
/// 15-line decoder). Returns `None` when an escape is malformed or
/// the decoded bytes are not valid UTF-8. `+` stays a literal plus:
/// in a path segment it is not a space.
fn percent_decode_path(path: &str) -> Option<String> {
    if !path.contains('%') {
        return Some(path.to_string());
    }
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Resolve a static file under `docroot` for `path`. Returns `None`
/// when the file does not exist, the path tries to escape the
/// docroot, or the path is not decodable to valid UTF-8. A directory
/// request serves that directory's `index.html`. On success returns
/// the canonical path to read from, plus the MIME type of the
/// *logical* name that was requested: the canonical path may point
/// at a file without an extension (a symlink like `theme.css` to an
/// extensionless file), and taking the MIME from it would serve the
/// stylesheet as `application/octet-stream`.
fn resolve_static(docroot: &Path, path: &str) -> Option<(PathBuf, &'static str)> {
    // Decode first: an encoded `%2e%2e` segment must be caught by the
    // `..` check below, and `/hello%20world.html` must find the real
    // file. Decoding after the check would let encoded traversal
    // through.
    let decoded = percent_decode_path(path)?;
    if decoded.split('/').any(|segment| segment == "..") {
        return None;
    }
    let rel = decoded.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let candidate = docroot.join(rel);
    let (file, logical_name) = if candidate.is_file() {
        (candidate, rel.to_string())
    } else if candidate.is_dir() {
        let index = candidate.join("index.html");
        if index.is_file() {
            let logical = if rel.ends_with('/') {
                format!("{rel}index.html")
            } else {
                format!("{rel}/index.html")
            };
            (index, logical)
        } else {
            return None;
        }
    } else {
        return None;
    };
    // Symlink containment: the resolved file must stay inside the
    // canonical docroot. `is_file` follows symlinks, so without this
    // a symlink inside the docroot pointing outside would serve
    // files from outside the project.
    let docroot = std::fs::canonicalize(docroot).ok()?;
    let resolved = std::fs::canonicalize(&file).ok()?;
    // Return the canonical path that was checked, not the
    // pre-check path: a directory symlink swapped between the
    // check above and the later read would otherwise serve a
    // file the check never saw. The MIME comes from the logical
    // name, not from that canonical path.
    if resolved.starts_with(&docroot) {
        Some((resolved, content_type(Path::new(&logical_name))))
    } else {
        None
    }
}

/// Resolve one request against the computed routes. When several
/// known domains match a host (an explicitly linked child like
/// `z.app.test` and its parent `app.test`), the longest (most
/// specific) domain wins; a host that only matches the parent still
/// falls back to the parent's site.
pub fn resolve_route(host: &str, path: &str, routes: &[RouteInfo]) -> ResolvedRoute {
    let host = bare_host(host);
    let Some(route) = routes
        .iter()
        .filter(|route| host_matches(&host, &route.domain))
        .max_by_key(|route| route.domain.len())
    else {
        return ResolvedRoute::Unknown;
    };
    match &route.target {
        RouteTarget::Proxy { port, .. } => ResolvedRoute::Proxy { port: *port },
        RouteTarget::Static { docroot } => match resolve_static(docroot, path) {
            Some((file, content_type)) => ResolvedRoute::Static { file, content_type },
            None => ResolvedRoute::Placeholder { domain: route.domain.clone() },
        },
        RouteTarget::Placeholder => ResolvedRoute::Placeholder { domain: route.domain.clone() },
    }
}

/// Compute the current routes from the daemon state: links,
/// parked auto-domains, and service definitions from the store,
/// running services from the supervisor. Lock order is
/// store-then-supervisor, the same as `services.list`; never the
/// reverse. The store read guard is held across the supervisor
/// lock and the running-set computation: `services.remove`
/// needs the write lock to delete a definition, so it cannot
/// interleave between the snapshot and the running check, and a
/// stale definition can never pass the name-based `is_running`
/// check. Both locks are dropped before the parked-folder scan:
/// `known_projects_in` walks the filesystem and must never run
/// under the store lock.
pub async fn current_routes(state: &DaemonState) -> Vec<RouteInfo> {
    let (snapshot, running) = {
        let store = state.store.read().await;
        let snapshot = store.state.clone();
        let mut supervisor = state.supervisor.lock().await;
        let running: HashSet<String> = snapshot
            .services
            .iter()
            .filter(|def| def.port.is_some() && supervisor.is_running(&def.name))
            .map(|def| def.name.clone())
            .collect();
        drop(supervisor);
        (snapshot, running)
    };
    let parked: Vec<(String, PathBuf)> = known_projects_in(&snapshot, KNOWN_SCAN_DEPTH)
        .into_iter()
        .filter_map(|(project, domain, _)| domain.map(|domain| (domain, project.path)))
        .collect();
    compute_routes(&snapshot, &running, &parked)
}

/// How long `ProxyHandle::stop` waits for accepted connections
/// to finish their graceful shutdown before cancelling whatever
/// is left. A silent TLS peer or a hung upstream must not wedge
/// `proxy.stop` forever; 5s is enough for a local dev proxy's
/// in-flight requests to finish.
pub const PROXY_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// How long one TLS handshake may take before it is abandoned.
/// Without this a peer that connects and says nothing holds its
/// handshake task (and therefore `proxy.stop`) forever.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many consecutive accept errors the listener tolerates before
/// it is declared terminated. Accept errors on a bound listener are
/// usually transient (fd exhaustion), so they are retried with
/// backoff first; a listener that keeps failing is not retried
/// forever.
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 10;

/// Backoff after the Nth consecutive accept error, or `None` when the
/// listener has failed too many times in a row and should be declared
/// terminated. 100ms, doubling to a 1s cap.
fn accept_retry_delay(consecutive_errors: u32) -> Option<Duration> {
    if consecutive_errors > MAX_CONSECUTIVE_ACCEPT_ERRORS {
        return None;
    }
    let shift = consecutive_errors.saturating_sub(1).min(4);
    Some((Duration::from_millis(100) * (1u32 << shift)).min(Duration::from_secs(1)))
}

/// A running proxy server: its HTTP port and TLS port (when TLS
/// is enabled), start time, the shutdown signal, the accept-loop
/// tasks, the accepted connections it owns, and whether a
/// listener gave up after repeated accept errors.
pub struct ProxyHandle {
    pub port: u16,
    pub tls_port: Option<u16>,
    pub started_at: SystemTime,
    shutdown: watch::Sender<bool>,
    // One receiver kept alive for the handle's lifetime: the
    // accept loops each hold a clone, but if both loops have
    // exited the channel must still have a receiver, so `stop`
    // can always signal (and the loops' receivers, created in
    // `start_proxy` before either task spawns, can never miss a
    // signal sent before they started waiting).
    shutdown_rx: watch::Receiver<bool>,
    task: JoinHandle<()>,
    tls_task: Option<JoinHandle<()>>,
    connections: Arc<Mutex<JoinSet<()>>>,
    terminated: Arc<AtomicBool>,
}

impl ProxyHandle {
    /// True when an accept loop gave up after repeated accept errors.
    /// The slot still holds the handle, but `proxy.status` reports
    /// not running and `proxy.start` may replace it.
    pub fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }

    /// Signal the accept loops to stop, wait for them to finish,
    /// then wait for every accepted connection to finish its
    /// graceful shutdown, but only up to `PROXY_SHUTDOWN_GRACE`:
    /// after that the remaining tasks are cancelled instead of
    /// holding `stop` (and the `proxy.stop` RPC) forever. A client
    /// with an open keep-alive connection cannot send another
    /// request after `stop` returns.
    pub async fn stop(self) {
        // The kept-alive receiver is read here so the field is
        // not just storage: a stop requested twice (or after a
        // listener already terminated the proxy) still sends.
        let _already_shutting_down = *self.shutdown_rx.borrow();
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
        if let Some(tls_task) = self.tls_task {
            let _ = tls_task.await;
        }
        let mut connections = self.connections.lock().await;
        let drained = tokio::time::timeout(PROXY_SHUTDOWN_GRACE, async {
            while connections.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            // Grace period over: cancel whatever is left (a silent
            // TLS peer, a hung upstream) instead of waiting forever,
            // and wait for the cancellation itself to finish before
            // reporting stop: `abort_all` alone only marks the
            // tasks, the sockets close when they are next polled,
            // so returning right after it could report success
            // while connections were still open. `shutdown`
            // aborts and then awaits every task in the set.
            connections.shutdown().await;
        }
    }
}

/// The OS error text for an occupied port, normalized so an
/// address-in-use failure always reports the one phrase the docs
/// and the integration tests state ("Address already in use" on Unix,
/// "Only one usage of each socket address..." on Windows). A message
/// that already carries the phrase is kept verbatim, so the Linux
/// text does not change; any other error keeps the OS text so its
/// cause is not hidden. Shared with `dns.rs`, whose bind failures
/// carry a UDP/TCP protocol prefix in front of the same text.
pub(crate) fn bind_error_text(error: &io::Error) -> String {
    let text = error.to_string();
    if error.kind() == io::ErrorKind::AddrInUse && !text.starts_with("Address already in use") {
        "Address already in use".to_string()
    } else {
        text
    }
}

/// Human-readable bind failure for `proxy.start`, without the owner
/// suffix (the caller appends it).
fn bind_error_message(port: u16, error: &io::Error) -> String {
    format!("cannot bind 127.0.0.1:{port}: {}", bind_error_text(error))
}

/// Start the HTTP proxy on 127.0.0.1:`port`, plus the TLS proxy on
/// 127.0.0.1:`tls_port` when it is `Some`. Fails -32010-style with a
/// clear message when a port is already taken, naming the owning
/// process when it can be detected. Both listeners are bound before
/// either task starts: if the TLS bind fails, the HTTP listener is
/// dropped, never left running on its own. Pass `tls_port: None`
/// to serve HTTP only.
pub async fn start_proxy(
    state: Arc<DaemonState>,
    port: u16,
    tls_port: Option<u16>,
) -> Result<ProxyHandle, String> {
    // Build the TLS config first: it cannot fail in practice (the
    // ring provider is always available), but a failure here must
    // not leave a bound HTTP listener behind.
    let tls_acceptor = match tls_port {
        Some(_) => Some(
            build_tls_config(state.config_dir())
                .map_err(|error| format!("cannot build the TLS acceptor: {error}"))?,
        ),
        None => None,
    };
    let http_listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|error| {
        let owner = port_owner(port).map(|name| format!(" (owned by {name})")).unwrap_or_default();
        format!("{}{owner}", bind_error_message(port, &error))
    })?;
    let tls_listener = match tls_port {
        Some(tls_port) => {
            Some(TcpListener::bind(("127.0.0.1", tls_port)).await.map_err(|error| {
                let owner = port_owner(tls_port)
                    .map(|name| format!(" (owned by {name})"))
                    .unwrap_or_default();
                format!("{}{owner}", bind_error_message(tls_port, &error))
            })?)
        }
        None => None,
    };
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    // One HttpState per listener: the only difference is the
    // scheme reported to upstreams as `X-Forwarded-Proto`.
    let http =
        Arc::new(HttpState { client: client.clone(), daemon: Arc::clone(&state), proto: "http" });
    let https = Arc::new(HttpState { client, daemon: state, proto: "https" });
    // Both shutdown receivers are created here, before either
    // accept loop spawns: a receiver created inside the spawned
    // task can subscribe after `stop` already sent, and its
    // `changed()` would then never fire, hanging `stop` on the
    // awaited accept task. A clone of the same receiver goes to
    // each loop; the original stays in the handle.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let connections: Arc<Mutex<JoinSet<()>>> = Arc::new(Mutex::new(JoinSet::new()));
    let terminated = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(accept_loop(AcceptLoopArgs {
        listener: http_listener,
        http,
        tls: None,
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx: shutdown_rx.clone(),
        connections: Arc::clone(&connections),
        terminated: Arc::clone(&terminated),
        label: "proxy",
    }));
    let tls_task = match (tls_listener, tls_acceptor) {
        (Some(listener), Some(acceptor)) => Some(tokio::spawn(accept_loop(AcceptLoopArgs {
            listener,
            http: https,
            tls: Some(acceptor),
            shutdown_tx: shutdown_tx.clone(),
            shutdown_rx: shutdown_rx.clone(),
            connections: Arc::clone(&connections),
            terminated: Arc::clone(&terminated),
            label: "tls proxy",
        }))),
        _ => None,
    };
    Ok(ProxyHandle {
        port,
        tls_port,
        started_at: SystemTime::now(),
        shutdown: shutdown_tx,
        shutdown_rx,
        task,
        tls_task,
        connections,
        terminated,
    })
}

/// Arguments for one accept loop, bundled so the loop takes a
/// single parameter instead of eight (clippy::too_many_arguments).
struct AcceptLoopArgs {
    listener: TcpListener,
    http: Arc<HttpState>,
    tls: Option<TlsAcceptor>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    connections: Arc<Mutex<JoinSet<()>>>,
    terminated: Arc<AtomicBool>,
    label: &'static str,
}

/// Accept loop for one listener (plain HTTP, or TLS when `tls` is
/// `Some`). One loop per listener; both share the shutdown signal,
/// the connection set, and the terminated flag, so a dead listener
/// stops the whole proxy instead of leaving the other half serving.
async fn accept_loop(args: AcceptLoopArgs) {
    let AcceptLoopArgs {
        listener,
        http,
        tls,
        shutdown_tx,
        mut shutdown_rx,
        connections,
        terminated,
        label,
    } = args;
    let mut consecutive_errors = 0u32;
    loop {
        // The receiver was created in `start_proxy`, before this
        // task spawned, so its value is never a missed signal:
        // check it before waiting, or `stop` sent between two
        // iterations would leave this loop blocked in `select!`
        // on a `changed()` that never fires again.
        if *shutdown_rx.borrow() {
            break;
        }
        // Reap finished connection tasks while serving, so the
        // set does not grow for the lifetime of the proxy: `stop`
        // used to be the only place `join_next` ran.
        {
            let mut conns = connections.lock().await;
            while conns.try_join_next().is_some() {}
        }
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        consecutive_errors = 0;
                        match &tls {
                            None => {
                                serve_connection(
                                    stream,
                                    Arc::clone(&http),
                                    shutdown_tx.subscribe(),
                                    Arc::clone(&connections),
                                )
                                .await;
                            }
                            Some(acceptor) => {
                                // The handshake is async: track it
                                // in the connection set so `stop`
                                // waits for it, and abort it when
                                // the proxy stops mid-handshake. A
                                // handshake that finishes after
                                // stop is dropped, never served.
                                let acceptor = acceptor.clone();
                                let http = Arc::clone(&http);
                                let mut conn_shutdown = shutdown_tx.subscribe();
                                let conns = Arc::clone(&connections);
                                conns.lock().await.spawn(async move {
                                    // The shutdown signal may have
                                    // arrived between accept and
                                    // subscribe: `subscribe()` marks
                                    // the current value seen, so a
                                    // `changed()` wait would never
                                    // fire for it. Check the value
                                    // first, before waiting on it.
                                    if *conn_shutdown.borrow() {
                                        return;
                                    }
                                    let tls_stream = tokio::select! {
                                        _ = conn_shutdown.changed() => return,
                                        accepted = tokio::time::timeout(
                                            TLS_HANDSHAKE_TIMEOUT,
                                            acceptor.accept(stream),
                                        ) => match accepted {
                                            Ok(Ok(stream)) => stream,
                                            Ok(Err(error)) => {
                                                // A failed handshake is
                                                // a client error (wrong
                                                // SNI, plain HTTP on the
                                                // TLS port, ...), not a
                                                // listener failure: drop
                                                // the connection and keep
                                                // listening. Counting
                                                // these toward termination
                                                // would let a port scan
                                                // kill the proxy.
                                                tracing::debug!(%error, "tls handshake failed");
                                                return;
                                            }
                                            Err(_) => {
                                                // A peer that connects
                                                // and says nothing must
                                                // not hold this task
                                                // (and `proxy.stop`)
                                                // forever.
                                                tracing::debug!("tls handshake timed out");
                                                return;
                                            }
                                        },
                                    };
                                    if *conn_shutdown.borrow() {
                                        return;
                                    }
                                    // Run the body directly: this
                                    // task is already tracked in the
                                    // connection set, so routing it
                                    // through `serve_connection`
                                    // would lock `connections` a
                                    // second time to spawn a second
                                    // task for the same connection.
                                    serve_connection_body(tls_stream, http, conn_shutdown).await;
                                });
                            }
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "{label} accept error");
                        consecutive_errors += 1;
                        match accept_retry_delay(consecutive_errors) {
                            Some(delay) => tokio::time::sleep(delay).await,
                            None => {
                                tracing::error!(
                                    "{label} listener failed repeatedly; proxy terminated"
                                );
                                // Wake the connections too: a
                                // dead listener must not leave
                                // keep-alive connections serving.
                                let _ = shutdown_tx.send(true);
                                terminated.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Serve one accepted connection (plain HTTP, or a TLS stream
/// whose handshake already succeeded) as HTTP/1.1, until it
/// closes or the proxy shuts down. Tracked in the connection set
/// so `proxy.stop` waits for its graceful shutdown.
async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    http: Arc<HttpState>,
    conn_shutdown: watch::Receiver<bool>,
    connections: Arc<Mutex<JoinSet<()>>>,
) {
    connections.lock().await.spawn(serve_connection_body(stream, http, conn_shutdown));
}

/// The body of `serve_connection`: the HTTP/1.1 serving itself,
/// without registering a task. The TLS path calls this directly
/// from its handshake task, which is already in the connection
/// set; the plain-HTTP path goes through `serve_connection`,
/// which registers it.
async fn serve_connection_body(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    http: Arc<HttpState>,
    mut conn_shutdown: watch::Receiver<bool>,
) {
    // Same missed-signal trap as the TLS handshake below:
    // this receiver may have subscribed after the shutdown
    // signal was sent, in which case `changed()` below would
    // never fire and the connection would wait forever for
    // request bytes that never come. Check the value first.
    if *conn_shutdown.borrow() {
        return;
    }
    let mut conn = Box::pin(http1::Builder::new().serve_connection(
        TokioIo::new(stream),
        service_fn(move |req| handle_request(Arc::clone(&http), req)),
    ));
    tokio::select! {
        _ = conn_shutdown.changed() => {
            // Keep polling until the connection finishes its
            // graceful shutdown below.
            conn.as_mut().graceful_shutdown();
        }
        result = conn.as_mut() => {
            if let Err(error) = result {
                tracing::warn!(%error, "proxy connection error");
            }
            return;
        }
    }
    if let Err(error) = conn.as_mut().await {
        tracing::warn!(%error, "proxy connection error");
    }
}

struct HttpState {
    client: Client<HttpConnector, Full<Bytes>>,
    daemon: Arc<DaemonState>,
    /// Scheme of the listener that accepted this connection
    /// ("http" or "https"), reported to upstreams as
    /// `X-Forwarded-Proto`.
    proto: &'static str,
}

/// Hop-by-hop headers that must not be copied through the proxy.
const HOP_HEADERS: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn text_response(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

/// The Herd placeholder page: a known domain with nothing serving it
/// yet. The 404 page for an unknown domain lives in `unknown_page`.
pub fn placeholder_page(domain: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{domain} - Herd</title></head>\
        <body><h1>{domain}</h1>\
        <p>This domain is known to Herd, but no service is running for it yet.</p>\
        <p>Start a service for this project with <code>herd services start &lt;name&gt;</code>, \
        or add an <code>index.html</code> to its <code>public/</code> folder.</p></body></html>"
    )
}

pub fn unknown_page(host: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>404 - Herd</title></head>\
        <body><h1>404</h1><p>Domain {host} is not known to Herd yet. \
        Link a project with <code>herd projects link &lt;path&gt; &lt;domain&gt;</code> \
        or park its folder with <code>herd projects park &lt;path&gt;</code>.</p></body></html>"
    )
}

/// Header names listed by a `Connection` header value: hop-by-hop
/// fields that must not be forwarded, in either direction. Parses
/// every `Connection` value (there can be several), comma-separated,
/// case-insensitive; names are returned lowercased, so they compare
/// directly against `HeaderName::as_str()`.
fn connection_tokens(headers: &hyper::HeaderMap) -> HashSet<String> {
    let mut out = HashSet::new();
    for value in headers.get_all("connection") {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let token = token.trim().to_ascii_lowercase();
                if !token.is_empty() {
                    out.insert(token);
                }
            }
        }
    }
    out
}

async fn handle_request(
    http: Arc<HttpState>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let host_bare = bare_host(&host);
    let path = req.uri().path().to_string();
    let routes = current_routes(&http.daemon).await;
    let route = resolve_route(&host, &path, &routes);
    match route {
        ResolvedRoute::Proxy { port } => match proxy_forward(&http, req, port).await {
            Ok(response) => Ok(response),
            Err(error) => Ok(text_response(
                StatusCode::BAD_GATEWAY,
                format!("<h1>502 Bad Gateway</h1><p>upstream 127.0.0.1:{port} failed: {error}</p>"),
            )),
        },
        ResolvedRoute::Static { file, content_type } => match tokio::fs::read(&file).await {
            Ok(bytes) => Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", content_type)
                .body(Full::new(Bytes::from(bytes)))
                .unwrap()),
            Err(_) => Ok(text_response(StatusCode::NOT_FOUND, "<h1>404</h1>".into())),
        },
        ResolvedRoute::Placeholder { domain } => {
            Ok(text_response(StatusCode::OK, placeholder_page(&domain)))
        }
        ResolvedRoute::Unknown => {
            Ok(text_response(StatusCode::NOT_FOUND, unknown_page(&host_bare)))
        }
    }
}

/// Forward one request to the upstream service on 127.0.0.1:`port`.
/// The listener is loopback-only, so `X-Forwarded-For` is always
/// 127.0.0.1. The whole upstream body is buffered in memory (dev
/// proxy; upstream is a local dev server, not the open internet).
async fn proxy_forward(
    http: &HttpState,
    req: Request<Incoming>,
    port: u16,
) -> Result<Response<Full<Bytes>>, anyhow::Error> {
    let path_and_query = req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let uri = format!("http://127.0.0.1:{port}{path_and_query}");
    let method = req.method().clone();
    // Fields the `Connection` header names are hop-by-hop: a client
    // can name any custom field there, and the fixed `HOP_HEADERS`
    // list alone would forward it.
    let request_hop_by_connection = connection_tokens(req.headers());
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in req.headers() {
        // `x-forwarded-proto` is set below from the listener's
        // scheme: copying the client's value and then setting ours
        // would append, and the upstream's `get` would return the
        // client's (spoofed) value first instead of the real one.
        // `x-forwarded-for` is the same: the proxy sets its own
        // value below, so the client's value must not be copied
        // or the upstream reads the spoofed address first.
        if HOP_HEADERS.contains(&name.as_str())
            || request_hop_by_connection.contains(name.as_str())
            || name.as_str() == "host"
            || name.as_str() == "x-forwarded-proto"
            || name.as_str() == "x-forwarded-for"
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder = builder.header("host", format!("127.0.0.1:{port}"));
    builder = builder.header("x-forwarded-for", "127.0.0.1");
    builder = builder.header("x-forwarded-proto", http.proto);
    let body_bytes = req.into_body().collect().await?.to_bytes();
    let out_req = builder.body(Full::new(body_bytes))?;
    let response = http.client.request(out_req).await?;
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await?.to_bytes();
    let mut out = Response::builder().status(parts.status);
    let response_hop_by_connection = connection_tokens(&parts.headers);
    for (name, value) in parts.headers.iter() {
        if HOP_HEADERS.contains(&name.as_str())
            || response_hop_by_connection.contains(name.as_str())
        {
            continue;
        }
        out = out.header(name, value);
    }
    Ok(out.body(Full::new(bytes))?)
}

/// Name of the process listening on `port`, best effort (Linux only):
/// `"<comm> (pid <pid>)"`, or `None` when it cannot be determined.
/// Anything else (non-Linux, no /proc access, no listener) is `None`,
/// never an error: the bind failure is reported either way.
#[cfg(target_os = "linux")]
pub fn port_owner(port: u16) -> Option<String> {
    let mut inodes = Vec::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(file) {
            inodes.extend(listening_inodes(&text, port));
        }
    }
    if inodes.is_empty() {
        return None;
    }
    let procs = std::fs::read_dir("/proc").ok()?;
    for entry in procs.flatten() {
        // Non-numeric entries (self, net, sys, ...) are skipped, not
        // fatal: a `?` here would abort the whole scan on the first
        // one. Same for fds that vanish mid-scan.
        let Ok(pid) = entry.file_name().to_str().unwrap_or("").parse::<u32>() else { continue };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else { continue };
            let target = target.to_string_lossy();
            if inodes.iter().any(|inode| target == format!("socket:[{inode}]")) {
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .map(|c| c.trim().to_string())
                    .unwrap_or_default();
                if comm.is_empty() {
                    return Some(format!("pid {pid}"));
                }
                return Some(format!("{comm} (pid {pid})"));
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub fn port_owner(_port: u16) -> Option<String> {
    None
}

/// Inodes of LISTEN sockets bound to `port` in one `/proc/net/tcp`
/// (or tcp6) dump. Pure function, unit-tested below.
#[cfg(target_os = "linux")]
fn listening_inodes(proc_net_tcp: &str, port: u16) -> Vec<u64> {
    let mut inodes = Vec::new();
    for line in proc_net_tcp.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // fields[1] is local_address "IP:PORT" in hex, fields[3] is
        // the state (0A = LISTEN), fields[9] is the socket inode.
        let Some((_, hex_port)) = fields[1].split_once(':') else { continue };
        let Ok(bound) = u16::from_str_radix(hex_port, 16) else { continue };
        if bound != port || fields[3] != "0A" {
            continue;
        }
        if let Ok(inode) = fields[9].parse::<u64>() {
            inodes.push(inode);
        }
    }
    inodes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Link, ServiceDef};
    use std::fs;

    /// Exclusive temp dir: created with `create_dir` (never reused),
    /// removed on drop, so a failing test cannot leave its fixture
    /// behind (R3N-8). Same pattern as the `TempDirGuard` in the
    /// integration tests. Derefs to `PathBuf`, so existing
    /// `dir.join(...)` / `dir.to_str()` uses keep working.
    struct TempDirGuard {
        path: PathBuf,
    }

    static TEMP_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            for _ in 0..100 {
                let n = TEMP_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let path = std::env::temp_dir()
                    .join(format!("herd-proxy-test-{tag}-{}-{nanos}-{n}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
                }
            }
            panic!("cannot create an exclusive temp dir for {tag}");
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    impl std::ops::Deref for TempDirGuard {
        type Target = PathBuf;
        fn deref(&self) -> &PathBuf {
            &self.path
        }
    }

    impl AsRef<Path> for TempDirGuard {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    fn tmp_dir(tag: &str) -> TempDirGuard {
        TempDirGuard::new(tag)
    }

    fn state_with(links: Vec<(&str, &str)>, services: Vec<ServiceDef>) -> State {
        State {
            version: 1,
            links: links
                .into_iter()
                .map(|(path, domain)| Link { path: path.into(), domain: domain.into() })
                .collect(),
            services,
            ..Default::default()
        }
    }

    fn service(name: &str, workdir: Option<&str>, port: Option<u16>) -> ServiceDef {
        ServiceDef {
            name: name.into(),
            command: "python3".into(),
            args: vec![],
            port,
            workdir: workdir.map(str::to_string),
            kind: None,
            env: Vec::new(),
        }
    }

    #[test]
    fn running_service_with_port_wins_over_static() {
        let dir = tmp_dir("proxy-wins");
        let web = dir.join("web");
        fs::create_dir_all(web.join("public")).unwrap();
        fs::write(web.join("public").join("index.html"), "static").unwrap();
        let state = state_with(
            vec![(web.to_str().unwrap(), "myapp.test")],
            vec![service("web", Some(web.to_str().unwrap()), Some(18081))],
        );
        let running: HashSet<String> = ["web".to_string()].into_iter().collect();
        let routes = compute_routes(&state, &running, &[]);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].target, RouteTarget::Proxy { service: "web".into(), port: 18081 });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stopped_service_falls_back_to_static() {
        let dir = tmp_dir("stopped-static");
        let web = dir.join("web");
        fs::create_dir_all(web.join("public")).unwrap();
        fs::write(web.join("public").join("index.html"), "static").unwrap();
        let state = state_with(
            vec![(web.to_str().unwrap(), "myapp.test")],
            vec![service("web", Some(web.to_str().unwrap()), Some(18081))],
        );
        let routes = compute_routes(&state, &HashSet::new(), &[]);
        assert_eq!(routes[0].target, RouteTarget::Static { docroot: web.join("public") });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn service_without_port_or_workdir_never_proxies() {
        let dir = tmp_dir("no-port");
        let web = dir.join("web");
        fs::create_dir_all(&web).unwrap();
        let state = state_with(
            vec![(web.to_str().unwrap(), "myapp.test")],
            vec![
                service("noport", Some(web.to_str().unwrap()), None),
                service("noworkdir", None, Some(18081)),
            ],
        );
        let running: HashSet<String> =
            ["noport".to_string(), "noworkdir".to_string()].into_iter().collect();
        let routes = compute_routes(&state, &running, &[]);
        assert_eq!(routes[0].target, RouteTarget::Placeholder);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn service_for_another_project_does_not_capture_domain() {
        let dir = tmp_dir("other-project");
        let web = dir.join("web");
        let api = dir.join("api");
        fs::create_dir_all(&web).unwrap();
        fs::create_dir_all(&api).unwrap();
        let state = state_with(
            vec![(web.to_str().unwrap(), "myapp.test")],
            vec![service("api", Some(api.to_str().unwrap()), Some(18081))],
        );
        let running: HashSet<String> = ["api".to_string()].into_iter().collect();
        let routes = compute_routes(&state, &running, &[]);
        assert_eq!(routes[0].target, RouteTarget::Placeholder);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn docroot_order_prefers_public_then_dist_then_root() {
        let dir = tmp_dir("docroot-order");
        let web = dir.join("web");
        for sub in ["public", "dist", "build", "out", "static"] {
            fs::create_dir_all(web.join(sub)).unwrap();
            fs::write(web.join(sub).join("index.html"), sub).unwrap();
        }
        assert_eq!(find_docroot(&web), Some(web.join("public")));
        fs::remove_file(web.join("public").join("index.html")).unwrap();
        assert_eq!(find_docroot(&web), Some(web.join("dist")));
        for sub in ["dist", "build", "out", "static"] {
            fs::remove_file(web.join(sub).join("index.html")).unwrap();
        }
        assert_eq!(find_docroot(&web), None);
        fs::write(web.join("index.html"), "root").unwrap();
        assert_eq!(find_docroot(&web), Some(web.clone()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn docroot_is_per_domain_not_shared() {
        let dir = tmp_dir("per-domain");
        let a = dir.join("a");
        let b = dir.join("b");
        fs::create_dir_all(a.join("public")).unwrap();
        fs::write(a.join("public").join("index.html"), "a").unwrap();
        fs::create_dir_all(&b).unwrap();
        let state = state_with(
            vec![(a.to_str().unwrap(), "a.test"), (b.to_str().unwrap(), "b.test")],
            vec![],
        );
        let routes = compute_routes(&state, &HashSet::new(), &[]);
        assert_eq!(routes[0].domain, "a.test");
        assert_eq!(routes[0].target, RouteTarget::Static { docroot: a.join("public") });
        assert_eq!(routes[1].domain, "b.test");
        assert_eq!(routes[1].target, RouteTarget::Placeholder);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn subdomain_resolves_to_the_same_site() {
        let routes = vec![RouteInfo {
            domain: "myapp.test".into(),
            project: "/srv/web".into(),
            target: RouteTarget::Proxy { service: "web".into(), port: 18081 },
        }];
        assert_eq!(
            resolve_route("api.myapp.test", "/foo", &routes),
            ResolvedRoute::Proxy { port: 18081 }
        );
        assert_eq!(
            resolve_route("MyApp.TEST:80", "/", &routes),
            ResolvedRoute::Proxy { port: 18081 }
        );
    }

    #[test]
    fn static_file_directory_and_traversal() {
        let dir = tmp_dir("static-resolve");
        let docroot = dir.join("public");
        fs::create_dir_all(docroot.join("docs")).unwrap();
        fs::write(docroot.join("index.html"), "home").unwrap();
        fs::write(docroot.join("docs").join("index.html"), "docs").unwrap();
        let routes = vec![RouteInfo {
            domain: "static.test".into(),
            project: dir.to_str().unwrap().into(),
            target: RouteTarget::Static { docroot: docroot.clone() },
        }];
        assert_eq!(
            resolve_route("static.test", "/", &routes),
            ResolvedRoute::Static {
                file: fs::canonicalize(docroot.join("index.html")).unwrap(),
                content_type: "text/html; charset=utf-8",
            }
        );
        assert_eq!(
            resolve_route("static.test", "/docs/", &routes),
            ResolvedRoute::Static {
                file: fs::canonicalize(docroot.join("docs").join("index.html")).unwrap(),
                content_type: "text/html; charset=utf-8",
            }
        );
        // Traversal escapes the docroot: placeholder, never the file.
        assert_eq!(
            resolve_route("static.test", "/../Cargo.toml", &routes),
            ResolvedRoute::Placeholder { domain: "static.test".into() }
        );
        assert_eq!(
            resolve_route("static.test", "/nope.html", &routes),
            ResolvedRoute::Placeholder { domain: "static.test".into() }
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn service_workdir_trailing_dot_matches_link() {
        let dir = tmp_dir("workdir-dot");
        let web = dir.join("web");
        fs::create_dir_all(&web).unwrap();
        let state = state_with(
            vec![(web.to_str().unwrap(), "myapp.test")],
            vec![service("web", Some(&format!("{}/.", web.to_str().unwrap())), Some(18081))],
        );
        let running: HashSet<String> = ["web".to_string()].into_iter().collect();
        let routes = compute_routes(&state, &running, &[]);
        assert_eq!(routes[0].target, RouteTarget::Proxy { service: "web".into(), port: 18081 });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn service_workdir_dotdot_spelling_matches_link() {
        let dir = tmp_dir("workdir-dotdot");
        let web = dir.join("web");
        fs::create_dir_all(&web).unwrap();
        let state = state_with(
            vec![(web.to_str().unwrap(), "myapp.test")],
            vec![service(
                "web",
                Some(&format!("{}/sub/../web", dir.to_str().unwrap())),
                Some(18081),
            )],
        );
        let running: HashSet<String> = ["web".to_string()].into_iter().collect();
        let routes = compute_routes(&state, &running, &[]);
        assert_eq!(routes[0].target, RouteTarget::Proxy { service: "web".into(), port: 18081 });
        fs::remove_dir_all(dir).unwrap();
    }

    fn parked_entry(domain: &str, project: &Path) -> (String, PathBuf) {
        (domain.to_string(), project.to_path_buf())
    }

    #[test]
    fn parked_project_with_docroot_serves_static() {
        let dir = tmp_dir("parked-static");
        let web = dir.join("myapp");
        fs::create_dir_all(web.join("public")).unwrap();
        fs::write(web.join("public").join("index.html"), "parked").unwrap();
        let state = state_with(vec![], vec![]);
        let routes = compute_routes(&state, &HashSet::new(), &[parked_entry("myapp.test", &web)]);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].domain, "myapp.test");
        assert_eq!(routes[0].project, web.to_string_lossy());
        assert_eq!(routes[0].target, RouteTarget::Static { docroot: web.join("public") });
        assert_eq!(
            resolve_route("myapp.test", "/", &routes),
            ResolvedRoute::Static {
                file: fs::canonicalize(web.join("public").join("index.html")).unwrap(),
                content_type: "text/html; charset=utf-8",
            }
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parked_project_without_docroot_is_placeholder() {
        let dir = tmp_dir("parked-placeholder");
        let web = dir.join("myapp");
        fs::create_dir_all(&web).unwrap();
        let state = state_with(vec![], vec![]);
        let routes = compute_routes(&state, &HashSet::new(), &[parked_entry("myapp.test", &web)]);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].target, RouteTarget::Placeholder);
        assert_eq!(
            resolve_route("myapp.test", "/", &routes),
            ResolvedRoute::Placeholder { domain: "myapp.test".into() }
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parked_project_with_running_service_proxies() {
        let dir = tmp_dir("parked-proxy");
        let web = dir.join("myapp");
        fs::create_dir_all(web.join("public")).unwrap();
        fs::write(web.join("public").join("index.html"), "static").unwrap();
        let state =
            state_with(vec![], vec![service("web", Some(web.to_str().unwrap()), Some(18081))]);
        let running: HashSet<String> = ["web".to_string()].into_iter().collect();
        let routes = compute_routes(&state, &running, &[parked_entry("myapp.test", &web)]);
        assert_eq!(routes[0].target, RouteTarget::Proxy { service: "web".into(), port: 18081 });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn linked_route_wins_over_parked_entry_with_the_same_domain() {
        let dir = tmp_dir("linked-wins");
        let linked = dir.join("linked");
        let parked = dir.join("parked");
        fs::create_dir_all(&linked).unwrap();
        fs::create_dir_all(&parked).unwrap();
        let state = state_with(vec![(linked.to_str().unwrap(), "myapp.test")], vec![]);
        let routes =
            compute_routes(&state, &HashSet::new(), &[parked_entry("myapp.test", &parked)]);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].project, linked.to_string_lossy());
        assert_eq!(routes[0].target, RouteTarget::Placeholder);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn duplicate_parked_auto_domain_first_by_path_wins() {
        let dir = tmp_dir("parked-dup");
        let first = dir.join("aaa");
        let second = dir.join("zzz");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        let state = state_with(vec![], vec![]);
        // Entries arrive in known_projects order (sorted by path),
        // so the first entry wins the shared auto-domain.
        let routes = compute_routes(
            &state,
            &HashSet::new(),
            &[parked_entry("dup.test", &first), parked_entry("dup.test", &second)],
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].domain, "dup.test");
        assert_eq!(routes[0].project, first.to_string_lossy());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn service_with_canonical_workdir_captures_symlinked_parked_project() {
        let dir = tmp_dir("parked-service-symlink");
        let real = dir.join("real").join("app");
        fs::create_dir_all(&real).unwrap();
        let park = dir.join("park");
        fs::create_dir_all(&park).unwrap();
        std::os::unix::fs::symlink(&real, park.join("app")).unwrap();
        // `services.create` stores the canonical workdir, while the
        // parked route carries the symlinked path, so only a canonical
        // comparison lets the running service capture the domain.
        // No docroot: without the match the target is Placeholder.
        let canonical = fs::canonicalize(&real).unwrap();
        let state = state_with(
            vec![],
            vec![service("web", Some(canonical.to_str().unwrap()), Some(18081))],
        );
        let running: HashSet<String> = ["web".to_string()].into_iter().collect();
        let routes =
            compute_routes(&state, &running, &[parked_entry("app.test", &park.join("app"))]);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].target, RouteTarget::Proxy { service: "web".into(), port: 18081 });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn percent_encoded_static_paths() {
        let dir = tmp_dir("pct-decode");
        let docroot = dir.join("public");
        fs::create_dir_all(&docroot).unwrap();
        fs::write(docroot.join("hello world.html"), "spaced").unwrap();
        fs::write(docroot.join("index.html"), "home").unwrap();
        let routes = vec![RouteInfo {
            domain: "static.test".into(),
            project: dir.to_str().unwrap().into(),
            target: RouteTarget::Static { docroot: docroot.clone() },
        }];
        assert_eq!(
            resolve_route("static.test", "/hello%20world.html", &routes),
            ResolvedRoute::Static {
                file: fs::canonicalize(docroot.join("hello world.html")).unwrap(),
                content_type: "text/html; charset=utf-8",
            }
        );
        // Encoded traversal must be caught after decoding.
        assert_eq!(
            resolve_route("static.test", "/%2e%2e/Cargo.toml", &routes),
            ResolvedRoute::Placeholder { domain: "static.test".into() }
        );
        assert_eq!(
            resolve_route("static.test", "/%2E%2E/Cargo.toml", &routes),
            ResolvedRoute::Placeholder { domain: "static.test".into() }
        );
        // Invalid UTF-8 after decoding is rejected, not served.
        assert_eq!(
            resolve_route("static.test", "/%FF.html", &routes),
            ResolvedRoute::Placeholder { domain: "static.test".into() }
        );
        // A malformed escape is rejected.
        assert_eq!(
            resolve_route("static.test", "/foo%2.html", &routes),
            ResolvedRoute::Placeholder { domain: "static.test".into() }
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_docroot_cannot_escape() {
        use std::os::unix::fs::symlink;
        let dir = tmp_dir("symlink-escape");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        let docroot = dir.join("public");
        fs::create_dir_all(&docroot).unwrap();
        fs::write(docroot.join("index.html"), "home").unwrap();
        fs::write(docroot.join("real.txt"), "real").unwrap();
        symlink(&outside, docroot.join("private")).unwrap();
        let routes = vec![RouteInfo {
            domain: "static.test".into(),
            project: dir.to_str().unwrap().into(),
            target: RouteTarget::Static { docroot: docroot.clone() },
        }];
        assert_eq!(
            resolve_route("static.test", "/private/secret.txt", &routes),
            ResolvedRoute::Placeholder { domain: "static.test".into() }
        );
        // A real file inside the docroot still serves.
        assert_eq!(
            resolve_route("static.test", "/real.txt", &routes),
            ResolvedRoute::Static {
                file: fs::canonicalize(docroot.join("real.txt")).unwrap(),
                content_type: "text/plain; charset=utf-8",
            }
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn symlink_to_extensionless_file_keeps_logical_mime() {
        // R2A-18: `theme.css` symlinked to an extensionless file
        // must still be served as text/css. The MIME comes from
        // the requested name, the bytes from the canonical path.
        use std::os::unix::fs::symlink;
        let dir = tmp_dir("symlink-mime");
        let docroot = dir.join("public");
        fs::create_dir_all(&docroot).unwrap();
        fs::write(docroot.join("index.html"), "home").unwrap();
        fs::write(docroot.join("theme"), "body { color: red; }").unwrap();
        symlink(docroot.join("theme"), docroot.join("theme.css")).unwrap();
        let routes = vec![RouteInfo {
            domain: "static.test".into(),
            project: dir.to_str().unwrap().into(),
            target: RouteTarget::Static { docroot: docroot.clone() },
        }];
        assert_eq!(
            resolve_route("static.test", "/theme.css", &routes),
            ResolvedRoute::Static {
                file: fs::canonicalize(docroot.join("theme")).unwrap(),
                content_type: "text/css; charset=utf-8",
            }
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn explicit_child_link_beats_parent() {
        let routes = vec![
            RouteInfo {
                domain: "app.test".into(),
                project: "/srv/app".into(),
                target: RouteTarget::Placeholder,
            },
            RouteInfo {
                domain: "z.app.test".into(),
                project: "/srv/z".into(),
                target: RouteTarget::Proxy { service: "z".into(), port: 18081 },
            },
        ];
        assert_eq!(resolve_route("z.app.test", "/", &routes), ResolvedRoute::Proxy { port: 18081 });
        assert_eq!(
            resolve_route("api.z.app.test", "/", &routes),
            ResolvedRoute::Proxy { port: 18081 }
        );
        assert_eq!(
            resolve_route("app.test", "/", &routes),
            ResolvedRoute::Placeholder { domain: "app.test".into() }
        );
        assert_eq!(
            resolve_route("other.app.test", "/", &routes),
            ResolvedRoute::Placeholder { domain: "app.test".into() }
        );
    }

    #[test]
    fn connection_header_names_hop_by_hop_fields() {
        // M-34: every `Connection` value is parsed, comma-split,
        // and lowercased, so a custom field named there is
        // stripped in both copy loops.
        let mut headers = hyper::HeaderMap::new();
        headers.insert("connection", "X-Custom-Hop, keep-alive".parse().unwrap());
        headers.append("connection", "X-Other".parse().unwrap());
        let tokens = connection_tokens(&headers);
        assert!(tokens.contains("x-custom-hop"), "{tokens:?}");
        assert!(tokens.contains("x-other"), "{tokens:?}");
        assert!(tokens.contains("keep-alive"), "{tokens:?}");
        assert!(!tokens.contains("content-type"), "{tokens:?}");
        assert!(connection_tokens(&hyper::HeaderMap::new()).is_empty());
        // A value that is only whitespace/commas names nothing.
        let mut headers = hyper::HeaderMap::new();
        headers.insert("connection", " , ".parse().unwrap());
        assert!(connection_tokens(&headers).is_empty());
    }

    #[test]
    fn accept_retry_backoff_then_terminates() {
        assert_eq!(accept_retry_delay(1), Some(Duration::from_millis(100)));
        assert_eq!(accept_retry_delay(2), Some(Duration::from_millis(200)));
        assert_eq!(accept_retry_delay(4), Some(Duration::from_millis(800)));
        assert_eq!(accept_retry_delay(5), Some(Duration::from_secs(1)));
        assert_eq!(accept_retry_delay(10), Some(Duration::from_secs(1)));
        assert_eq!(accept_retry_delay(11), None);
        assert_eq!(accept_retry_delay(100), None);
    }

    #[test]
    fn unlinked_host_is_unknown() {
        let routes = vec![RouteInfo {
            domain: "myapp.test".into(),
            project: "/srv/web".into(),
            target: RouteTarget::Placeholder,
        }];
        assert_eq!(resolve_route("stranger.test", "/", &routes), ResolvedRoute::Unknown);
        assert_eq!(resolve_route("", "/", &routes), ResolvedRoute::Unknown);
        // A suffix lookalike is not a subdomain: "notmyapp.test" must
        // not match "myapp.test".
        assert_eq!(resolve_route("notmyapp.test", "/", &routes), ResolvedRoute::Unknown);
    }

    #[test]
    fn placeholder_page_names_the_domain() {
        let page = placeholder_page("blog.test");
        assert!(page.contains("blog.test"));
        assert!(page.contains("herd services start"));
        let page = unknown_page("stranger.test");
        assert!(page.contains("stranger.test"));
        assert!(page.contains("404"));
    }

    #[test]
    fn bind_error_message_normalizes_windows_address_in_use() {
        let windows_text = "Only one usage of each socket address (protocol/network address/port) is normally permitted. (os error 10048)";
        let error = io::Error::new(io::ErrorKind::AddrInUse, windows_text);
        let message = bind_error_message(50378, &error);
        assert_eq!(message, "cannot bind 127.0.0.1:50378: Address already in use");
        assert!(!message.contains("Only one usage"), "{message}");
    }

    #[test]
    fn bind_error_message_keeps_unix_address_in_use_verbatim() {
        let error =
            io::Error::new(io::ErrorKind::AddrInUse, "Address already in use (os error 98)");
        assert_eq!(
            bind_error_message(80, &error),
            "cannot bind 127.0.0.1:80: Address already in use (os error 98)"
        );
    }

    #[test]
    fn bind_error_message_keeps_other_errors_verbatim() {
        let error =
            io::Error::new(io::ErrorKind::PermissionDenied, "Permission denied (os error 13)");
        assert_eq!(
            bind_error_message(80, &error),
            "cannot bind 127.0.0.1:80: Permission denied (os error 13)"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_net_tcp_parser_finds_listen_inode() {
        let sample = "  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode\n\
             0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n\
             1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99999 1 0000000000000000 100 0 0 10 0\n\
             2: 00000000:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 77777 1 0000000000000000 100 0 0 10 0\n";
        // Port 80 (0x50) LISTEN: inodes 12345 only; 99999 is port 8080,
        // 77777 is port 80 but state 01, not LISTEN.
        assert_eq!(listening_inodes(sample, 80), vec![12345]);
        assert_eq!(listening_inodes(sample, 8080), vec![99999]);
        assert!(listening_inodes(sample, 443).is_empty());
    }
}
