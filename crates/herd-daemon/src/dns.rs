//! Embedded DNS server for known `.test` domains (PR-2,
//! protocol 1.4). Answers `*.test` from the known domains in
//! `state.db` (linked domains plus the auto-domains of projects
//! at or directly inside a parked folder) and forwards everything
//! else to the system resolver. Answers are computed from state
//! every time they are needed; nothing DNS specific is stored,
//! the same as the proxy routes in `proxy.rs`.
//!
//! Answer rules for one name (plan section 3, spike PR-0 section 3):
//! 1. A known `.test` name, or a subdomain of one, answers
//!    127.0.0.1, TTL 60, for A queries. Other query types on a
//!    known name answer NOERROR with no records.
//! 2. A `.test` name that is not known answers NXDOMAIN.
//! 3. Anything else is forwarded to the upstream resolver.
//!
//! The forwarder talks TCP only, with a 2s timeout and 1 attempt
//! (the hickory defaults are 5s x 2 attempts, which the spike
//! measured as a 10s SERVFAIL when the upstream is dead). TCP
//! forwarding measured a 1ms median in the spike, and TCP is the
//! only upstream transport that works in the sandbox (UDP sendto
//! is blocked there). The server itself still binds UDP 53 as
//! well as TCP 53; DNS-over-UDP is untested in the sandbox and
//! must be verified on a real machine before PR-2 merges.
//!
//! API usage was verified against the hickory 0.26.3 crate
//! sources: `Server` (not `ServerFuture`), `register_listener`
//! takes a third argument, `TokioRuntimeProvider` lives in
//! `hickory_resolver::net::runtime`, the shutdown token cancels
//! `block_until_done`, and the resolver timeout/attempts live on
//! `ResolverOpts` via `ResolverBuilder::options_mut`. Versions
//! are pinned exactly in the workspace `Cargo.toml`.

use crate::runtimes::{DRAIN_CHANNEL_BOUND, collect_drain, drain_pipe, kill_child_tree};
#[cfg(target_os = "linux")]
use crate::runtimes::{find_program, path_dirs};
use crate::{DaemonState, KNOWN_SCAN_DEPTH, known_domains_in, proxy::port_owner, state::Link};
use async_trait::async_trait;
use hickory_proto::{
    op::{Header, HeaderCounts, ResponseCode},
    rr::{RData, Record, RecordType, rdata::A, rdata::SOA},
};
use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::{DnsError, NetError, runtime::TokioRuntimeProvider},
};
use hickory_server::{
    net::runtime::Time,
    proto::op::Metadata,
    server::{Request, RequestHandler, ResponseHandler, ResponseInfo, Server},
    zone_handler::MessageResponseBuilder,
};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex, atomic::AtomicBool, mpsc},
    time::{Duration, SystemTime},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Default DNS listen port. `dns.start` accepts an explicit port
/// for tests; production use is port 53.
pub const DEFAULT_DNS_PORT: u16 = 53;

/// TTL for local `.test` answers.
pub const LOCAL_TTL: u32 = 60;

/// Upstream timeout: the hickory default is 5s, which the spike
/// measured as a 10s SERVFAIL when the upstream is dead (5s x 2
/// attempts). 2s x 1 attempt fails fast for a local forwarder.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);

/// Upstream attempts: 1, for the same reason as `UPSTREAM_TIMEOUT`.
pub const UPSTREAM_ATTEMPTS: usize = 1;

/// Normalize a queried DNS name: lowercase, no trailing dot.
pub fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_lowercase()
}

/// True when the name is under the `.test` suffix.
pub fn is_test_name(name: &str) -> bool {
    normalize_name(name).ends_with(".test")
}

/// Answer for a `.test` name from a list of known domains:
/// exact match, or a sub-domain of a known domain (plan section
/// 3: `<sub>.nama.test` goes to the same site). Returns None
/// when the name is not a known `.test` name. Pure over the
/// domain list, so it can be unit-tested without a store.
pub fn resolve_local_domains(name: &str, domains: &[String]) -> Option<Ipv4Addr> {
    let name = normalize_name(name);
    if !name.ends_with(".test") {
        return None;
    }
    for domain in domains {
        let domain = domain.to_lowercase();
        if name == domain || name.ends_with(&format!(".{domain}")) {
            return Some(Ipv4Addr::new(127, 0, 0, 1));
        }
    }
    None
}

/// Answer for a `.test` name from the link table: exact match, or a
/// sub-domain of a linked domain (plan section 3: `<sub>.nama.test`
/// goes to the same site). Returns None when the name is not a
/// linked `.test` name.
pub fn resolve_local(name: &str, links: &[Link]) -> Option<Ipv4Addr> {
    let domains: Vec<String> = links.iter().map(|link| link.domain.clone()).collect();
    resolve_local_domains(name, &domains)
}

/// First nameserver in a `resolv.conf` text. Pure over the text so
/// it can be unit-tested without touching the system file.
pub fn first_nameserver(resolv_conf: &str) -> Option<Ipv4Addr> {
    for line in resolv_conf.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        if let Some(ip) = fields.next().and_then(|text| text.parse::<IpAddr>().ok())
            && let IpAddr::V4(ipv4) = ip
        {
            return Some(ipv4);
        }
    }
    None
}

/// The system resolver to forward to: the first nameserver in
/// `/etc/resolv.conf` (Unix). `None` on Windows and on machines
/// without a resolv.conf nameserver; the caller must then fail
/// clearly or take an explicit `--upstream`.
pub fn system_upstream() -> Option<IpAddr> {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/etc/resolv.conf")
            .ok()
            .and_then(|text| first_nameserver(&text))
            .map(IpAddr::V4)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Build the upstream forwarder: TCP only, 2s timeout, 1 attempt.
/// The port is carried on the connection config, so a test can
/// point the forwarder at a fake upstream on a high port. The
/// hosts file is never consulted: a hosts entry for a forwarded
/// name would otherwise override the upstream answer, and the
/// doctor's direct probe (which uses this forwarder) could
/// report `ok` without ever querying the Herd server.
pub fn build_forwarder(upstream: IpAddr, upstream_port: u16) -> Result<TokioResolver, String> {
    let mut connection = ConnectionConfig::tcp();
    connection.port = upstream_port;
    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
        upstream,
        true,
        vec![connection],
    )]);
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    builder.options_mut().timeout = UPSTREAM_TIMEOUT;
    builder.options_mut().attempts = UPSTREAM_ATTEMPTS;
    builder.options_mut().use_hosts_file = ResolveHosts::Never;
    builder.build().map_err(|error| format!("cannot build DNS forwarder: {error}"))
}

/// The hickory request handler: known `.test` answers from the
/// daemon's known domains (linked domains plus parked auto-domains),
/// NXDOMAIN for unknown `.test` names, forwarding for everything
/// else. State is cloned from the store on every request and the
/// lock is dropped before the parked-folder scan, so a park or
/// link made after the server started is answered immediately,
/// with no reload step.
pub struct HerdDnsHandler {
    daemon: Arc<DaemonState>,
    resolver: Arc<TokioResolver>,
    inflight: Arc<InflightTracker>,
}

#[async_trait]
impl RequestHandler for HerdDnsHandler {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handler: R,
    ) -> ResponseInfo {
        // Counted from entry to exit, so `DnsHandle::stop`
        // can drain queries already accepted (see
        // `InflightTracker`).
        let _inflight = self.inflight.enter();
        let builder = MessageResponseBuilder::from_message_request(request);
        let metadata = Metadata::response_from_request(&request.metadata);
        let Some(query) = request.queries.queries().first() else {
            let response = builder.error_msg(&request.metadata, ResponseCode::FormErr);
            return send(response_handler, request, response).await;
        };
        let name = query.name().to_string();
        let qtype = query.query_type();
        // Non-`.test` names never resolve locally, so skip the
        // parked-folder scan for them and forward directly.
        let domains: Vec<String> = if is_test_name(&name) {
            let state_snapshot = {
                let store = self.daemon.store.read().await;
                store.state.clone()
            };
            known_domains_in(&state_snapshot, KNOWN_SCAN_DEPTH)
        } else {
            Vec::new()
        };

        // Known `.test` name: answer locally.
        if let Some(ip) = resolve_local_domains(&name, &domains) {
            if qtype == RecordType::A {
                let record =
                    Record::from_rdata(query.name().clone().into(), LOCAL_TTL, RData::A(A(ip)));
                let response = builder.build(metadata, std::iter::once(&record), &[], &[], &[]);
                return send(response_handler, request, response).await;
            }
            // AAAA and friends on a known name: NOERROR, no records.
            let response = builder.build_no_records(metadata);
            return send(response_handler, request, response).await;
        }

        // Unknown `.test` name: it does not exist in our table.
        if is_test_name(&name) {
            let response = builder.error_msg(&request.metadata, ResponseCode::NXDomain);
            return send(response_handler, request, response).await;
        }

        // Everything else: forward to the upstream resolver.
        // A negative upstream answer keeps its response code
        // and its authority records; only a transport failure
        // becomes SERVFAIL.
        match self.resolver.lookup(query.name().clone(), qtype).await {
            Ok(lookup) => {
                let answers: Vec<Record> = lookup.answers().to_vec();
                let response = builder.build(metadata, answers.iter(), &[], &[], &[]);
                send(response_handler, request, response).await
            }
            Err(error) => match negative_response_parts(&error) {
                Some((code, soa, authorities)) => {
                    let mut metadata = metadata;
                    metadata.response_code = code;
                    let soa_record = soa.map(|record| {
                        Record::from_rdata(
                            record.name.clone(),
                            record.ttl,
                            RData::SOA(record.data.clone()),
                        )
                    });
                    let response = builder.build(
                        metadata,
                        std::iter::empty(),
                        authorities.iter().copied(),
                        soa_record.iter(),
                        std::iter::empty(),
                    );
                    send(response_handler, request, response).await
                }
                None => {
                    let response = builder.error_msg(&request.metadata, ResponseCode::ServFail);
                    send(response_handler, request, response).await
                }
            },
        }
    }
}

/// The parts of an upstream negative answer worth preserving:
/// its response code, its SOA record, and its authority
/// records. `None` when the error is not a negative answer (a
/// transport failure, a timeout, a refused connection), which
/// stays SERVFAIL. The SOA record appears exactly once: hickory
/// puts it in both `NoRecords.soa` and `NoRecords.authorities`
/// (it is extracted from the authority section), and the
/// response builder chains the separate SOA slot back into the
/// authority section, so forwarding both would emit it twice.
/// Authority records that are the same SOA are dropped here;
/// the separate SOA slot carries it. An explicit upstream
/// refusal (REFUSED, SERVFAIL, and friends) keeps its code too.
/// Split out so the mapping is unit-testable without a live
/// upstream.
type NegativeResponse<'a> = Option<(ResponseCode, Option<&'a Record<SOA>>, Vec<&'a Record>)>;

fn negative_response_parts(error: &NetError) -> NegativeResponse<'_> {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
            let authorities: &[Record] = no_records.authorities.as_deref().unwrap_or_default();
            let authorities: Vec<&Record> = match &no_records.soa {
                Some(soa) => authorities
                    .iter()
                    .filter(|record| {
                        record.record_type() != RecordType::SOA || record.name != soa.name
                    })
                    .collect(),
                None => authorities.iter().collect(),
            };
            Some((no_records.response_code, no_records.soa.as_deref(), authorities))
        }
        NetError::Dns(DnsError::ResponseCode(code)) => Some((*code, None, Vec::new())),
        _ => None,
    }
}

/// Send a DNS response. A send failure means the client is gone;
/// log it and return a SERVFAIL info instead of unwrapping (the
/// spike flagged its own unwrap here as not production-safe).
async fn send<'a, R: ResponseHandler>(
    mut response_handler: R,
    request: &Request,
    response: hickory_server::zone_handler::MessageResponse<
        '_,
        'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
    >,
) -> ResponseInfo {
    match response_handler.send_response(response).await {
        Ok(info) => info,
        Err(error) => {
            warn!(%error, "dns response send failed");
            let mut metadata = Metadata::response_from_request(&request.metadata);
            metadata.response_code = ResponseCode::ServFail;
            ResponseInfo::from(Header { metadata, counts: HeaderCounts::default() })
        }
    }
}

/// How long `DnsHandle::stop` waits for queries already
/// accepted before giving up and letting the server task end.
/// The forwarder upstream timeout is 2s, so a forwarded query
/// in flight should finish inside this window; a query still
/// running after it is cut off by the shutdown anyway (see
/// `DnsHandle::stop`).
pub const DNS_STOP_DRAIN: Duration = Duration::from_secs(2);

/// In-flight DNS queries accepted by the handler. The handler
/// increments the count on entry and decrements it on exit, so
/// `DnsHandle::stop` can wait for queries it already accepted
/// instead of reporting stopped while one is still being
/// answered.
struct InflightTracker {
    count: std::sync::Mutex<usize>,
    empty: tokio::sync::Notify,
}

impl InflightTracker {
    fn new() -> Self {
        Self { count: std::sync::Mutex::new(0), empty: tokio::sync::Notify::new() }
    }

    fn enter(self: &Arc<Self>) -> InflightGuard {
        *self.count.lock().unwrap() += 1;
        InflightGuard { tracker: Arc::clone(self) }
    }

    async fn wait_empty(&self, deadline: Duration) {
        let start = std::time::Instant::now();
        loop {
            if *self.count.lock().unwrap() == 0 {
                return;
            }
            let remaining = deadline.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return;
            }
            tokio::select! {
                () = self.empty.notified() => {}
                () = tokio::time::sleep(remaining) => return,
            }
        }
    }
}

struct InflightGuard {
    tracker: Arc<InflightTracker>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut count = self.tracker.count.lock().unwrap();
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.tracker.empty.notify_waiters();
        }
    }
}

/// A running DNS server: its port, start time, upstream, the
/// shutdown token, and the server task. Stopping cancels the
/// token and waits for `block_until_done` to finish, so no query
/// is cut off mid-flight by dropping the task.
pub struct DnsHandle {
    pub port: u16,
    pub started_at: SystemTime,
    pub upstream: IpAddr,
    pub upstream_port: u16,
    inflight: Arc<InflightTracker>,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl DnsHandle {
    /// True when the server task already finished on its own (the
    /// listener died). `dns.status` reports such a handle as not
    /// running, and `dns.start` may replace it, mirroring the
    /// proxy's terminated-listener handling.
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Stop the server: cancel the shutdown token (no new
    /// accepts), wait up to `DNS_STOP_DRAIN` for queries already
    /// accepted to finish, then wait for the server task. The
    /// drain is best-effort, not a guarantee: hickory 0.26.3
    /// drops its per-socket `JoinSet` when the accept loop exits
    /// on shutdown, which aborts a forwarded query still
    /// waiting on its upstream at that moment, so a slow
    /// upstream can still lose its answer even inside the
    /// deadline. What the drain does buy is the window itself:
    /// a query that completes inside it is answered before the
    /// task is awaited, and `stop` never returns early while
    /// one is still running.
    pub async fn stop(self) {
        self.shutdown.cancel();
        self.inflight.wait_empty(DNS_STOP_DRAIN).await;
        let _ = self.task.await;
    }
}

/// Bind failure for `dns.start`, with the UDP/TCP protocol in the
/// message. Shares the proxy's normalization, so an address-in-use
/// failure always reports "Address already in use" on every OS and
/// the integration test's assertion holds on Windows too.
fn dns_bind_error_message(protocol: &str, port: u16, error: &std::io::Error) -> String {
    format!("cannot bind {protocol} 127.0.0.1:{port}: {}", crate::proxy::bind_error_text(error))
}

/// Start the DNS server on 127.0.0.1:`port`, answering `.test`
/// from the known domains and forwarding the rest to `upstream`.
/// Fails with a clear message when a socket cannot bind, naming
/// the owning process when it can be detected on Linux.
pub async fn start_dns(
    state: Arc<DaemonState>,
    port: u16,
    upstream: IpAddr,
    upstream_port: u16,
) -> Result<DnsHandle, String> {
    let resolver = Arc::new(build_forwarder(upstream, upstream_port)?);
    let inflight = Arc::new(InflightTracker::new());
    let handler =
        HerdDnsHandler { daemon: Arc::clone(&state), resolver, inflight: Arc::clone(&inflight) };
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);
    let udp = UdpSocket::bind(addr).await.map_err(|error| {
        let owner = port_owner(port).map(|name| format!(" (owned by {name})")).unwrap_or_default();
        format!("{}{owner}", dns_bind_error_message("UDP", port, &error))
    })?;
    let tcp = TcpListener::bind(addr).await.map_err(|error| {
        let owner = port_owner(port).map(|name| format!(" (owned by {name})")).unwrap_or_default();
        format!("{}{owner}", dns_bind_error_message("TCP", port, &error))
    })?;
    let mut server = Server::new(handler);
    server.register_socket(udp);
    server.register_listener(tcp, Duration::from_secs(5), 4096);
    let shutdown = server.shutdown_token().clone();
    let task = tokio::spawn(async move {
        if let Err(error) = server.block_until_done().await {
            warn!(%error, "dns server ended with error");
        }
    });
    Ok(DnsHandle {
        port,
        started_at: SystemTime::now(),
        upstream,
        upstream_port,
        inflight,
        shutdown,
        task,
    })
}

/// How the OS resolver was registered, for `dns.install` replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverMethod {
    /// Linux, systemd-resolved via `resolvectl`.
    Resolvectl,
    /// macOS, `/etc/resolver/test`.
    EtcResolver,
    /// Windows, NRPT rule.
    Nrpt,
}

impl ResolverMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Resolvectl => "resolvectl",
            Self::EtcResolver => "etc-resolver",
            Self::Nrpt => "nrpt",
        }
    }
}

/// How long `run_command` waits for a child process before
/// killing it. The daemon shells out to `ip`, `resolvectl`,
/// `security`, `update-ca-certificates`, and PowerShell; all of
/// them normally finish in well under a second, but one hung
/// child used to hang the daemon handler forever, because
/// `Command::output()` has no timeout. The proven case is a
/// `security` call waiting on a Keychain authorization dialog
/// on a headless Mac (live-verify matrix rounds 5-6:
/// `trust uninstall` never returned). 30s is far above normal
/// latency and far below the 60s the live-verify workflow
/// allows each Cleanup command, so a timeout fails fast with a
/// clear error instead of hanging.
const RUN_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Poll interval while waiting for a child in
/// `run_command_with_timeout`: 10ms keeps the timeout accurate
/// to ~10ms without busy-spinning.
const RUN_COMMAND_POLL: Duration = Duration::from_millis(10);

pub(crate) fn run_command(program: &str, args: &[&str]) -> Result<String, String> {
    run_command_with_timeout(program, args, RUN_COMMAND_TIMEOUT)
}

/// How long the drain threads get to finish after the child is gone
/// (dead or killed): the pipes close at once in the common case, so
/// the grace only bites when a helper holds a pipe open. Same 1s as
/// the version probes in `runtimes::run_version_child`.
const RUN_COMMAND_DRAIN_GRACE: Duration = Duration::from_secs(1);

/// Turn a finished child's status and drained output into the
/// same `Result` shape `run_command` always returned: stdout on
/// success, the command's stderr (or its status) on failure.
/// The error string is logged here, matching the PR #17
/// contract that every `run_command` failure lands in the
/// daemon log.
fn finish_run_command(
    program: &str,
    args: &[&str],
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
) -> Result<String, String> {
    if status.success() {
        return Ok(String::from_utf8_lossy(&stdout).to_string());
    }
    let detail = String::from_utf8_lossy(&stderr);
    let detail = detail.trim();
    let error = if detail.is_empty() {
        format!("{program} {} failed with status {status}", args.join(" "))
    } else {
        format!("{program} {} failed: {detail}", args.join(" "))
    };
    eprintln!("herd: {error}");
    Err(error)
}

fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    // Resolve through the search path first: `Command::new`
    // would resolve a bare name through the process-wide PATH,
    // which the tests must not mutate (see the test-only
    // prepend in `runtimes::path_dirs`).
    // Log every invocation (and its failure) to stderr: the
    // daemon's stderr lands in herd-daemon.log, so this is the
    // record of which `ip` / `resolvectl` commands actually ran
    // during resolver registration. Arguments here are command
    // names, flags and paths only, never tokens or secrets.
    eprintln!("herd: run {program} {}", args.join(" "));
    let resolved = crate::runtimes::resolve_command(program)
        .ok_or_else(|| format!("cannot run {program}: not found in PATH"))?;
    let mut command = std::process::Command::new(resolved);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // On Unix the child becomes its own process-group leader, so
    // killing the tree on timeout also ends helpers it spawned
    // that inherited the pipes (a hanging `update-ca-certificates`
    // hook is the concrete case: without the group kill the drain
    // threads would wait on its open stderr forever, and the
    // timeout error would never be returned). Same shape as
    // `runtimes::run_version_child`.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|error| format!("cannot run {program}: {error}"))?;
    // Drain both pipes on worker threads while polling, exactly
    // like the version probes: `read_to_end` on the parent would
    // wait for EOF, which never comes while a helper holds a pipe
    // open, even after the child itself exited. The shared
    // `runtimes` drain sends chunks over a channel, so collection
    // below can stop at the grace deadline instead of joining
    // forever.
    let (stdout_tx, stdout_rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
    let (stderr_tx, stderr_rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
    let stdout_cancel = Arc::new(AtomicBool::new(false));
    let stderr_cancel = Arc::new(AtomicBool::new(false));
    // One staging buffer per pipe, shared with the drain thread:
    // `collect_drain` takes the remainder after the grace loop
    // (R2), so a partial chunk is not lost when no EOF ever comes.
    let stdout_staged = Arc::new(Mutex::new(Vec::new()));
    let stderr_staged = Arc::new(Mutex::new(Vec::new()));
    if let Some(stdout) = child.stdout.take() {
        #[cfg(unix)]
        crate::runtimes::set_pipe_nonblocking(&stdout);
        let cancel = Arc::clone(&stdout_cancel);
        let staged = Arc::clone(&stdout_staged);
        std::thread::spawn(move || drain_pipe(stdout, stdout_tx, cancel, staged));
    }
    if let Some(stderr) = child.stderr.take() {
        #[cfg(unix)]
        crate::runtimes::set_pipe_nonblocking(&stderr);
        let cancel = Arc::clone(&stderr_cancel);
        let staged = Arc::clone(&stderr_staged);
        std::thread::spawn(move || drain_pipe(stderr, stderr_tx, cancel, staged));
    }
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    kill_child_tree(&mut child);
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(RUN_COMMAND_POLL);
            }
            Err(error) => {
                kill_child_tree(&mut child);
                let _ = child.wait();
                let _ = collect_drain(
                    stdout_rx,
                    RUN_COMMAND_DRAIN_GRACE,
                    &stdout_cancel,
                    &stdout_staged,
                );
                let _ = collect_drain(
                    stderr_rx,
                    RUN_COMMAND_DRAIN_GRACE,
                    &stderr_cancel,
                    &stderr_staged,
                );
                return Err(format!("cannot run {program}: {error}"));
            }
        }
    };
    // The direct child is gone, but a helper may still hold a
    // pipe: on Unix the group kill ends it, so the drains finish;
    // on other platforms the grace in `collect_drain` bounds the
    // wait. (On timeout the group is already dead, so this is a
    // no-op.) Same tail as `runtimes::run_version_child`.
    kill_child_tree(&mut child);
    let stdout = collect_drain(stdout_rx, RUN_COMMAND_DRAIN_GRACE, &stdout_cancel, &stdout_staged);
    let stderr = collect_drain(stderr_rx, RUN_COMMAND_DRAIN_GRACE, &stderr_cancel, &stderr_staged);
    match status {
        Some(status) => finish_run_command(program, args, status, stdout, stderr),
        None => {
            let error = format!("{program} {} timed out after {timeout:?}", args.join(" "));
            eprintln!("herd: {error}");
            Err(error)
        }
    }
}

/// Name of the dummy interface the Linux resolver
/// registration uses. systemd-resolved refuses DNS settings on
/// the loopback link (`lo` is rejected as a loopback device by
/// `verify_unmanaged_link`, and root cannot bypass that check),
/// so the registration lives on this dummy link instead. The
/// link carries no traffic; it only gives resolvectl a
/// non-loopback link to attach the 127.0.0.1 DNS server and the
/// `~test` routing domain to.
///
/// Address assigned to the dummy link (see
/// `DUMMY_LINK_ADDR`). systemd-resolved only allocates a DNS
/// scope to a link with an address whose scope is better than
/// link (resolved-link.c: `link_relevant` /
/// `link_address_relevant`): a bare dummy link has only a
/// link-local address, so it stays `Current Scopes: none` and
/// `*.test` never resolves through the system resolver, even
/// though `resolvectl dns/domain` record the settings.
#[cfg(target_os = "linux")]
const DUMMY_LINK: &str = "herd-dns";

/// Private address with global scope (RT_SCOPE_UNIVERSE) on the
/// herd-dns dummy link. resolved's scope gate needs an address
/// with scope better than link; the old 127.0.0.2/8 had scope
/// host (254) and was never counted, so the link stayed
/// `Current Scopes: none` (live-verify dry-runs 5-6). A /32
/// keeps the address to this one host; nothing listens on
/// 10.254.254.1 and no traffic ever leaves the link.
#[cfg(target_os = "linux")]
const DUMMY_LINK_ADDR: &str = "10.254.254.1/32";

/// Directory systemd-networkd reads `.network` files from at
/// runtime. `/run` is ephemeral (gone on reboot), so a Herd
/// registration never leaves a stale unit behind after a
/// reboot, unlike `/etc`. The unit only matches the herd-dns
/// link; once the link is gone it matches nothing and networkd
/// ignores it.
#[cfg(target_os = "linux")]
const NETWORKD_DIR: &str = "/run/systemd/network";

/// File name of the networkd unit that hands the herd-dns dummy
/// link to networkd. The unit also carries the link's address
/// (see `NETWORKD_CONTENTS`): networkd removes addresses it did
/// not configure when it takes over a link, so the address must
/// live in the unit or it disappears on reload (live-verify
/// dry-run 6: 127.0.0.2/8 was gone after networkd configured
/// the link).
#[cfg(target_os = "linux")]
const NETWORKD_FILE: &str = "10-herd-dns.network";

/// Contents of the networkd unit for the herd-dns dummy link:
/// the same DNS server and routing domain `dns.install`
/// registers with resolvectl, plus the link's address, so
/// networkd re-applying the unit can never disagree with the
/// resolvectl registration or strip the address.
#[cfg(target_os = "linux")]
const NETWORKD_CONTENTS: &str =
    "[Match]\nName=herd-dns\n\n[Network]\nDNS=127.0.0.1\nDomains=~test\nAddress=10.254.254.1/32\n";

/// Test-only directory override for the networkd unit, mirroring
/// the `TEST_PATH_PREPEND` pattern in `runtimes`: a
/// mutex-guarded static, never an environment mutation (see the
/// shim comment in the tests below). Unset by default, so
/// production behavior is unchanged. Deliberately NOT
/// `#[cfg(test)]`: integration tests link the library built
/// without `cfg(test)`, so a test-only gate would hide the
/// override from exactly the tests that need it.
#[cfg(target_os = "linux")]
static TEST_NETWORKD_DIR: std::sync::Mutex<Option<std::path::PathBuf>> =
    std::sync::Mutex::new(None);

/// Directory the networkd unit for herd-dns is written to: the
/// test override when set, `/run/systemd/network` otherwise.
#[cfg(target_os = "linux")]
fn networkd_dir() -> std::path::PathBuf {
    if let Some(dir) = TEST_NETWORKD_DIR.lock().unwrap().as_ref() {
        return dir.clone();
    }
    std::path::PathBuf::from(NETWORKD_DIR)
}

/// Override the networkd directory for tests. Only the resolver
/// shim tests call this, while holding their lock, so two shim
/// tests never interleave overrides. `pub` for the same reason
/// as `set_test_path_prepend` in `runtimes`: the plain lib build
/// (without `cfg(test)`) would otherwise flag a private setter
/// as dead code.
#[cfg(target_os = "linux")]
pub fn set_test_networkd_dir(dir: Option<std::path::PathBuf>) {
    *TEST_NETWORKD_DIR.lock().unwrap() = dir;
}

/// Hand the herd-dns dummy link to systemd-networkd, so the
/// address and the DNS/Domains settings stay applied when
/// networkd takes over the link. (The DNS scope itself comes
/// from the link's global-scope address, with or without
/// networkd; see `docs/daemon-dns-pr2.md`.) Writes the unit,
/// then `networkctl reload` so networkd picks it up for the
/// link that already exists.
///
/// Best effort only, and the returned note says which outcome
/// happened: when networkd is not there (no `networkctl`, no
/// directory to write to, reload fails because networkd is not
/// running) the registration falls back to resolvectl-only, the
/// previous behavior. A failed reload must never fail an
/// install that otherwise succeeded: the resolvectl registration
/// still answers direct queries, and the daemon still serves
/// `.test` on 127.0.0.1. The unit is written only when
/// `networkctl` exists, so a system without networkd gets no
/// stray directory or file.
#[cfg(target_os = "linux")]
fn manage_dummy_link_with_networkd() -> String {
    if find_program("networkctl", &path_dirs()).is_none() {
        return "networkd (networkctl) not found; registration is resolvectl-only".into();
    }
    let dir = networkd_dir();
    let path = dir.join(NETWORKD_FILE);
    // Write the complete unit to a temporary file in the same
    // directory first, then rename it over the destination, so
    // a concurrent `networkctl reload` never reads a truncated
    // or empty unit (systemd treats an empty `.network` file
    // as masked). The rename is atomic on the same filesystem,
    // and a failed write or rename leaves the previous unit in
    // place. The error string is unchanged from the direct
    // write it replaces.
    let temp = dir.join(format!(".{NETWORKD_FILE}.tmp-{}", std::process::id()));
    if let Err(error) =
        std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&temp, NETWORKD_CONTENTS))
    {
        let _ = std::fs::remove_file(&temp);
        return format!("networkd unit not written ({error}); registration is resolvectl-only");
    }
    if let Err(error) = std::fs::rename(&temp, &path) {
        let _ = std::fs::remove_file(&temp);
        return format!("networkd unit not written ({error}); registration is resolvectl-only");
    }
    match run_command("networkctl", &["reload"]) {
        Ok(_) => format!("networkd manages {DUMMY_LINK} via {}", path.display()),
        Err(error) => format!("networkd reload failed ({error}); registration is resolvectl-only"),
    }
}

/// Whether the networkd unit Herd wrote for herd-dns is present
/// with the contents install would write: the signal that a
/// previous install already handed the link to networkd, so the
/// resolvectl setters would be refused ("Link herd-dns is
/// managed"). A missing, unreadable, or different unit is not
/// current, and install takes the resolvectl path as before.
#[cfg(target_os = "linux")]
fn networkd_unit_is_current() -> bool {
    let path = networkd_dir().join(NETWORKD_FILE);
    // Only a regular file Herd wrote can be current: a symlink
    // (or anything else) at the path is foreign, and reading
    // through one is unbounded (a link to /dev/full never ends,
    // so `read_to_string` would grow forever). The length check
    // bounds the read that follows.
    let Ok(metadata) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() != NETWORKD_CONTENTS.len() as u64 {
        return false;
    }
    std::fs::read_to_string(path).map(|contents| contents == NETWORKD_CONTENTS).unwrap_or(false)
}

/// Stop networkd managing the herd-dns dummy link: remove the
/// unit written by `manage_dummy_link_with_networkd` and reload
/// so networkd releases the link. Best effort: a missing file
/// is not an error, and a failed reload is only noted. The file
/// is removed while the link still exists, so the reload has a
/// link to release; a leftover file would be harmless anyway
/// (it matches nothing once the link is gone, and `/run` is
/// gone on reboot), but removing it first keeps uninstall clean.
/// Runs before the link itself is deleted.
#[cfg(target_os = "linux")]
fn unmanage_dummy_link_with_networkd() -> String {
    let path = networkd_dir().join(NETWORKD_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return "no networkd unit to remove".into();
        }
        Err(error) => {
            return format!("networkd unit not removed ({error}); left in place");
        }
    }
    match run_command("networkctl", &["reload"]) {
        Ok(_) => format!("removed networkd unit {}", path.display()),
        Err(error) => format!("networkd unit removed; reload failed ({error})"),
    }
}

/// Create the herd-dns dummy interface and bring it up, if it
/// does not exist yet. Idempotent: an existing link is left
/// alone, and a link that appears between the check and the
/// create is tolerated. The activation step runs for an existing
/// link too: a previous install may have created the link and
/// then failed to bring it up, and returning early would leave
/// it down forever.
#[cfg(target_os = "linux")]
fn ensure_dummy_link() -> Result<(), String> {
    if run_command("ip", &["link", "show", DUMMY_LINK]).is_ok() {
        return activate_dummy_link();
    }
    match run_command("ip", &["link", "add", DUMMY_LINK, "type", "dummy"]) {
        Ok(_) => {}
        Err(error) if error.contains("exists") => {}
        Err(error) => {
            return Err(format!(
                "{error}. Registration needs privilege: run as root, or run \
                `sudo ip link add {DUMMY_LINK} type dummy && sudo ip link set {DUMMY_LINK} up && sudo ip addr add {DUMMY_LINK_ADDR} dev {DUMMY_LINK}` yourself"
            ));
        }
    }
    activate_dummy_link()
}

/// Bring the herd-dns dummy interface up and give it its
/// loopback-range address. Split out so both a new link and an
/// already-existing one go through the same activation step.
#[cfg(target_os = "linux")]
fn activate_dummy_link() -> Result<(), String> {
    bring_dummy_link_up()?;
    assign_dummy_link_address()
}

/// Bring the herd-dns dummy interface up.
#[cfg(target_os = "linux")]
fn bring_dummy_link_up() -> Result<(), String> {
    run_command("ip", &["link", "set", DUMMY_LINK, "up"]).map_err(|error| {
        format!(
            "{error}. Registration needs privilege: run as root, or run \
            `sudo ip link set {DUMMY_LINK} up` yourself"
        )
    })?;
    Ok(())
}

/// Assign the global-scope address to the herd-dns dummy link
/// (see `DUMMY_LINK_ADDR`). Idempotent: an address that is
/// already there is left alone, and a link that gains the
/// address between the check and the add is tolerated. The
/// guard mirrors the `ip link add` race in `ensure_dummy_link`:
/// the error text carries the netlink reason, so "File exists"
/// is the signal, not a failure.
#[cfg(target_os = "linux")]
fn assign_dummy_link_address() -> Result<(), String> {
    match run_command("ip", &["addr", "add", DUMMY_LINK_ADDR, "dev", DUMMY_LINK]) {
        Ok(_) => Ok(()),
        Err(error) if error.contains("exists") => Ok(()),
        Err(error) => Err(format!(
            "{error}. Registration needs privilege: run as root, or run \
            `sudo ip addr add {DUMMY_LINK_ADDR} dev {DUMMY_LINK}` yourself"
        )),
    }
}

/// Remove the herd-dns dummy interface, if it exists. A missing
/// link is not an error; uninstall is idempotent. The returned
/// string describes what happened to the link, for the uninstall
/// detail. When `ip` is not installed the inert link, if any,
/// is left in place and the detail says so, instead of failing
/// an uninstall whose registration is already gone. A failed
/// link query is not proof of absence either: only the
/// iproute2 "does not exist" signal confirms it (see
/// `link_query_reports_absent`), any other failure is reported.
#[cfg(target_os = "linux")]
fn remove_dummy_link() -> Result<String, String> {
    if find_program("ip", &path_dirs()).is_none() {
        return Ok(
            "`ip` (iproute2) is not installed; the herd-dns dummy link, if any, was left in place"
                .into(),
        );
    }
    match run_command("ip", &["link", "show", DUMMY_LINK]) {
        Ok(_) => {}
        Err(error) if link_query_reports_absent(&error) => {
            return Ok("herd-dns dummy link already absent".into());
        }
        Err(error) => {
            return Err(format!("cannot check whether the {DUMMY_LINK} link exists: {error}"));
        }
    }
    run_command("ip", &["link", "del", DUMMY_LINK]).map_err(|error| {
        format!(
            "{error}. Uninstall needs privilege: run as root, or run \
            `sudo ip link del {DUMMY_LINK}` yourself"
        )
    })?;
    Ok("removed the herd-dns dummy link".into())
}

/// Re-read the resolvectl settings just written and check they
/// actually took: a `resolvectl dns/domain` that reports success
/// but is not visible back is not a working registration, and
/// install must say so instead of claiming success. (A real
/// end-to-end lookup still needs a known domain and a running
/// DNS server; `system.doctor` probes that separately.)
#[cfg(target_os = "linux")]
fn verify_resolver_registration() -> Result<(), String> {
    let dns = run_command("resolvectl", &["dns", DUMMY_LINK])
        .map_err(|error| format!("cannot verify the resolver registration: {error}"))?;
    let domains = run_command("resolvectl", &["domain", DUMMY_LINK])
        .map_err(|error| format!("cannot verify the resolver registration: {error}"))?;
    if resolvectl_lists(&dns, "127.0.0.1") && resolvectl_lists(&domains, "~test") {
        Ok(())
    } else {
        Err(format!(
            "resolvectl did not report the registration back (dns: {dns:?}, domain: {domains:?}); \
            inspect it with `resolvectl dns {DUMMY_LINK}` and `resolvectl domain {DUMMY_LINK}`"
        ))
    }
}

/// Register the OS resolver so `*.test` queries reach this
/// daemon's DNS server on 127.0.0.1:53. This only registers the
/// resolver; it does not start the DNS server (run `herd dns
/// start` for that) and it does not install any helper: there is
/// no setuid/sudo helper in this PR, that is still an open
/// product decision. Registration needs privilege, so as a
/// non-root user the command fails and the error names the exact
/// privileged command to run instead of pretending it worked.
pub fn install_resolver() -> Result<(ResolverMethod, String), String> {
    #[cfg(target_os = "linux")]
    {
        if find_program("resolvectl", &path_dirs()).is_none() {
            return Err("systemd-resolved (resolvectl) was not found on this machine; \
                Herd cannot register the .test resolver here. On a system without \
                systemd-resolved, register 127.0.0.1 for .test with your DNS manager \
                (NetworkManager, dnsmasq) instead"
                .into());
        }
        if find_program("ip", &path_dirs()).is_none() {
            return Err("`ip` (iproute2) was not found on this machine; \
                Herd cannot create the herd-dns dummy interface. Install \
                iproute2, or register 127.0.0.1 for .test with your DNS manager \
                (NetworkManager, dnsmasq) instead"
                .into());
        }
        ensure_dummy_link()?;
        // A link networkd already manages refuses the
        // resolvectl setters ("Link herd-dns is managed",
        // resolved-link-bus.c: `verify_unmanaged_link`): on a
        // second install, refresh the networkd unit and verify
        // instead of setting via resolvectl. The unit Herd
        // wrote is the signal (see `networkd_unit_is_current`).
        // If the managed path verifies nothing (stale unit: the
        // link was recreated by hand, networkd is not running,
        // ...), fall through to the setters, which either
        // register the link or fail loudly.
        if networkd_unit_is_current() {
            let networkd_note = manage_dummy_link_with_networkd();
            if verify_resolver_registration().is_ok() {
                return Ok((
                    ResolverMethod::Resolvectl,
                    format!("link already managed by networkd; refreshed unit; {networkd_note}"),
                ));
            }
        }
        run_command("resolvectl", &["dns", DUMMY_LINK, "127.0.0.1"]).map_err(|error| {
            format!(
                "{error}. Registration needs privilege: run as root, or run \
                `sudo resolvectl dns {DUMMY_LINK} 127.0.0.1 && sudo resolvectl domain {DUMMY_LINK} ~test` yourself"
            )
        })?;
        run_command("resolvectl", &["domain", DUMMY_LINK, "~test"]).map_err(|error| {
            format!(
                "{error}. Registration needs privilege: run as root, or run \
                `sudo resolvectl domain {DUMMY_LINK} ~test` yourself"
            )
        })?;
        verify_resolver_registration()?;
        let networkd_note = manage_dummy_link_with_networkd();
        Ok((
            ResolverMethod::Resolvectl,
            format!(
                "resolvectl dns {DUMMY_LINK} 127.0.0.1; resolvectl domain {DUMMY_LINK} ~test; {networkd_note}"
            ),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let dir = std::path::Path::new("/etc/resolver");
        if let Err(error) = std::fs::create_dir_all(dir) {
            return Err(format!(
                "cannot create /etc/resolver: {error}. Registration needs privilege: run as root, \
                or run `sudo mkdir -p /etc/resolver && sudo sh -c 'printf \"nameserver 127.0.0.1\\n# managed by Herd\\n\" > /etc/resolver/test'` yourself"
            ));
        }
        // Never overwrite a resolver file that belongs to
        // someone else: a foreign `/etc/resolver/test` may route
        // `.test` to another DNS server, and clobbering it would
        // break that setup silently.
        let path = dir.join("test");
        match classify_resolver_file_read(std::fs::read_to_string(&path)) {
            Ok(ResolverFileRead::Foreign) => {
                return Err(
                    "/etc/resolver/test already exists and does not belong to Herd; refusing to \
                    overwrite it. Back it up or remove it yourself, then retry `herd dns install`"
                        .into(),
                );
            }
            Ok(_) => {}
            Err(error) => {
                return Err(format!(
                    "cannot read /etc/resolver/test: {error}. Registration needs privilege: run as root, \
                    or inspect the file yourself with `sudo cat /etc/resolver/test`"
                ));
            }
        }
        // The marker line is what makes this file Herd's: a
        // foreign file that happens to contain the same
        // nameserver is never overwritten or deleted (see
        // `resolver_file_is_herd`).
        if let Err(error) = std::fs::write(&path, RESOLVER_FILE_CONTENTS) {
            return Err(format!(
                "cannot write /etc/resolver/test: {error}. Registration needs privilege: run as root, \
                or run `sudo mkdir -p /etc/resolver && sudo sh -c 'printf \"nameserver 127.0.0.1\\n# managed by Herd\\n\" > /etc/resolver/test'` yourself"
            ));
        }
        // Best effort: nudge mDNSResponder to re-read /etc/resolver.
        let _ = run_command("killall", &["-HUP", "mDNSResponder"]);
        Ok((ResolverMethod::EtcResolver, "wrote /etc/resolver/test".into()))
    }
    #[cfg(target_os = "windows")]
    {
        run_command(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Add-DnsClientNrptRule -Namespace \".test\" -NameServers \"127.0.0.1\" -DisplayName \"Herd\"",
            ],
        )
        .map_err(|error| {
            format!(
                "{error}. Registration needs an elevated PowerShell: run PowerShell as \
                Administrator and run `Add-DnsClientNrptRule -Namespace \".test\" \
                -NameServers \"127.0.0.1\" -DisplayName \"Herd\"` yourself"
            )
        })?;
        Ok((
            ResolverMethod::Nrpt,
            "Add-DnsClientNrptRule -Namespace \".test\" -NameServers \"127.0.0.1\"".into(),
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err("resolver registration is not implemented for this OS yet".into())
    }
}

/// Map a `/etc/resolver/test` removal result to the macOS
/// uninstall outcome. Only a missing file is a silent success:
/// every other failure (a root-owned file the daemon cannot
/// remove, a permission error) is reported with the privileged
/// removal command, instead of claiming success while macOS
/// keeps using the registration. Pure over the io result so it
/// is unit-testable without touching the system file; the
/// caller is macOS-only, the tests run everywhere.
#[cfg(any(test, target_os = "macos"))]
fn macos_uninstall_outcome(result: std::io::Result<()>) -> Result<bool, String> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "cannot remove /etc/resolver/test: {error}. Uninstall needs privilege: run as root, \
            or run `sudo rm /etc/resolver/test` yourself"
        )),
    }
}

/// Whether an `ip link show` failure confirms the dummy link is
/// absent. iproute2 reports a missing device as
/// `Device "herd-dns" does not exist.`; any other failure (a
/// netlink error, no permission, ...) is not evidence of
/// absence. Pure over the error text so it is unit-testable
/// without `ip`.
#[cfg(target_os = "linux")]
fn link_query_reports_absent(error: &str) -> bool {
    error.contains("does not exist")
}

/// Undo `install_resolver`: remove the OS resolver registration.
/// A missing registration is not an error; uninstall is
/// idempotent.
pub fn uninstall_resolver() -> Result<(ResolverMethod, String), String> {
    #[cfg(target_os = "linux")]
    {
        if find_program("resolvectl", &path_dirs()).is_none() {
            return Err(
                "systemd-resolved (resolvectl) was not found on this machine; nothing to uninstall"
                    .into(),
            );
        }
        // A second uninstall must not fail: `resolvectl revert`
        // on a missing link errors before the dummy link can be
        // removed, so a confirmed-absent link reports uninstalled
        // up front. Only the iproute2 "does not exist" signal
        // confirms absence: any other query failure says
        // nothing about the link, so it is propagated instead
        // of reported as absent. A missing `ip` binary leaves
        // the question open, and then revert runs as before.
        match run_command("ip", &["link", "show", DUMMY_LINK]) {
            Ok(_) => {}
            Err(error) if error.contains("cannot run ip") => {}
            Err(error) if link_query_reports_absent(&error) => {
                // The link is gone, so no networkd release is
                // needed. Still remove the unit left by manual
                // link deletion and report cleanup failures.
                let networkd_note = unmanage_dummy_link_with_networkd();
                return Ok((
                    ResolverMethod::Resolvectl,
                    format!("herd-dns dummy link already absent; {networkd_note}"),
                ));
            }
            Err(error) => {
                return Err(format!("cannot check whether the {DUMMY_LINK} link exists: {error}"));
            }
        }
        let networkd_note = unmanage_dummy_link_with_networkd();
        if let Err(error) = run_command("resolvectl", &["revert", DUMMY_LINK]) {
            // A link networkd still manages refuses revert
            // ("Link herd-dns is managed", resolved-link-bus.c:
            // `bus_link_method_revert` calls
            // `verify_unmanaged_link` first): deleting the link
            // drops the registration with it, so removal still
            // completes the uninstall instead of leaving the
            // registration behind. Any other revert failure is
            // reported as before.
            if error.contains("is managed") {
                // The revert already failed, so deleting the
                // link is the only path that can drop the
                // registration: success here must mean the link
                // was actually deleted or confirmed absent. A
                // missing `ip` binary leaves the link (and its
                // registration) in place, so that is an error
                // here, not the "left in place" success the
                // normal path reports after revert already
                // removed the registration.
                if find_program("ip", &path_dirs()).is_none() {
                    return Err(format!(
                        "{error}; then link removal failed: `ip` (iproute2) is not installed, \
                        so the managed link could not be deleted and the registration may still be in place"
                    ));
                }
                let link_note = remove_dummy_link().map_err(|link_error| {
                    format!("{error}; then link removal failed: {link_error}")
                })?;
                return Ok((
                    ResolverMethod::Resolvectl,
                    format!(
                        "resolvectl revert skipped (link still managed by networkd); {networkd_note}; {link_note}"
                    ),
                ));
            }
            return Err(format!(
                "{error}. Uninstall needs privilege: run as root, or run \
                `sudo resolvectl revert {DUMMY_LINK}` yourself"
            ));
        }
        let link_note = remove_dummy_link()?;
        Ok((
            ResolverMethod::Resolvectl,
            format!("resolvectl revert {DUMMY_LINK}; {networkd_note}; {link_note}"),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let path = std::path::Path::new("/etc/resolver/test");
        // Only ever delete a file Herd owns: a foreign resolver
        // file must survive uninstall, and say so, instead of
        // being removed without a trace. A read error other than
        // "missing" is reported before any mutation: it says
        // nothing about the file, so deleting on that basis could
        // remove someone else's resolver file.
        match classify_resolver_file_read(std::fs::read_to_string(path)) {
            Ok(ResolverFileRead::Foreign) => {
                return Ok((
                    ResolverMethod::EtcResolver,
                    "/etc/resolver/test belongs to another resolver; left in place".into(),
                ));
            }
            Ok(_) => {}
            Err(error) => {
                return Err(format!(
                    "cannot read /etc/resolver/test: {error}. Uninstall needs privilege: run as root, \
                    or inspect the file yourself with `sudo cat /etc/resolver/test`"
                ));
            }
        }
        match macos_uninstall_outcome(std::fs::remove_file(path)) {
            Ok(removed) => {
                let _ = run_command("killall", &["-HUP", "mDNSResponder"]);
                Ok((
                    ResolverMethod::EtcResolver,
                    if removed {
                        "removed /etc/resolver/test".into()
                    } else {
                        "/etc/resolver/test was already absent".into()
                    },
                ))
            }
            Err(message) => Err(message),
        }
    }
    #[cfg(target_os = "windows")]
    {
        run_command(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq 'Herd' } | Remove-DnsClientNrptRule -Force",
            ],
        )
        .map_err(|error| {
            format!(
                "{error}. Uninstall needs an elevated PowerShell: run PowerShell as \
                Administrator and remove the Herd NRPT rule yourself"
            )
        })?;
        Ok((ResolverMethod::Nrpt, "removed the Herd NRPT rule".into()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err("resolver unregistration is not implemented for this OS yet".into())
    }
}

/// One layer of the `system.doctor` report. `yes` / `no` are
/// facts; `unknown` means the check could not be run on this
/// machine, never a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Yes,
    No,
    Unknown,
}

impl Check {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Unknown => "unknown",
        }
    }
}

/// True when a `resolvectl dns|domain <link>` output lists
/// exactly `expected` as one whitespace-separated value after
/// the `Link N (<name>):` prefix. A substring check is wrong:
/// `127.0.0.10` contains `127.0.0.1` and `~testing` contains
/// `~test`, so both would report a route that does not exist.
/// Pure over the text so it is unit-testable without resolvectl.
#[cfg(any(test, target_os = "linux"))]
fn resolvectl_lists(output: &str, expected: &str) -> bool {
    output
        .split_once(':')
        .map(|(_, values)| values.split_whitespace().any(|value| value == expected))
        .unwrap_or(false)
}

/// What a read of `/etc/resolver/test` found. Only a missing file
/// means "absent": any other read error (non-UTF-8, permission)
/// says nothing about the file, so it must be reported before any
/// mutation instead of being treated as absent (which would let
/// install overwrite, or uninstall delete, a file that belongs to
/// someone else). Pure over the io result so it is unit-testable
/// without touching the system file.
#[cfg(any(test, target_os = "macos"))]
enum ResolverFileRead {
    Absent,
    Herd,
    Foreign,
}

#[cfg(any(test, target_os = "macos"))]
fn classify_resolver_file_read(
    result: std::io::Result<String>,
) -> std::io::Result<ResolverFileRead> {
    match result {
        Ok(text) if resolver_file_is_herd(&text) => Ok(ResolverFileRead::Herd),
        Ok(_) => Ok(ResolverFileRead::Foreign),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ResolverFileRead::Absent),
        Err(error) => Err(error),
    }
}

/// Marker line Herd writes into `/etc/resolver/test` when it
/// installs the macOS resolver registration. Ownership is
/// decided by this marker, never by the nameserver alone: an
/// admin may legitimately run another DNS service on
/// 127.0.0.1, and a file without the marker belongs to that
/// service even if it contains the same nameserver line.
#[cfg(any(test, target_os = "macos"))]
const RESOLVER_FILE_MARKER: &str = "# managed by Herd";

/// Contents Herd writes to `/etc/resolver/test` on macOS: the
/// nameserver line plus the ownership marker.
#[cfg(any(test, target_os = "macos"))]
const RESOLVER_FILE_CONTENTS: &str = "nameserver 127.0.0.1\n# managed by Herd\n";

/// True when an `/etc/resolver/test` file holds only Herd's own
/// entry: every active line is `nameserver 127.0.0.1` (blank lines
/// and other comments ignored) and the ownership marker is
/// present. A file with any other nameserver, or any other
/// directive, or without the marker, belongs to another resolver
/// and must never be overwritten or deleted by Herd. A file Herd
/// wrote before the marker existed is therefore treated as
/// foreign too: install refuses to overwrite it, so it is never
/// destroyed, it just has to be removed by hand first. Pure over
/// the text so it is unit-testable without the file.
#[cfg(any(test, target_os = "macos"))]
fn resolver_file_is_herd(text: &str) -> bool {
    let mut saw_herd_line = false;
    let mut saw_marker = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == RESOLVER_FILE_MARKER {
            saw_marker = true;
        } else if line.starts_with('#') {
            continue;
        } else if line == "nameserver 127.0.0.1" {
            saw_herd_line = true;
        } else {
            return false;
        }
    }
    saw_herd_line && saw_marker
}

/// The effective port for a `nameserver` line in a resolver
/// file: the nearest preceding `port` directive, or the first
/// `port` directive after it when none precedes it, or the
/// default DNS port 53 when the file has no `port` directive
/// at all. A `port` directive is file-wide in the macOS
/// resolver format, but associating it per nameserver keeps a
/// file with several servers honest when one of them is
/// overridden. Pure over the text so it is unit-testable
/// without the file.
#[cfg(any(test, target_os = "macos"))]
fn resolver_file_nameserver_port(text: &str, nameserver_line: usize) -> u16 {
    const DEFAULT_DNS_PORT_U16: u16 = 53;
    let mut preceding: Option<u16> = None;
    let mut following: Option<u16> = None;
    for (index, line) in text.lines().enumerate() {
        let mut fields = line.split_whitespace();
        if fields.next() == Some("port")
            && let Some(port) = fields.next().and_then(|value| value.parse::<u16>().ok())
        {
            if index < nameserver_line {
                preceding = Some(port);
            } else if following.is_none() {
                following = Some(port);
            }
        }
    }
    preceding.or(following).unwrap_or(DEFAULT_DNS_PORT_U16)
}

/// True when an `/etc/resolver/test` file routes `.test` to this
/// daemon: some active `nameserver` line names exactly
/// `127.0.0.1` and its effective port is the default DNS port
/// 53, where this daemon listens. A `port 5353` override routes
/// the queries elsewhere, so the file does not point at Herd
/// even though the address matches. A substring check is wrong:
/// `127.0.0.10` contains `127.0.0.1`, and a commented-out line
/// is not an active entry. Pure over the text so it is
/// unit-testable without the file.
#[cfg(any(test, target_os = "macos"))]
fn resolver_file_routes_to_localhost(text: &str) -> bool {
    text.lines().enumerate().any(|(index, line)| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("nameserver")
            && fields.next().and_then(|value| value.parse::<IpAddr>().ok())
                == Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            && resolver_file_nameserver_port(text, index) == 53
    })
}

/// Probe whether the OS resolver routes `.test` to this daemon.
/// Linux reads the live resolvectl link settings; macOS reads
/// `/etc/resolver/test`; Windows is not probed yet, so it reports
/// unknown instead of a guess.
fn probe_registration() -> (Check, String) {
    #[cfg(target_os = "linux")]
    {
        if find_program("resolvectl", &path_dirs()).is_none() {
            return (
                Check::Unknown,
                "resolvectl not found; cannot tell whether .test is registered".into(),
            );
        }
        let dns = run_command("resolvectl", &["dns", DUMMY_LINK]);
        let domains = run_command("resolvectl", &["domain", DUMMY_LINK]);
        match (dns, domains) {
            (Ok(dns), Ok(domains)) => {
                if resolvectl_lists(&dns, "127.0.0.1") && resolvectl_lists(&domains, "~test") {
                    (Check::Yes, format!("resolvectl: {DUMMY_LINK} routes ~test to 127.0.0.1"))
                } else {
                    (
                        Check::No,
                        format!(
                            "resolvectl: {DUMMY_LINK} does not route ~test to 127.0.0.1; run `herd dns install`"
                        ),
                    )
                }
            }
            (Err(error), _) | (_, Err(error)) => {
                (Check::Unknown, format!("resolvectl query failed: {error}"))
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        match std::fs::read_to_string("/etc/resolver/test") {
            Ok(text) if resolver_file_routes_to_localhost(&text) => {
                (Check::Yes, "/etc/resolver/test routes .test to 127.0.0.1".into())
            }
            Ok(_) => (
                Check::No,
                "/etc/resolver/test exists but does not point at 127.0.0.1; run `herd dns install`"
                    .into(),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (Check::No, "/etc/resolver/test does not exist; run `herd dns install`".into())
            }
            Err(error) => (Check::Unknown, format!("cannot read /etc/resolver/test: {error}")),
        }
    }
    #[cfg(target_os = "windows")]
    {
        (
            Check::Unknown,
            "NRPT detection is not implemented yet; check with `Get-DnsClientNrptRule`".into(),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        (Check::Unknown, "resolver detection is not implemented for this OS yet".into())
    }
}

/// The `system.doctor` report: the three layers (DNS resolve,
/// proxy listen, CA trust), one by one. Every probe reports what
/// it actually found; anything that cannot be detected is
/// `unknown`, never a guessed yes.
pub async fn doctor_report(state: &DaemonState) -> Value {
    let config_dir = state.config_dir().to_path_buf();
    let (dns_running, dns_port, dns_started_at) = {
        let slot = state.dns.lock().await;
        match slot.as_ref() {
            Some(handle) if !handle.is_finished() => {
                (true, Some(handle.port), Some(handle.started_at))
            }
            _ => (false, None, None),
        }
    };
    let domains = answered_domains(state).await;
    let first_domain = domains.first().cloned();
    let domains = domains.len();

    // Layer 1, DNS: does the daemon itself answer a known name?
    let (direct_answer, direct_detail) =
        flatten_direct_probe(dns_running, dns_port, first_domain.clone()).await;
    // The slot lock was released while the probe ran, so a
    // `dns.stop` in between (and another resolver binding the
    // same port and answering 127.0.0.1) could make the probe
    // report `ok` for a listener that is not Herd's. Re-read
    // the slot and only keep an `ok` when the same live handle
    // (same `started_at`, not finished) is still there.
    let (direct_answer, direct_detail) = {
        let slot = state.dns.lock().await;
        verify_direct_probe((direct_answer, direct_detail), dns_started_at, slot.as_ref())
    };

    // Layer 1, registration: does the OS route .test to the daemon?
    let (registered, registration_detail) = tokio::task::spawn_blocking(probe_registration)
        .await
        .unwrap_or((Check::Unknown, "resolver probe task failed".into()));

    // Layer 1, end to end: does the system resolver answer?
    let system_resolves = match first_domain.clone() {
        None => (Check::Unknown, "no known domain to test".into()),
        Some(domain) => {
            let target = format!("{domain}:80");
            match tokio::task::spawn_blocking(move || {
                target.to_socket_addrs().map(|mut iter| iter.next())
            })
            .await
            {
                Ok(Ok(Some(addr))) if addr.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)) => (
                    Check::Yes,
                    format!("{domain} resolves to 127.0.0.1 through the system resolver"),
                ),
                Ok(Ok(Some(addr))) => (
                    Check::No,
                    format!(
                        "{domain} resolves to {} through the system resolver, not 127.0.0.1",
                        addr.ip()
                    ),
                ),
                Ok(Ok(None)) => {
                    (Check::No, format!("{domain} does not resolve through the system resolver"))
                }
                Ok(Err(error)) => (
                    Check::No,
                    format!("{domain} does not resolve through the system resolver: {error}"),
                ),
                Err(error) => {
                    (Check::Unknown, format!("system resolution probe task failed: {error}"))
                }
            }
        }
    };

    // Layer 2, proxy: is it listening?
    let proxy = {
        let slot = state.proxy.lock().await;
        match slot.as_ref() {
            Some(handle) if !handle.is_terminated() => {
                json!({"running": true, "port": handle.port, "tls_port": handle.tls_port})
            }
            _ => json!({"running": false, "port": null, "tls_port": null}),
        }
    };

    // Layer 3, CA: does it exist, and is it trusted?
    let (ca_exists, ca_trusted, ca_detail) =
        tokio::task::spawn_blocking(move || crate::trust::probe_ca_trust(&config_dir))
            .await
            .unwrap_or((false, Check::Unknown, "CA probe task failed".into()));

    json!({
        "dns": {
            "daemon_running": dns_running,
            "port": dns_port,
            "domains_answered": domains,
            "direct_answer": direct_answer,
            "direct_detail": direct_detail,
            "resolver_registered": registered.as_str(),
            "registration_detail": registration_detail,
            "system_resolves": system_resolves.0.as_str(),
            "system_detail": system_resolves.1,
        },
        "proxy": proxy,
        "ca": {
            "exists": ca_exists,
            "trusted": ca_trusted.as_str(),
            "detail": ca_detail,
        },
    })
}

/// Re-check a direct-probe result against the DNS slot after
/// the probe ran: only an `ok` from the same live handle that
/// was probed (same `started_at`, not finished) stays `ok`.
/// Any other outcome (the server stopped, restarted, or was
/// replaced while the probe was in flight) downgrades an `ok`
/// to `fail`, because the answer may have come from another
/// listener on the same port. Non-`ok` results pass through
/// unchanged: they already say the probe did not answer.
/// Pure over the probe result and the slot, so it is
/// unit-testable without a running server.
fn verify_direct_probe(
    probe: (&'static str, String),
    probed_started_at: Option<SystemTime>,
    current: Option<&DnsHandle>,
) -> (&'static str, String) {
    let (answer, detail) = probe;
    if answer != "ok" {
        return (answer, detail);
    }
    let Some(started_at) = probed_started_at else {
        return (
            "fail",
            "the DNS server was not running when the probe started; the answer may have come from another listener"
                .into(),
        );
    };
    match current {
        Some(handle) if !handle.is_finished() && handle.started_at == started_at => {
            (answer, detail)
        }
        _ => (
            "fail",
            "the DNS server changed while the probe ran; the answer may have come from another listener"
                .into(),
        ),
    }
}

/// Run the direct-answer probe against the running DNS server.
/// Split out of `doctor_report` so the main flow stays readable:
/// the probe needs an owned resolver and a parsed name, and every
/// failure mode reports `fail` with the reason instead of
/// panicking on a bad name.
async fn flatten_direct_probe(
    dns_running: bool,
    dns_port: Option<u16>,
    first_domain: Option<String>,
) -> (&'static str, String) {
    if !dns_running {
        return ("not_running", "DNS server is not running; run `herd dns start`".into());
    }
    let Some(domain) = first_domain else {
        return ("no_domain", "no known domain to test; link or park a project first".into());
    };
    let Some(port) = dns_port else {
        return ("not_running", "DNS server is not running; run `herd dns start`".into());
    };
    let resolver = match build_forwarder(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port) {
        Ok(resolver) => resolver,
        Err(error) => return ("fail", format!("cannot build a DNS probe client: {error}")),
    };
    use hickory_proto::rr::Name;
    let name: Name = match domain.parse() {
        Ok(name) => name,
        Err(error) => return ("fail", format!("known domain {domain:?} does not parse: {error}")),
    };
    match resolver.lookup_ip(name).await {
        Ok(ips) => {
            let ips: Vec<IpAddr> = ips.iter().collect();
            if ips.iter().any(|ip| *ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))) {
                ("ok", format!("{domain} resolves to 127.0.0.1 via the Herd DNS server"))
            } else {
                ("fail", format!("{domain} resolved to {ips:?}, not 127.0.0.1"))
            }
        }
        Err(error) => ("fail", format!("{domain} lookup failed: {error}")),
    }
}

/// Known `.test` domains currently answered by the DNS server,
/// sorted: linked domains plus the auto-domains of projects at or
/// directly inside a parked folder. Only `.test` domains:
/// `projects.link` also accepts plain names such as `example.com`,
/// and those are forwarded upstream, never answered locally.
/// Counting them would make status and doctor claim answers the
/// server cannot give, and doctor would probe the wrong name
/// first. State is cloned under the store read lock and the lock
/// is dropped before the parked-folder scan.
pub async fn answered_domains(state: &DaemonState) -> Vec<String> {
    let state_snapshot = {
        let store = state.store.read().await;
        store.state.clone()
    };
    known_domains_in(&state_snapshot, KNOWN_SCAN_DEPTH)
        .into_iter()
        .filter(|domain| is_test_name(domain))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Link, State};

    fn links() -> Vec<Link> {
        vec![
            Link { path: "/home/arya/projek/myapp".into(), domain: "myapp.test".into() },
            Link { path: "/home/arya/projek/blog".into(), domain: "blog.test".into() },
        ]
    }

    #[test]
    fn exact_match_resolves() {
        assert_eq!(resolve_local("myapp.test", &links()), Some(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn subdomain_of_linked_resolves() {
        assert_eq!(resolve_local("api.myapp.test", &links()), Some(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn run_command_timeout_is_thirty_seconds() {
        assert_eq!(RUN_COMMAND_TIMEOUT, Duration::from_secs(30));
    }

    #[test]
    fn unlinked_test_name_does_not_resolve() {
        assert_eq!(resolve_local("other.test", &links()), None);
    }

    #[test]
    fn non_test_name_does_not_resolve() {
        assert_eq!(resolve_local("example.com", &links()), None);
        assert_eq!(resolve_local("myapp.testing", &links()), None);
    }

    #[test]
    fn name_matching_is_case_insensitive_and_dot_tolerant() {
        assert_eq!(resolve_local("MyApp.TEST.", &links()), Some(Ipv4Addr::new(127, 0, 0, 1)));
    }

    fn known_domains() -> Vec<String> {
        vec!["myapp.test".to_string(), "blog.test".to_string()]
    }

    #[test]
    fn parked_auto_domain_resolves() {
        assert_eq!(
            resolve_local_domains("myapp.test", &known_domains()),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
    }

    #[test]
    fn subdomain_of_parked_auto_domain_resolves() {
        assert_eq!(
            resolve_local_domains("api.myapp.test", &known_domains()),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
    }

    #[test]
    fn unknown_test_name_does_not_resolve() {
        assert_eq!(resolve_local_domains("other.test", &known_domains()), None);
    }

    #[test]
    fn parked_domain_matching_is_case_insensitive_and_dot_tolerant() {
        assert_eq!(
            resolve_local_domains("MyApp.TEST.", &known_domains()),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
    }

    #[test]
    fn suffix_lookalike_does_not_resolve() {
        assert_eq!(resolve_local_domains("notmyapp.test", &known_domains()), None);
        assert_eq!(resolve_local_domains("myapp.test.evil.com", &known_domains()), None);
    }

    #[test]
    fn non_test_name_does_not_resolve_from_known_domains() {
        assert_eq!(resolve_local_domains("example.com", &known_domains()), None);
        assert_eq!(resolve_local_domains("myapp.testing", &known_domains()), None);
    }

    #[test]
    fn is_test_name_checks_suffix() {
        assert!(is_test_name("foo.test"));
        assert!(!is_test_name("foo.testing"));
        assert!(!is_test_name("example.com"));
    }

    #[test]
    fn resolvectl_match_is_exact_not_substring() {
        assert!(resolvectl_lists("Link 2 (herd-dns): 127.0.0.1", "127.0.0.1"));
        assert!(resolvectl_lists("Link 2 (herd-dns): 8.8.8.8 127.0.0.1", "127.0.0.1"));
        assert!(resolvectl_lists("Link 2 (herd-dns): ~test", "~test"));
        // Lookalikes must not match: 127.0.0.10 is not 127.0.0.1
        // and ~testing is not ~test.
        assert!(!resolvectl_lists("Link 2 (herd-dns): 127.0.0.10", "127.0.0.1"));
        assert!(!resolvectl_lists("Link 2 (herd-dns): ~testing", "~test"));
        assert!(!resolvectl_lists("Link 2 (herd-dns):", "127.0.0.1"));
        assert!(!resolvectl_lists("", "127.0.0.1"));
    }

    #[test]
    fn resolver_file_match_is_exact_not_substring() {
        assert!(resolver_file_routes_to_localhost("nameserver 127.0.0.1\n"));
        assert!(resolver_file_routes_to_localhost("nameserver 127.0.0.10\nnameserver 127.0.0.1\n"));
        assert!(resolver_file_routes_to_localhost("  nameserver 127.0.0.1 # local\n"));
        // An explicit port 53 override still routes to Herd.
        assert!(resolver_file_routes_to_localhost("nameserver 127.0.0.1\nport 53\n"));
        assert!(resolver_file_routes_to_localhost("port 53\nnameserver 127.0.0.1\n"));
        // Lookalikes must not match: 127.0.0.10 is not 127.0.0.1,
        // and a commented-out line is not an active entry.
        assert!(!resolver_file_routes_to_localhost("nameserver 127.0.0.10\n"));
        assert!(!resolver_file_routes_to_localhost("# nameserver 127.0.0.1\n"));
        assert!(!resolver_file_routes_to_localhost("nameserver not-an-ip\n"));
        assert!(!resolver_file_routes_to_localhost(""));
        // A port override sends the queries elsewhere, so the
        // file does not point at Herd's port-53 listener even
        // though the address matches.
        assert!(!resolver_file_routes_to_localhost("nameserver 127.0.0.1\nport 5353\n"));
        assert!(!resolver_file_routes_to_localhost("port 5353\nnameserver 127.0.0.1\n"));
        assert!(!resolver_file_routes_to_localhost(
            "nameserver 127.0.0.1\nnameserver 127.0.0.10\nport 5353\n"
        ));
    }

    #[test]
    fn resolver_file_ownership_is_herd_only() {
        // Only a file Herd wrote (nameserver line plus the
        // ownership marker) counts as Herd's.
        assert!(resolver_file_is_herd(RESOLVER_FILE_CONTENTS));
        assert!(resolver_file_is_herd("# managed by Herd\nnameserver 127.0.0.1\n"));
        assert!(resolver_file_is_herd("# herd\nnameserver 127.0.0.1\n# managed by Herd\n"));
        // The same nameserver without the marker is foreign:
        // another DNS service may legitimately listen on
        // 127.0.0.1, and uninstall must never delete its file.
        assert!(!resolver_file_is_herd("nameserver 127.0.0.1\n"));
        assert!(!resolver_file_is_herd("# herd\nnameserver 127.0.0.1\n"));
        // A foreign nameserver, a lookalike address, or any other
        // directive makes the file someone else's, even next to a
        // Herd line.
        assert!(!resolver_file_is_herd("nameserver 127.0.0.10\n"));
        assert!(!resolver_file_is_herd("nameserver 8.8.8.8\n"));
        assert!(!resolver_file_is_herd("nameserver 127.0.0.1\nnameserver 8.8.8.8\n"));
        assert!(!resolver_file_is_herd("nameserver 127.0.0.1\nport 53\n"));
        assert!(!resolver_file_is_herd("nameserver 127.0.0.1\n# managed by Herd\nport 53\n"));
        assert!(!resolver_file_is_herd(""));
        assert!(!resolver_file_is_herd("# only a comment\n"));
        assert!(!resolver_file_is_herd("# managed by Herd\n"));
    }

    #[test]
    fn resolver_file_read_only_not_found_means_absent() {
        use std::io::{Error, ErrorKind};
        assert!(matches!(
            classify_resolver_file_read(Ok(RESOLVER_FILE_CONTENTS.into())),
            Ok(ResolverFileRead::Herd)
        ));
        // The same nameserver without the marker is foreign.
        assert!(matches!(
            classify_resolver_file_read(Ok("nameserver 127.0.0.1\n".into())),
            Ok(ResolverFileRead::Foreign)
        ));
        assert!(matches!(
            classify_resolver_file_read(Ok("nameserver 8.8.8.8\n".into())),
            Ok(ResolverFileRead::Foreign)
        ));
        assert!(matches!(
            classify_resolver_file_read(Err(Error::from(ErrorKind::NotFound))),
            Ok(ResolverFileRead::Absent)
        ));
        // Any other read error is not evidence of absence: a
        // non-UTF-8 file (InvalidData, what `read_to_string`
        // reports) or an unreadable one (PermissionDenied) must be
        // surfaced, never treated as "no file there".
        assert!(
            classify_resolver_file_read(Err(Error::new(
                ErrorKind::PermissionDenied,
                "permission denied"
            )))
            .is_err()
        );
        assert!(
            classify_resolver_file_read(Err(Error::new(
                ErrorKind::InvalidData,
                "stream did not contain valid UTF-8"
            )))
            .is_err()
        );
    }

    #[test]
    fn explicit_child_link_beats_parent() {
        let child_links = vec![
            Link { path: "/srv/app".into(), domain: "app.test".into() },
            Link { path: "/srv/z".into(), domain: "z.app.test".into() },
        ];
        assert_eq!(resolve_local("z.app.test", &child_links), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(
            resolve_local("api.z.app.test", &child_links),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        // A suffix lookalike is not a subdomain.
        assert_eq!(resolve_local("notmyapp.test", &links()), None);
        assert_eq!(resolve_local("myapp.test.evil.com", &links()), None);
    }

    #[test]
    fn resolv_conf_first_nameserver() {
        let text = "# comment\nnameserver 198.19.0.1\nnameserver 8.8.8.8\n";
        assert_eq!(first_nameserver(text), Some(Ipv4Addr::new(198, 19, 0, 1)));
        assert_eq!(first_nameserver(""), None);
        assert_eq!(first_nameserver("nameserver ::1\n"), None);
        assert_eq!(first_nameserver("nameserver not-an-ip\n"), None);
        assert_eq!(
            first_nameserver("search example.com\nnameserver 1.1.1.1\n"),
            Some(Ipv4Addr::new(1, 1, 1, 1))
        );
    }

    #[test]
    fn forwarder_uses_tuned_timeout_and_attempts() {
        let resolver = build_forwarder(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 53).unwrap();
        assert_eq!(resolver.options().timeout, UPSTREAM_TIMEOUT);
        assert_eq!(resolver.options().timeout, Duration::from_secs(2));
        assert_eq!(resolver.options().attempts, UPSTREAM_ATTEMPTS);
        assert_eq!(resolver.options().attempts, 1);
        // The hosts file is never consulted: a hosts entry must
        // not override the upstream answer or let the doctor's
        // direct probe pass without querying Herd.
        assert_eq!(resolver.options().use_hosts_file, ResolveHosts::Never);
    }

    /// A live-looking `DnsHandle` for `verify_direct_probe`
    /// tests: a task that sleeps, so `is_finished` is false.
    /// The caller must abort the task when done.
    fn live_handle(started_at: SystemTime) -> DnsHandle {
        DnsHandle {
            port: 5353,
            started_at,
            upstream: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            upstream_port: 53,
            inflight: Arc::new(InflightTracker::new()),
            shutdown: CancellationToken::new(),
            task: tokio::spawn(async { tokio::time::sleep(Duration::from_secs(60)).await }),
        }
    }

    #[tokio::test]
    async fn direct_probe_keeps_ok_for_the_same_live_handle() {
        let started_at = SystemTime::now();
        let handle = live_handle(started_at);
        let (answer, detail) = verify_direct_probe(
            ("ok", "web.test resolves to 127.0.0.1".into()),
            Some(started_at),
            Some(&handle),
        );
        assert_eq!(answer, "ok");
        assert!(detail.contains("web.test"), "{detail}");
        handle.task.abort();
    }

    #[tokio::test]
    async fn direct_probe_downgrades_ok_when_the_handle_changed() {
        let started_at = SystemTime::now();
        // A different handle (a restart): same port, a later
        // start time, so the probe's answer may belong to the
        // listener that replaced it.
        let other = live_handle(started_at + Duration::from_secs(10));
        let (answer, _) = verify_direct_probe(
            ("ok", "web.test resolves to 127.0.0.1".into()),
            Some(started_at),
            Some(&other),
        );
        assert_eq!(answer, "fail");
        other.task.abort();
        // No handle at all (the server stopped mid-probe):
        // an `ok` from the port is no longer Herd's.
        let (answer, detail) = verify_direct_probe(
            ("ok", "web.test resolves to 127.0.0.1".into()),
            Some(started_at),
            None,
        );
        assert_eq!(answer, "fail");
        assert!(detail.contains("changed"), "{detail}");
        // A non-`ok` result passes through unchanged.
        let (answer, _) =
            verify_direct_probe(("fail", "lookup failed".into()), Some(started_at), None);
        assert_eq!(answer, "fail");
    }

    #[tokio::test]
    async fn direct_probe_downgrades_ok_when_the_handle_finished() {
        let started_at = SystemTime::now();
        let handle = live_handle(started_at);
        handle.task.abort();
        while !handle.is_finished() {
            tokio::task::yield_now().await;
        }
        let (answer, _) = verify_direct_probe(
            ("ok", "web.test resolves to 127.0.0.1".into()),
            Some(started_at),
            Some(&handle),
        );
        assert_eq!(answer, "fail");
    }

    #[tokio::test]
    async fn inflight_tracker_empties_when_guards_drop() {
        let tracker = Arc::new(InflightTracker::new());
        let guard = tracker.enter();
        assert_eq!(*tracker.count.lock().unwrap(), 1);
        // Still busy: a 50ms wait must run out, not return early.
        let start = std::time::Instant::now();
        tracker.wait_empty(Duration::from_millis(50)).await;
        assert!(start.elapsed() >= Duration::from_millis(50));
        drop(guard);
        assert_eq!(*tracker.count.lock().unwrap(), 0);
        // Empty now: the wait returns at once.
        tracker.wait_empty(Duration::from_secs(1)).await;
    }

    fn soa_record() -> Box<Record<SOA>> {
        Box::new(Record::from_rdata(
            "example.".parse().unwrap(),
            60,
            SOA::new(
                "ns.example.".parse().unwrap(),
                "hostmaster.example.".parse().unwrap(),
                1,
                3600,
                600,
                86400,
                60,
            ),
        ))
    }

    fn no_records_error(
        code: ResponseCode,
        soa: Option<Box<Record<SOA>>>,
        authorities: Option<std::sync::Arc<[Record]>>,
    ) -> NetError {
        use hickory_proto::op::Query;
        use hickory_resolver::net::NoRecords;
        let query = Query::query("unknown.example.".parse().unwrap(), RecordType::A);
        let mut no_records = NoRecords::new(query, code);
        no_records.soa = soa;
        no_records.authorities = authorities;
        NetError::Dns(DnsError::NoRecordsFound(no_records))
    }

    #[test]
    fn negative_upstream_answer_keeps_its_code_and_soa() {
        let authority = Record::from_rdata(
            "example.".parse().unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        );
        let error = no_records_error(
            ResponseCode::NXDomain,
            Some(soa_record()),
            Some(std::sync::Arc::new([authority])),
        );
        let parts = negative_response_parts(&error);
        let (code, soa, authorities) = parts.expect("negative answer");
        assert_eq!(code, ResponseCode::NXDomain);
        assert!(soa.is_some());
        assert_eq!(authorities.len(), 1);
    }

    #[test]
    fn negative_upstream_answer_without_records_keeps_its_code() {
        let error = no_records_error(ResponseCode::NoError, None, None);
        let parts = negative_response_parts(&error);
        let (code, soa, authorities) = parts.expect("negative answer");
        assert_eq!(code, ResponseCode::NoError);
        assert!(soa.is_none());
        assert!(authorities.is_empty());
    }

    #[test]
    fn negative_upstream_answer_emits_soa_once() {
        // Hickory puts the upstream SOA in both `NoRecords.soa`
        // and `NoRecords.authorities`; the response builder
        // chains the separate SOA slot back into the authority
        // section, so forwarding both would answer the SOA twice.
        let soa = soa_record();
        let soa_as_record =
            Record::from_rdata(soa.name.clone(), soa.ttl, RData::SOA(soa.data.clone()));
        let error = no_records_error(
            ResponseCode::NXDomain,
            Some(soa),
            Some(std::sync::Arc::new([soa_as_record])),
        );
        let parts = negative_response_parts(&error);
        let (code, soa, authorities) = parts.expect("negative answer");
        assert_eq!(code, ResponseCode::NXDomain);
        assert!(soa.is_some());
        assert!(authorities.is_empty(), "SOA must not appear in both slots");
    }

    #[test]
    fn upstream_refusal_keeps_its_code() {
        let error = NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused));
        let parts = negative_response_parts(&error);
        let (code, soa, authorities) = parts.expect("refusal is a preserved code");
        assert_eq!(code, ResponseCode::Refused);
        assert!(soa.is_none());
        assert!(authorities.is_empty());
    }

    #[test]
    fn transport_failure_has_no_negative_answer() {
        let error = NetError::Io(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "upstream timed out",
        )));
        assert!(negative_response_parts(&error).is_none());
    }

    #[test]
    fn macos_uninstall_outcome_removed_is_success() {
        assert_eq!(macos_uninstall_outcome(Ok(())), Ok(true));
    }

    #[test]
    fn macos_uninstall_outcome_missing_file_is_success() {
        assert_eq!(
            macos_uninstall_outcome(Err(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"))),
            Ok(false)
        );
    }

    #[test]
    fn macos_uninstall_outcome_other_errors_are_reported() {
        let error = macos_uninstall_outcome(Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        )))
        .expect_err("permission error must be reported");
        assert!(error.contains("sudo rm /etc/resolver/test"), "{error}");
    }

    #[test]
    fn dns_bind_error_message_normalizes_windows_address_in_use() {
        let windows_text = "Only one usage of each socket address (protocol/network address/port) is normally permitted. (os error 10048)";
        let error = std::io::Error::new(std::io::ErrorKind::AddrInUse, windows_text);
        let message = dns_bind_error_message("TCP", 50378, &error);
        assert_eq!(message, "cannot bind TCP 127.0.0.1:50378: Address already in use");
        assert!(!message.contains("Only one usage"), "{message}");
    }

    #[test]
    fn dns_bind_error_message_keeps_unix_address_in_use_verbatim() {
        let error = std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "Address already in use (os error 98)",
        );
        assert_eq!(
            dns_bind_error_message("UDP", 53, &error),
            "cannot bind UDP 127.0.0.1:53: Address already in use (os error 98)"
        );
    }

    #[test]
    fn links_from_state_answer_the_same_as_links() {
        let state = State { version: 1, links: links(), ..Default::default() };
        assert_eq!(resolve_local("blog.test", &state.links), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(resolve_local("other.test", &state.links), None);
    }

    /// Fake `ip` and `resolvectl` binaries for the Linux
    /// install/uninstall tests: they log every invocation and
    /// succeed, except `ip link show`, which fails when the dummy
    /// link does not exist yet (controlled by a `link-exists`
    /// file in the shim dir). The fakes are visible through a
    /// test-only prepend to the search path, never by mutating
    /// the process-wide `PATH`: `std::env::set_var` from a test
    /// thread races any other thread reading the environment,
    /// and the lock below only serializes the shim tests
    /// themselves. The tests hold the lock while they run, so
    /// two shim tests never interleave prepends.
    #[cfg(target_os = "linux")]
    mod resolver_shim_tests {
        use super::*;
        use crate::runtimes::{
            TEST_PATH_LOCK, clear_test_path_prepend, set_test_path_override, set_test_path_prepend,
        };
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Mutex;

        static SHIM_LOCK: Mutex<()> = Mutex::new(());
        static SHIM_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        struct Shims {
            dir: std::path::PathBuf,
            log: std::path::PathBuf,
            _guard: std::sync::MutexGuard<'static, ()>,
            // The PATH override is process-global and shared with
            // the install tests (`install.rs`), which hold the
            // same lock: without it a concurrent install test
            // would see this test's shim dir as its PATH (and
            // vice versa). Acquired before SHIM_LOCK everywhere,
            // so the lock order is always PATH then SHIM.
            _path_guard: std::sync::MutexGuard<'static, ()>,
        }

        impl Shims {
            fn new(link_exists: bool) -> Self {
                Self::new_inner(link_exists, None)
            }

            /// A shim whose `resolvectl dns|domain` queries
            /// answer nothing, so the post-install verification
            /// sees no registration.
            fn new_with_bad_verify() -> Self {
                let shims = Self::new_inner(false, None);
                std::fs::write(shims.dir.join("bad-verify"), "").unwrap();
                shims
            }

            /// A shim whose `ip addr add` fails with "File exists",
            /// as if the dummy link already carried the address.
            fn new_with_addr_exists() -> Self {
                let shims = Self::new_inner(false, None);
                std::fs::write(shims.dir.join("addr-exists"), "").unwrap();
                shims
            }

            /// A shim whose `sleeper` command records its own
            /// PID and then sleeps for 30s, standing in for a
            /// hung `security` call waiting on a Keychain
            /// authorization dialog.
            fn new_with_sleeper() -> Self {
                let shims = Self::new_inner(false, None);
                std::fs::write(
                    shims.dir.join("sleeper"),
                    format!(
                        "#!/bin/sh\necho $$ > \"{dir}/sleeper.pid\"\nexec sleep 30\n",
                        dir = shims.dir.display()
                    ),
                )
                .unwrap();
                let mut perms = std::fs::metadata(shims.dir.join("sleeper")).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(shims.dir.join("sleeper"), perms).unwrap();
                shims
            }

            /// A shim whose `sleeper` command spawns a `sleep 30`
            /// descendant WITHOUT `exec`, then waits: the shell
            /// itself is the direct child and the sleeper is its
            /// descendant, holding the same stdout/stderr pipes.
            /// Standing in for an `update-ca-certificates` hook
            /// that outlives its parent (CodeRabbit PR #18):
            /// killing only the direct child leaves the descendant
            /// holding the pipes, so an unbounded drain join
            /// never returns.
            fn new_with_descendant_sleeper() -> Self {
                let shims = Self::new_inner(false, None);
                std::fs::write(
                    shims.dir.join("sleeper"),
                    format!(
                        "#!/bin/sh\nsleep 30 & echo $! > \"{dir}/sleeper.pid\"\nwait\n",
                        dir = shims.dir.display()
                    ),
                )
                .unwrap();
                let mut perms = std::fs::metadata(shims.dir.join("sleeper")).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(shims.dir.join("sleeper"), perms).unwrap();
                shims
            }

            /// A shim whose `sleeper` command spawns a `sleep 30`
            /// descendant and exits at once: the direct child is
            /// gone, but the descendant still holds the pipes. A
            /// drain join without a bound waits for the
            /// descendant's full 30s even though the command
            /// already succeeded (CodeRabbit PR #18, the
            /// completed-child joins).
            fn new_with_orphan_sleeper() -> Self {
                let shims = Self::new_inner(false, None);
                std::fs::write(
                    shims.dir.join("sleeper"),
                    format!(
                        "#!/bin/sh\nsleep 30 & echo $! > \"{dir}/sleeper.pid\"\n",
                        dir = shims.dir.display()
                    ),
                )
                .unwrap();
                let mut perms = std::fs::metadata(shims.dir.join("sleeper")).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(shims.dir.join("sleeper"), perms).unwrap();
                shims
            }

            /// A shim whose `networkctl reload` fails, as if
            /// networkd is not running.
            fn new_with_networkctl_fails() -> Self {
                let shims = Self::new_inner(false, None);
                std::fs::write(shims.dir.join("networkctl-fails"), "").unwrap();
                shims
            }

            /// A shim whose `resolvectl` setters refuse a managed
            /// link ("Link herd-dns is managed"), as systemd does
            /// once networkd owns it, and whose networkd unit is
            /// already in place with the contents install would
            /// write: a second install over a networkd-managed
            /// link. The address is already on the link (networkd
            /// put it there), so `ip addr add` answers "File
            /// exists" as it would on a real managed link.
            fn new_with_managed_link() -> Self {
                let shims = Self::new_inner(true, None);
                std::fs::write(shims.dir.join("managed"), "").unwrap();
                std::fs::write(shims.dir.join("addr-exists"), "").unwrap();
                let unit_dir = shims.dir.join("networkd");
                std::fs::create_dir_all(&unit_dir).unwrap();
                std::fs::write(unit_dir.join(NETWORKD_FILE), NETWORKD_CONTENTS).unwrap();
                shims
            }

            /// A shim whose `networkctl reload` fails (networkd
            /// not reachable) and whose `resolvectl revert`
            /// refuses a managed link: uninstall must still
            /// delete the link instead of leaving the
            /// registration behind.
            fn new_with_managed_revert() -> Self {
                let shims = Self::new_inner(true, None);
                std::fs::write(shims.dir.join("managed"), "").unwrap();
                std::fs::write(shims.dir.join("networkctl-fails"), "").unwrap();
                let unit_dir = shims.dir.join("networkd");
                std::fs::create_dir_all(&unit_dir).unwrap();
                std::fs::write(unit_dir.join(NETWORKD_FILE), NETWORKD_CONTENTS).unwrap();
                shims
            }

            /// A managed-revert shim whose `ip` binary is
            /// missing entirely: the F6 fallback cannot delete
            /// the link, so uninstall must fail instead of
            /// reporting success. The sandbox ships a real
            /// `ip`, so removing the fake alone would still
            /// resolve it; the PATH override hides the whole
            /// system PATH and leaves only the shim dir visible.
            fn new_with_managed_revert_no_ip() -> Self {
                let shims = Self::new_with_managed_revert();
                std::fs::remove_file(shims.dir.join("ip")).unwrap();
                clear_test_path_prepend();
                set_test_path_override(Some(vec![shims.dir.clone()]));
                shims
            }

            /// Plain shims without an `ip` binary at all: the
            /// normal uninstall path, where revert already
            /// removed the registration, must still succeed and
            /// say the link was left in place.
            fn new_without_ip() -> Self {
                let shims = Self::new_inner(false, None);
                std::fs::remove_file(shims.dir.join("ip")).unwrap();
                clear_test_path_prepend();
                set_test_path_override(Some(vec![shims.dir.clone()]));
                shims
            }

            /// A shim whose `resolvectl` queries answer nothing
            /// until a setter ran: the registration is not
            /// visible back yet, so a managed-path verify fails
            /// and install must fall back to the setters.
            fn new_with_gated_verify() -> Self {
                let shims = Self::new_inner(true, None);
                std::fs::write(shims.dir.join("set-marks-verify"), "").unwrap();
                shims
            }

            /// A shim whose `ip link show` fails with an error
            /// that is not the missing-device signal (a netlink
            /// error, no permission, ...).
            fn new_with_link_error(error: &str) -> Self {
                Self::new_inner(false, Some(error.to_string()))
            }

            fn new_inner(link_exists: bool, link_error: Option<String>) -> Self {
                // A previous shim test may have panicked while
                // holding the lock; its Shims drop clears the
                // prepend before the guard is released, so
                // recovering from poisoning is safe.
                let path_guard =
                    TEST_PATH_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let guard = SHIM_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let n = SHIM_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let dir =
                    std::env::temp_dir().join(format!("herd-dns-shim-{}-{n}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                let log = dir.join("calls.log");
                std::fs::write(&log, "").unwrap();
                if link_exists {
                    std::fs::write(dir.join("link-exists"), "").unwrap();
                }
                if let Some(error) = &link_error {
                    std::fs::write(dir.join("link-error"), error).unwrap();
                }
                std::fs::write(
                    dir.join("ip"),
                    format!(
                        "#!/bin/sh\necho \"ip $*\" >> \"{log}\"\n\
                        if [ \"$1\" = link ] && [ \"$2\" = show ]; then\n  \
                        if [ -f \"{dir}/link-error\" ]; then cat \"{dir}/link-error\" >&2; exit 1; fi\n  \
                        if [ -f \"{dir}/link-exists\" ]; then exit 0; \
                        else echo 'Device \"herd-dns\" does not exist.' >&2; exit 1; fi\nfi\n\
                        if [ \"$1\" = addr ] && [ -f \"{dir}/addr-exists\" ]; then echo 'RTNETLINK answers: File exists' >&2; exit 2; fi\nexit 0\n",
                        log = log.display(),
                        dir = dir.display()
                    ),
                )
                .unwrap();
                std::fs::write(
                    dir.join("resolvectl"),
                    format!(
                        "#!/bin/sh\necho \"resolvectl $*\" >> \"{log}\"\n\
                        if [ -f \"{dir}/managed\" ]; then\n  \
                        if [ \"$1\" = dns ] && [ $# -eq 3 ]; then echo 'Link herd-dns is managed.' >&2; exit 1; fi\n  \
                        if [ \"$1\" = domain ] && [ $# -eq 3 ]; then echo 'Link herd-dns is managed.' >&2; exit 1; fi\n  \
                        if [ \"$1\" = revert ]; then echo 'Link herd-dns is managed.' >&2; exit 1; fi\nfi\n\
                        if [ \"$1\" = dns ] && [ $# -eq 3 ]; then touch \"{dir}/set-done\"; fi\n\
                        if [ \"$1\" = domain ] && [ $# -eq 3 ]; then touch \"{dir}/set-done\"; fi\n\
                        verified=1\n\
                        if [ -f \"{dir}/bad-verify\" ]; then verified=0; fi\n\
                        if [ -f \"{dir}/set-marks-verify\" ] && [ ! -f \"{dir}/set-done\" ]; then verified=0; fi\n\
                        if [ \"$verified\" = 1 ]; then\n  \
                        if [ \"$1\" = dns ] && [ $# -eq 2 ]; then echo \"Link 2 (herd-dns): 127.0.0.1\"; fi\n  \
                        if [ \"$1\" = domain ] && [ $# -eq 2 ]; then echo \"Link 2 (herd-dns): ~test\"; fi\nfi\n\
                        exit 0\n",
                        log = log.display(),
                        dir = dir.display()
                    ),
                )
                .unwrap();
                std::fs::write(
                    dir.join("networkctl"),
                    format!(
                        "#!/bin/sh\necho \"networkctl $*\" >> \"{log}\"\n\
                        if [ -f \"{dir}/networkctl-fails\" ]; then echo 'networkd is not running' >&2; exit 1; fi\n\
                        exit 0\n",
                        log = log.display(),
                        dir = dir.display()
                    ),
                )
                .unwrap();
                for name in ["ip", "resolvectl", "networkctl"] {
                    let mut perms = std::fs::metadata(dir.join(name)).unwrap().permissions();
                    perms.set_mode(0o755);
                    std::fs::set_permissions(dir.join(name), perms).unwrap();
                }
                set_test_path_prepend(vec![dir.clone()]);
                // The networkd unit goes to a scratch directory
                // under the shim dir, never to the real
                // /run/systemd/network: the daemon runs as the
                // test user here and must not touch system paths.
                set_test_networkd_dir(Some(dir.join("networkd")));
                Self { dir, log, _guard: guard, _path_guard: path_guard }
            }

            fn calls(&self) -> Vec<String> {
                std::fs::read_to_string(&self.log).unwrap().lines().map(str::to_string).collect()
            }
        }

        impl Drop for Shims {
            fn drop(&mut self) {
                clear_test_path_prepend();
                set_test_path_override(None);
                set_test_networkd_dir(None);
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        #[test]
        fn install_registers_the_dummy_link_not_loopback() {
            let shims = Shims::new(false);
            let (method, detail) = install_resolver().expect("install with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "ip link add herd-dns type dummy",
                    "ip link set herd-dns up",
                    "ip addr add 10.254.254.1/32 dev herd-dns",
                    "resolvectl dns herd-dns 127.0.0.1",
                    "resolvectl domain herd-dns ~test",
                    "resolvectl dns herd-dns",
                    "resolvectl domain herd-dns",
                    "networkctl reload",
                ]
            );
            assert!(detail.contains("herd-dns"), "{detail}");
            assert!(detail.contains("networkd manages herd-dns"), "{detail}");
        }

        #[test]
        fn install_tolerates_an_address_that_is_already_there() {
            // Reinstalling over a link that already carries
            // 10.254.254.1/32 must not fail on the duplicate address:
            // the "File exists" answer is the idempotency signal.
            let shims = Shims::new_with_addr_exists();
            let (method, detail) = install_resolver().expect("install with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "ip link add herd-dns type dummy",
                    "ip link set herd-dns up",
                    "ip addr add 10.254.254.1/32 dev herd-dns",
                    "resolvectl dns herd-dns 127.0.0.1",
                    "resolvectl domain herd-dns ~test",
                    "resolvectl dns herd-dns",
                    "resolvectl domain herd-dns",
                    "networkctl reload",
                ]
            );
            assert!(detail.contains("herd-dns"), "{detail}");
        }

        #[test]
        fn install_brings_an_existing_link_up() {
            // A previous install may have created the link and
            // then failed to activate it; the next install must
            // retry the activation instead of returning early.
            let shims = Shims::new(true);
            let (method, detail) = install_resolver().expect("install with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "ip link set herd-dns up",
                    "ip addr add 10.254.254.1/32 dev herd-dns",
                    "resolvectl dns herd-dns 127.0.0.1",
                    "resolvectl domain herd-dns ~test",
                    "resolvectl dns herd-dns",
                    "resolvectl domain herd-dns",
                    "networkctl reload",
                ]
            );
            assert!(detail.contains("herd-dns"), "{detail}");
        }

        #[test]
        fn install_fails_when_resolvectl_does_not_report_back() {
            // The set commands succeed, but the verification
            // queries see nothing: install must fail loudly
            // instead of claiming a registration it cannot see.
            let shims = Shims::new_with_bad_verify();
            let error = install_resolver().expect_err("install with silent resolvectl");
            assert!(error.contains("did not report the registration back"), "{error}");
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "ip link add herd-dns type dummy",
                    "ip link set herd-dns up",
                    "ip addr add 10.254.254.1/32 dev herd-dns",
                    "resolvectl dns herd-dns 127.0.0.1",
                    "resolvectl domain herd-dns ~test",
                    "resolvectl dns herd-dns",
                    "resolvectl domain herd-dns",
                ]
            );
        }

        #[test]
        fn install_writes_the_networkd_unit_and_reloads() {
            // Install hands the dummy link to networkd: the unit
            // carries the same DNS server and routing domain the
            // resolvectl registration sets, and the reload makes
            // networkd pick it up for the link that exists.
            let shims = Shims::new(false);
            let (method, detail) = install_resolver().expect("install with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            let unit = shims.dir.join("networkd").join(NETWORKD_FILE);
            assert_eq!(std::fs::read_to_string(&unit).unwrap(), NETWORKD_CONTENTS);
            assert!(detail.contains("networkd manages herd-dns"), "{detail}");
            assert!(shims.calls().last().unwrap() == "networkctl reload");
        }

        #[test]
        fn install_succeeds_when_networkctl_reload_fails() {
            // networkd not running (or reload refused) must not
            // fail an install that otherwise succeeded: the
            // registration falls back to resolvectl-only, and the
            // detail says so. The unit is still written first:
            // networkd may pick it up if it starts later.
            let shims = Shims::new_with_networkctl_fails();
            let (method, detail) = install_resolver().expect("install with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            let unit = shims.dir.join("networkd").join(NETWORKD_FILE);
            assert_eq!(std::fs::read_to_string(&unit).unwrap(), NETWORKD_CONTENTS);
            assert!(detail.contains("resolvectl-only"), "{detail}");
            assert!(shims.calls().contains(&"networkctl reload".to_string()));
        }

        #[test]
        fn install_publishes_the_networkd_unit_atomically() {
            // The unit path is a symlink to /dev/full: writing
            // through it fails (ENOSPC), so a truncate-in-place
            // publish leaves no usable unit, while a
            // write-to-temp-then-rename publish replaces the
            // symlink with the complete unit.
            let shims = Shims::new(false);
            let unit_dir = shims.dir.join("networkd");
            std::fs::create_dir_all(&unit_dir).unwrap();
            std::os::unix::fs::symlink("/dev/full", unit_dir.join(NETWORKD_FILE)).unwrap();
            let (method, detail) = install_resolver().expect("install with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert!(detail.contains("networkd manages herd-dns"), "{detail}");
            let unit = unit_dir.join(NETWORKD_FILE);
            assert!(!unit.is_symlink(), "unit must be a real file after the atomic publish");
            assert_eq!(std::fs::read_to_string(&unit).unwrap(), NETWORKD_CONTENTS);
            // No temp file is left behind in the networkd dir.
            let leftovers: Vec<_> = std::fs::read_dir(&unit_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name != NETWORKD_FILE)
                .collect();
            assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
        }

        #[test]
        fn install_succeeds_when_the_link_is_already_networkd_managed() {
            // A second install after networkd took over the link:
            // the resolvectl setters refuse a managed link
            // ("Link herd-dns is managed", resolved-link-bus.c:
            // `verify_unmanaged_link`), so install must refresh
            // the networkd unit and verify instead of calling
            // the setters at all.
            let shims = Shims::new_with_managed_link();
            let (method, detail) = install_resolver().expect("install on a managed link");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "ip link set herd-dns up",
                    "ip addr add 10.254.254.1/32 dev herd-dns",
                    "networkctl reload",
                    "resolvectl dns herd-dns",
                    "resolvectl domain herd-dns",
                ]
            );
            assert!(detail.contains("already managed by networkd"), "{detail}");
            let unit = shims.dir.join("networkd").join(NETWORKD_FILE);
            assert_eq!(std::fs::read_to_string(&unit).unwrap(), NETWORKD_CONTENTS);
        }

        #[test]
        fn install_falls_back_to_resolvectl_when_the_managed_unit_is_stale() {
            // The unit is there but the registration is not
            // visible back (networkd not running, link recreated
            // by hand, ...): the managed path verifies nothing,
            // so install must fall back to the resolvectl
            // setters instead of failing.
            let shims = Shims::new_with_gated_verify();
            let unit_dir = shims.dir.join("networkd");
            std::fs::create_dir_all(&unit_dir).unwrap();
            std::fs::write(unit_dir.join(NETWORKD_FILE), NETWORKD_CONTENTS).unwrap();
            let (method, detail) = install_resolver().expect("install with a stale unit");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "ip link set herd-dns up",
                    "ip addr add 10.254.254.1/32 dev herd-dns",
                    "networkctl reload",
                    "resolvectl dns herd-dns",
                    "resolvectl domain herd-dns",
                    "resolvectl dns herd-dns 127.0.0.1",
                    "resolvectl domain herd-dns ~test",
                    "resolvectl dns herd-dns",
                    "resolvectl domain herd-dns",
                    "networkctl reload",
                ]
            );
            assert!(detail.contains("resolvectl dns herd-dns 127.0.0.1"), "{detail}");
        }

        #[test]
        fn uninstall_removes_the_networkd_unit() {
            // A previous install left the unit behind; uninstall
            // removes it and reloads so networkd releases the
            // link, before reverting the resolvectl settings and
            // deleting the link itself.
            let shims = Shims::new(true);
            let unit_dir = shims.dir.join("networkd");
            std::fs::create_dir_all(&unit_dir).unwrap();
            let unit = unit_dir.join(NETWORKD_FILE);
            std::fs::write(&unit, NETWORKD_CONTENTS).unwrap();
            let (method, detail) = uninstall_resolver().expect("uninstall with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert!(!unit.exists(), "unit must be removed by uninstall");
            assert!(detail.contains("removed networkd unit"), "{detail}");
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "networkctl reload",
                    "resolvectl revert herd-dns",
                    "ip link show herd-dns",
                    "ip link del herd-dns",
                ]
            );
        }

        #[test]
        fn uninstall_reverts_and_removes_the_dummy_link() {
            let shims = Shims::new(true);
            let (method, detail) = uninstall_resolver().expect("uninstall with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "resolvectl revert herd-dns",
                    "ip link show herd-dns",
                    "ip link del herd-dns",
                ]
            );
            assert!(detail.contains("herd-dns"), "{detail}");
        }

        #[test]
        fn uninstall_still_removes_the_link_when_revert_refuses_a_managed_link() {
            // networkd still manages the link (networkctl is
            // gone, so the release reload never ran) and
            // `resolvectl revert` refuses a managed link ("Link
            // herd-dns is managed", resolved-link-bus.c:
            // `bus_link_method_revert` calls
            // `verify_unmanaged_link` first): deleting the link
            // drops the registration with it, so uninstall must
            // still remove the link instead of leaving the
            // registration behind.
            let shims = Shims::new_with_managed_revert();
            let (method, detail) = uninstall_resolver().expect("uninstall with a managed link");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(
                shims.calls(),
                [
                    "ip link show herd-dns",
                    "networkctl reload",
                    "resolvectl revert herd-dns",
                    "ip link show herd-dns",
                    "ip link del herd-dns",
                ]
            );
            assert!(detail.contains("managed"), "{detail}");
            assert!(detail.contains("removed the herd-dns dummy link"), "{detail}");
        }

        #[test]
        fn uninstall_reports_failure_when_ip_is_missing_on_a_managed_link() {
            // The F6 fallback is the only path that can drop
            // the registration once revert refused a managed
            // link. With no `ip` binary the link cannot be
            // deleted, so uninstall must fail with both errors
            // instead of reporting success while the
            // registration is live (CodeRabbit PR #21).
            let shims = Shims::new_with_managed_revert_no_ip();
            let error = uninstall_resolver().expect_err("uninstall without ip on a managed link");
            assert!(error.contains("is managed"), "{error}");
            assert!(error.contains("iproute2"), "{error}");
            assert_eq!(shims.calls(), ["networkctl reload", "resolvectl revert herd-dns"]);
        }

        #[test]
        fn remove_dummy_link_propagates_an_inconclusive_link_query() {
            // A failed `ip link show` is not proof the link is
            // gone (same distinction as the uninstall
            // pre-check): a netlink error must surface instead
            // of a false "already absent" (CodeRabbit PR #21).
            let _shims = Shims::new_with_link_error("RTNETLINK answers: Operation not permitted");
            let error = remove_dummy_link().expect_err("link query must not read as absence");
            assert!(error.contains("Operation not permitted"), "{error}");
        }

        #[test]
        fn uninstall_succeeds_without_ip_once_revert_removed_the_registration() {
            // Guard for the F6 fix: the "left in place"
            // outcome stays a success on the normal path,
            // where revert already removed the registration
            // and the inert link is harmless.
            let shims = Shims::new_without_ip();
            let (method, detail) = uninstall_resolver().expect("uninstall without ip");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(shims.calls(), ["resolvectl revert herd-dns"]);
            assert!(detail.contains("left in place"), "{detail}");
        }

        #[test]
        fn uninstall_with_absent_link_is_already_uninstalled() {
            // A second uninstall must not fail on `resolvectl
            // revert` for a link that is already gone.
            let shims = Shims::new(false);
            let (method, detail) = uninstall_resolver().expect("uninstall with shims");
            assert_eq!(method, ResolverMethod::Resolvectl);
            assert_eq!(shims.calls(), ["ip link show herd-dns"]);
            assert!(detail.contains("already absent"), "{detail}");
        }

        #[test]
        fn link_query_absence_needs_the_iproute2_signal() {
            assert!(link_query_reports_absent(
                "ip link show herd-dns failed: Device \"herd-dns\" does not exist."
            ));
            assert!(!link_query_reports_absent(
                "ip link show herd-dns failed: RTNETLINK answers: Operation not permitted"
            ));
            assert!(!link_query_reports_absent("cannot run ip: not found in PATH"));
            assert!(!link_query_reports_absent(
                "ip link show herd-dns failed with status exit status: 1"
            ));
        }

        #[test]
        fn uninstall_propagates_a_failed_link_query() {
            // A failed `ip link show` is not proof the link is
            // gone: a netlink error must surface instead of a
            // false "already absent".
            let shims = Shims::new_with_link_error("RTNETLINK answers: Operation not permitted");
            let error = uninstall_resolver().expect_err("uninstall with failing link query");
            assert!(error.contains("Operation not permitted"), "{error}");
            assert_eq!(shims.calls(), ["ip link show herd-dns"]);
        }

        #[test]
        fn run_command_success_and_failure_are_unchanged() {
            assert_eq!(run_command_with_timeout("true", &[], Duration::from_secs(5)).unwrap(), "");
            let error = run_command_with_timeout("false", &[], Duration::from_secs(5))
                .expect_err("false must fail");
            assert!(error.contains("failed with status"), "{error}");
        }

        #[test]
        fn run_command_timeout_kills_a_hanging_child() {
            // The hung-child case from live-verify matrix
            // rounds 5-6: a `security` call that never returns
            // must fail after the timeout, and the child must
            // be dead and reaped when the call returns, not
            // left running behind the daemon.
            let shims = Shims::new_with_sleeper();
            let start = std::time::Instant::now();
            let error = run_command_with_timeout("sleeper", &[], Duration::from_millis(200))
                .expect_err("a 30s sleep must time out");
            assert!(error.contains("timed out after 200ms"), "{error}");
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "timed out after {:?}, not promptly",
                start.elapsed()
            );
            let pid =
                std::fs::read_to_string(shims.dir.join("sleeper.pid")).unwrap().trim().to_string();
            assert!(
                !std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "sleeper pid {pid} is still alive after the timeout kill"
            );
        }

        /// Wait (up to 2s) for a process to disappear from /proc,
        /// then report whether it is gone. A SIGKILLed descendant
        /// is reparented to init, which reaps it asynchronously,
        /// so its /proc entry can briefly outlive the kill even
        /// though the process is already dead; an immediate check
        /// would flake. A descendant that survived keeps its entry
        /// for its full 30s sleep, so the 2s bound still
        /// distinguishes dead from alive with a wide margin.
        fn wait_pid_gone(pid: &str) -> bool {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::path::Path::new(&format!("/proc/{pid}")).exists() {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            true
        }

        #[test]
        fn run_command_timeout_kills_a_descendant_tree() {
            // CodeRabbit PR #18: killing only the direct child
            // leaves a descendant holding the pipes, so an
            // unbounded drain join never returns. The whole tree
            // must die on timeout, and the call must return
            // promptly with the timeout error.
            let shims = Shims::new_with_descendant_sleeper();
            let start = std::time::Instant::now();
            let error = run_command_with_timeout("sleeper", &[], Duration::from_millis(200))
                .expect_err("a 30s descendant sleep must time out");
            assert!(error.contains("timed out after 200ms"), "{error}");
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "timed out after {:?}, not promptly",
                start.elapsed()
            );
            let pid =
                std::fs::read_to_string(shims.dir.join("sleeper.pid")).unwrap().trim().to_string();
            assert!(
                wait_pid_gone(&pid),
                "descendant sleeper pid {pid} is still alive after the timeout kill"
            );
        }

        #[test]
        fn run_command_normal_exit_does_not_wait_for_a_lingering_descendant() {
            // CodeRabbit PR #18, completed-child joins: the direct
            // child already exited, but a descendant still holds
            // the pipes. The call must return the child's result
            // promptly instead of waiting for the descendant, and
            // the descendant must not be left running behind the
            // daemon.
            let shims = Shims::new_with_orphan_sleeper();
            let start = std::time::Instant::now();
            let output = run_command_with_timeout("sleeper", &[], Duration::from_secs(5)).unwrap();
            assert_eq!(output, "");
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "returned after {:?}, not promptly",
                start.elapsed()
            );
            let pid =
                std::fs::read_to_string(shims.dir.join("sleeper.pid")).unwrap().trim().to_string();
            assert!(
                wait_pid_gone(&pid),
                "descendant sleeper pid {pid} is still alive after the normal exit"
            );
        }
    }
}
