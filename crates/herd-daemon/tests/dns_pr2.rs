//! End-to-end test of the PR-2 DNS methods against a real daemon
//! served on a port 0 listener, with the state file pointed at a
//! temp dir. Follows the `proxy_pr1.rs` pattern: one test function
//! runs the whole flow sequentially.
//!
//! Queries go over TCP only, through a hickory client pointed at
//! the daemon's DNS port. DNS-over-UDP is NOT tested here: the
//! sandbox blocks UDP sendto for every binary except dig to the
//! gateway, so loopback UDP always times out (see the spike
//! report, section 3.4). The server still binds the UDP socket;
//! UDP must be verified on a real machine before PR-2 merges.
//!
//! Forwarding is tested against a fake upstream DNS server (a
//! second hickory server in this test) that answers `example.com`
//! with a fixed IP, so the test needs no internet and no real
//! upstream. `dig +tcp` is used as a second client when the
//! binary exists; when it does not, that part is skipped and the
//! hickory client assertions still cover the behavior.

use async_trait::async_trait;
use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use hickory_proto::{
    op::ResponseCode,
    rr::{Name, RData, Record, RecordType, rdata::A, rdata::SOA},
};
use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::{DnsError, NetError, runtime::TokioRuntimeProvider},
};
use hickory_server::{
    net::runtime::Time,
    proto::op::Metadata,
    server::{Request as DnsRequest, RequestHandler, ResponseHandler, ResponseInfo, Server},
    zone_handler::MessageResponseBuilder,
};
use serde_json::{Value, json};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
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

    async fn err(&mut self, method: &str, params: Value) -> (i32, String) {
        let response = self.call(method, params).await;
        let error = response.error.expect("expected an error");
        (error.code, error.message)
    }
}

/// A free loopback port (bind port 0, read, release).
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// A DNS client pointed at 127.0.0.1:`port`, TCP only: the sandbox
/// blocks UDP sendto, so a UDP client would always time out here.
/// The hosts file is never consulted: a hosts entry for a test
/// name would make a positive assertion pass without ever
/// querying the daemon's listener.
fn dns_client(port: u16) -> TokioResolver {
    let mut connection = ConnectionConfig::tcp();
    connection.port = port;
    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        true,
        vec![connection],
    )]);
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    builder.options_mut().use_hosts_file = ResolveHosts::Never;
    builder.build().unwrap()
}

/// The fake upstream: answers `example.com` A with a fixed IP,
/// NOERROR with no records for other types on that name, NXDOMAIN
/// with an SOA record for everything else. TCP only; the daemon's
/// forwarder is TCP.
struct FakeUpstream;

#[async_trait]
impl RequestHandler for FakeUpstream {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &DnsRequest,
        mut response_handler: R,
    ) -> ResponseInfo {
        let builder = MessageResponseBuilder::from_message_request(request);
        let metadata = Metadata::response_from_request(&request.metadata);
        let Some(query) = request.queries.queries().first() else {
            let response = builder.error_msg(&request.metadata, ResponseCode::FormErr);
            return response_handler.send_response(response).await.expect("fake upstream send");
        };
        let name = query.name().to_string();
        if name == "example.com." && query.query_type() == RecordType::A {
            let record = Record::from_rdata(
                query.name().clone().into(),
                60,
                RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
            );
            let response = builder.build(metadata, std::iter::once(&record), &[], &[], &[]);
            response_handler.send_response(response).await.expect("fake upstream send")
        } else if name == "example.com." {
            let response = builder.build_no_records(metadata);
            response_handler.send_response(response).await.expect("fake upstream send")
        } else {
            // NXDOMAIN with an SOA record in the authority section,
            // like a real upstream: the daemon's forwarder must
            // preserve both the code and the SOA, not flatten the
            // answer to SERVFAIL. `build` keeps the metadata as
            // given, so the NXDOMAIN code is set explicitly here;
            // without it the response would go out as NOERROR.
            let soa = Record::from_rdata(
                "example.".parse().unwrap(),
                60,
                RData::SOA(SOA::new(
                    "ns.example.".parse().unwrap(),
                    "hostmaster.example.".parse().unwrap(),
                    1,
                    3600,
                    600,
                    86400,
                    60,
                )),
            );
            let mut metadata = metadata;
            metadata.response_code = ResponseCode::NXDomain;
            let response = builder.build(
                metadata,
                std::iter::empty(),
                std::iter::empty(),
                std::iter::once(&soa),
                std::iter::empty(),
            );
            response_handler.send_response(response).await.expect("fake upstream send")
        }
    }
}

async fn start_fake_upstream(port: u16) -> tokio_util::sync::CancellationToken {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);
    let listener = TcpListener::bind(addr).await.unwrap();
    let mut server = Server::new(FakeUpstream);
    server.register_listener(listener, Duration::from_secs(5), 4096);
    let token = server.shutdown_token().clone();
    tokio::spawn(async move {
        let _ = server.block_until_done().await;
    });
    token
}

fn dig_available() -> bool {
    std::process::Command::new("dig").arg("-v").output().is_ok()
}

/// One `dig +tcp` query. Returns stdout. Async: `dig` must not
/// block the test's current-thread runtime, or the DNS server
/// task (same thread) starves and dig times out waiting for an
/// answer that cannot be produced until dig exits.
async fn dig(port: u16, name: &str, qtype: &str) -> String {
    let output = tokio::process::Command::new("dig")
        .args(["@127.0.0.1", "-p", &port.to_string(), name, qtype, "+tcp", "+short"])
        .output()
        .await
        .expect("dig failed to run");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// One `dig +tcp` query with the header comments (status line).
async fn dig_comments(port: u16, name: &str, qtype: &str) -> String {
    let output = tokio::process::Command::new("dig")
        .args(["@127.0.0.1", "-p", &port.to_string(), name, qtype, "+tcp", "+noall", "+comments"])
        .output()
        .await
        .expect("dig failed to run");
    String::from_utf8_lossy(&output.stdout).to_string()
}

#[tokio::test]
async fn dns_answers_forward_and_doctor() {
    let base = std::env::temp_dir().join(format!("herd-dns-pr2-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_dir = base.join("config");
    fs::create_dir_all(&config_dir).unwrap();

    for name in ["web", "api", "blog"] {
        fs::create_dir_all(base.join(name)).unwrap();
        fs::write(base.join(name).join("package.json"), "{}").unwrap();
    }
    let web = fs::canonicalize(base.join("web")).unwrap();
    let api = fs::canonicalize(base.join("api")).unwrap();
    let blog = fs::canonicalize(base.join("blog")).unwrap();

    let state = DaemonState::load(&config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    let mut client = Client::connect(port).await;

    let status = client.ok("system.status", json!({})).await;
    assert_eq!(status["protocol"], "1.18");

    // DNS starts stopped; stopping a stopped DNS server is -32602.
    let dns_status = client.ok("dns.status", json!({})).await;
    assert_eq!(dns_status["running"], false);
    assert_eq!(dns_status["domains"], 0);
    assert_eq!(client.err("dns.stop", json!({})).await.0, -32602);

    client.ok("projects.link", json!({"path": web, "domain": "web"})).await;
    client.ok("projects.link", json!({"path": api, "domain": "api"})).await;
    let dns_status = client.ok("dns.status", json!({})).await;
    assert_eq!(dns_status["domains"], 2);

    // The fake upstream answers example.com; nothing else.
    let upstream_port = free_port().await;
    let upstream_token = start_fake_upstream(upstream_port).await;

    // Port 53 is the default, but tests use a free port and a fake
    // upstream on a high port.
    let dns_port = free_port().await;
    // A self-loop must never start: an upstream of 127.0.0.1 on
    // the listener's own port would forward every non-.test query
    // to the listener itself, which forwards it again.
    let (code, message) = client
        .err(
            "dns.start",
            json!({
                "port": dns_port,
                "upstream": "127.0.0.1",
                "upstream_port": dns_port,
            }),
        )
        .await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains("points at this DNS listener"), "{message}");
    let started = client
        .ok(
            "dns.start",
            json!({
                "port": dns_port,
                "upstream": "127.0.0.1",
                "upstream_port": upstream_port,
            }),
        )
        .await;
    assert_eq!(started["running"], true);
    assert_eq!(started["port"], dns_port);
    assert_eq!(started["upstream"], "127.0.0.1");
    assert_eq!(started["upstream_port"], upstream_port);
    // A second start is -32010.
    let (code, message) = client.err("dns.start", json!({"port": free_port().await})).await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains("already running"), "{message}");

    let resolver = dns_client(dns_port);
    let lookup = |name: &str| resolver.lookup_ip(name.parse::<Name>().unwrap());

    // Linked names answer 127.0.0.1, including subdomains.
    let ips: Vec<IpAddr> = lookup("web.test").await.unwrap().iter().collect();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let ips: Vec<IpAddr> = lookup("api.web.test").await.unwrap().iter().collect();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    // AAAA on a linked name: NOERROR, no records. hickory's
    // `lookup` reports an empty answer set as NoRecordsFound, so
    // the error itself is the proof: its response code is NoError,
    // not NXDOMAIN or ServFail.
    let name: Name = "web.test".parse().unwrap();
    let error = resolver.lookup(name, RecordType::AAAA).await.unwrap_err();
    let debug = format!("{error:?}");
    assert!(debug.contains("NoError"), "{debug}");
    assert!(!debug.contains("NXDomain"), "{debug}");
    assert!(!debug.contains("ServFail"), "{debug}");
    // Unlinked .test names are NXDOMAIN, not a silent failure:
    // the error itself must carry NXDOMAIN, not SERVFAIL or a
    // timeout, or the assertion would pass for a broken server
    // too. Same pattern as the AAAA check above.
    for name in ["other.test", "notweb.test"] {
        let error =
            resolver.lookup(name.parse::<Name>().unwrap(), RecordType::A).await.unwrap_err();
        let debug = format!("{error:?}");
        assert!(debug.contains("NXDomain"), "{debug}");
        assert!(!debug.contains("ServFail"), "{debug}");
    }
    // Non-.test names are forwarded to the fake upstream.
    let ips: Vec<IpAddr> = lookup("example.com").await.unwrap().iter().collect();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    // A forwarded NXDOMAIN keeps its code and its SOA record:
    // the upstream answers NXDOMAIN with an SOA, so the client
    // must see NXDOMAIN (not SERVFAIL) and the SOA must survive
    // the forward, exactly once: hickory carries the SOA in both
    // the negative answer's SOA slot and its authority list, so
    // a naive forward would answer it twice.
    let error = resolver
        .lookup("unknown.example".parse::<Name>().unwrap(), RecordType::A)
        .await
        .unwrap_err();
    let debug = format!("{error:?}");
    assert!(debug.contains("NXDomain"), "{debug}");
    assert!(!debug.contains("ServFail"), "{debug}");
    assert!(error.into_soa().is_some(), "upstream SOA was not preserved: {debug}");
    let error = resolver
        .lookup("unknown.example".parse::<Name>().unwrap(), RecordType::A)
        .await
        .unwrap_err();
    match &error {
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
            let soa_count = no_records
                .authorities
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|record| record.record_type() == RecordType::SOA)
                .count();
            assert_eq!(soa_count, 1, "upstream SOA must appear exactly once: {error:?}");
        }
        _ => panic!("expected a negative answer with an SOA, got {error:?}"),
    }

    // A link made after the server started is answered at once:
    // no reload step, the handler reads the store per request.
    client.ok("projects.link", json!({"path": blog, "domain": "blog"})).await;
    let ips: Vec<IpAddr> = lookup("blog.test").await.unwrap().iter().collect();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let dns_status = client.ok("dns.status", json!({})).await;
    assert_eq!(dns_status["domains"], 3);

    // A project at a parked folder needs no link: parking the
    // folder serves it as folder-name.test at once, and unparking
    // takes the answer away again, with no restart.
    let parkroot = base.join("parkroot");
    let site = parkroot.join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("package.json"), "{}").unwrap();
    // A fresh resolver for the pre-park check: a cached negative
    // answer must never mask the positive answer after parking.
    let pre_park = dns_client(dns_port);
    let error =
        pre_park.lookup("site.test".parse::<Name>().unwrap(), RecordType::A).await.unwrap_err();
    assert!(format!("{error:?}").contains("NXDomain"), "{error:?}");
    client.ok("projects.park", json!({"path": parkroot})).await;
    let ips: Vec<IpAddr> = lookup("site.test").await.unwrap().iter().collect();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let ips: Vec<IpAddr> = lookup("api.site.test").await.unwrap().iter().collect();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let dns_status = client.ok("dns.status", json!({})).await;
    assert_eq!(dns_status["domains"], 4);
    client.ok("projects.unpark", json!({"path": parkroot})).await;
    let dns_status = client.ok("dns.status", json!({})).await;
    assert_eq!(dns_status["domains"], 3);
    // A fresh resolver: the shared one cached the positive
    // site.test answer for its TTL-60, so it cannot prove the
    // unpark took effect.
    let fresh = dns_client(dns_port);
    let error =
        fresh.lookup("site.test".parse::<Name>().unwrap(), RecordType::A).await.unwrap_err();
    let debug = format!("{error:?}");
    assert!(debug.contains("NXDomain"), "{debug}");
    assert!(!debug.contains("ServFail"), "{debug}");

    // dig +tcp as a second, independent client, when available.
    if dig_available() {
        assert_eq!(dig(dns_port, "web.test", "A").await, "127.0.0.1");
        assert_eq!(dig(dns_port, "api.web.test", "A").await, "127.0.0.1");
        assert_eq!(dig(dns_port, "example.com", "A").await, "93.184.216.34");
        assert_eq!(dig(dns_port, "other.test", "A").await, "");
        let comments = dig_comments(dns_port, "web.test", "AAAA").await;
        assert!(comments.contains("status: NOERROR"), "{comments}");
        let comments = dig_comments(dns_port, "other.test", "A").await;
        assert!(comments.contains("status: NXDOMAIN"), "{comments}");
    }

    // Doctor: the daemon answers directly, the proxy is down, and
    // there is no CA yet. Registration and system resolution depend
    // on the machine, so only their shape is asserted, not the
    // value: this test runs unregistered in the sandbox.
    let doctor = client.ok("system.doctor", json!({})).await;
    assert_eq!(doctor["dns"]["daemon_running"], true);
    assert_eq!(doctor["dns"]["port"], dns_port);
    assert_eq!(doctor["dns"]["domains_answered"], 3);
    assert_eq!(doctor["dns"]["direct_answer"], "ok");
    assert!(
        doctor["dns"]["direct_detail"]
            .as_str()
            .unwrap()
            .contains("resolves to 127.0.0.1 via the Herd DNS server")
    );
    assert!(
        ["yes", "no", "unknown"].contains(&doctor["dns"]["resolver_registered"].as_str().unwrap())
    );
    assert!(["yes", "no", "unknown"].contains(&doctor["dns"]["system_resolves"].as_str().unwrap()));
    assert_eq!(doctor["proxy"]["running"], false);
    assert_eq!(doctor["ca"]["exists"], false);
    assert_eq!(doctor["ca"]["trusted"], "no");

    // Bad params are -32602.
    assert_eq!(client.err("dns.start", json!({"port": 0})).await.0, -32602);
    assert_eq!(client.err("dns.start", json!({"port": 70000})).await.0, -32602);
    assert_eq!(client.err("dns.start", json!({"upstream": "not-an-ip"})).await.0, -32602);
    assert_eq!(client.err("dns.start", json!({"upstream_port": 70000})).await.0, -32602);

    // Stop: the port closes.
    let stopped = client.ok("dns.stop", json!({})).await;
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["port"], dns_port);
    assert!(TcpStream::connect(("127.0.0.1", dns_port)).await.is_err());
    let dns_status = client.ok("dns.status", json!({})).await;
    assert_eq!(dns_status["running"], false);

    // A fresh resolver has no cached answer: the stopped server
    // must fail the lookup. (The shared `resolver` above looked
    // up web.test minutes ago and would still answer from its
    // TTL-60 cache, so it cannot prove anything here.)
    let fresh = dns_client(dns_port);
    assert!(fresh.lookup_ip("web.test".parse::<Name>().unwrap()).await.is_err());

    // -32010 when the port is already taken (checked while the
    // DNS server is stopped, so the bind is the only failure).
    let taken_port = free_port().await;
    let _holder = TcpListener::bind(("127.0.0.1", taken_port)).await.unwrap();
    let (code, message) = client
        .err(
            "dns.start",
            json!({"port": taken_port, "upstream": "127.0.0.1", "upstream_port": upstream_port}),
        )
        .await;
    assert_eq!(code, -32010, "{message}");
    assert!(message.contains(&taken_port.to_string()), "{message}");
    assert!(message.contains("Address already in use"), "{message}");
    drop(_holder);

    // Restart after stop works. A fresh resolver proves the
    // restarted server answers: the shared `resolver` above
    // looked up web.test before the stop and would answer from
    // its TTL-60 cache even if the restart had failed.
    let restarted = client
        .ok(
            "dns.start",
            json!({
                "port": dns_port,
                "upstream": "127.0.0.1",
                "upstream_port": upstream_port,
            }),
        )
        .await;
    assert_eq!(restarted["running"], true);
    let fresh = dns_client(dns_port);
    let ips: Vec<IpAddr> =
        fresh.lookup_ip("web.test".parse::<Name>().unwrap()).await.unwrap().iter().collect();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);

    // Live install/uninstall is opt-in (HERD_TEST_LIVE_RESOLVER=1):
    // with privilege these RPCs change the host resolver settings
    // without restoring the previous state, so the default test
    // never touches the host resolver. In CI the calls fail
    // -32010 before any mutation (no privilege), so the opt-in
    // run is safe there; on a privileged dev machine it is a
    // deliberate choice. A fully injected resolver backend, so
    // the default test could cover the success path too, is out
    // of scope for this round.
    if std::env::var("HERD_TEST_LIVE_RESOLVER").is_ok_and(|value| value == "1") {
        live_install_uninstall(&mut client).await;
    }

    client.ok("dns.stop", json!({})).await;
    upstream_token.cancel();
    fs::remove_dir_all(base).unwrap();
}

/// The live install/uninstall shape, only called when
/// HERD_TEST_LIVE_RESOLVER=1 (see the call site). In the sandbox
/// there is no resolvectl, so install fails -32010 with a clear
/// message. On a machine with systemd-resolved it may succeed
/// instead; either way the result is a shaped answer, never a
/// crash. The install outcome is recorded: when install succeeded,
/// the resolver IS registered, so an uninstall error must fail the
/// test (with the error shown) instead of passing on -32010, which
/// would leave the registration behind (CodeRabbit PR #13, #27).
async fn live_install_uninstall(client: &mut Client) {
    let install = client.call("dns.install", json!({})).await;
    let (installed, install_error) = match install.error {
        Some(error) => {
            assert_eq!(error.code, -32010, "{}", error.message);
            assert!(install_error_matches(&error.message), "{}", error.message);
            (false, Some(error.message))
        }
        None => {
            assert_eq!(install.result.unwrap()["installed"], true);
            (true, None)
        }
    };
    // A failed install can still have mutated the host resolver:
    // on Linux the registration commands run before the
    // verification step, so a verification failure leaves the
    // registration behind even though install reported an error.
    let mutated = live_install_mutated(installed, install_error.as_deref());
    let uninstall = client.call("dns.uninstall", json!({})).await;
    match uninstall.error {
        Some(error) => {
            if let Err(report) = check_live_uninstall(mutated, Some(&error.message)) {
                panic!("{report}");
            }
            assert_eq!(error.code, -32010, "{}", error.message);
        }
        None => {
            assert_eq!(uninstall.result.unwrap()["installed"], false);
        }
    }
}

/// Whether a failed `dns.install` still mutated the host resolver.
/// On Linux the registration (`resolvectl dns` + `resolvectl
/// domain`) runs before `verify_resolver_registration`, so a
/// verification failure proves a mutation happened after the
/// install reported an error, and so does a failure at the
/// `resolvectl domain` step: the `resolvectl dns` step already
/// ran and changed the link settings. Every earlier failure
/// (missing resolvectl/`ip`, no privilege, unwritable
/// /etc/resolver, or a failure at the `resolvectl dns` step
/// itself) happens before any registration. A successful install
/// always mutated; the caller records that separately.
fn install_error_after_mutation(message: &str) -> bool {
    message.contains("cannot verify the resolver registration")
        || message.contains("did not report the registration back")
        || domain_step_failed_after_dns_step(message)
}

/// True when a failed install got past `resolvectl dns` and
/// failed at `resolvectl domain`: the dns step already mutated
/// the link settings, so the resolver may be registered. The
/// domain-step error names only the domain command; the
/// dns-step error names the dns command too (in its own
/// failure text and in the combined recovery command), so a
/// message naming the dns command is a pre-mutation failure.
fn domain_step_failed_after_dns_step(message: &str) -> bool {
    message.contains("resolvectl domain herd-dns ~test")
        && !message.contains("resolvectl dns herd-dns 127.0.0.1")
}

/// Whether a live install outcome means the resolver may be
/// registered afterwards: a success, or a failure that happened
/// after the registration commands ran.
fn live_install_mutated(installed: bool, install_error: Option<&str>) -> bool {
    installed || install_error.is_some_and(install_error_after_mutation)
}

/// Whether a live `dns.uninstall` outcome may be accepted, given
/// whether the install may have registered the resolver. When
/// install failed before any mutation nothing was registered, so
/// an uninstall error is expected too. When install succeeded, or
/// failed after mutating (a verification failure on Linux), an
/// uninstall error means the resolver registration is left behind:
/// that must fail the test loudly, with the error shown, instead
/// of passing on the -32010 code alone.
fn check_live_uninstall(mutated: bool, uninstall_error: Option<&str>) -> Result<(), String> {
    match (mutated, uninstall_error) {
        (true, Some(message)) => Err(format!(
            "dns.uninstall failed after dns.install may have registered the resolver; registration may be left behind: {message}"
        )),
        _ => Ok(()),
    }
}

/// The install failure message must name the mechanism or the
/// privilege problem on every platform: "resolvectl" on Linux,
/// "privilege" on macOS, "elevated" on Windows (the Windows
/// installer reports "Registration needs an elevated
/// PowerShell"), and "iproute2" when `ip` is missing on Linux
/// (the install then fails before any registration, with no
/// resolvectl or privilege wording).
fn install_error_matches(message: &str) -> bool {
    message.contains("resolvectl")
        || message.contains("privilege")
        || message.contains("elevated")
        || message.contains("iproute2")
}

#[test]
fn install_error_message_matches_every_platform() {
    assert!(install_error_matches("systemd-resolved (resolvectl) was not found"));
    assert!(install_error_matches("Registration needs privilege: run as root"));
    assert!(install_error_matches(
        "Registration needs an elevated PowerShell: run PowerShell as Administrator"
    ));
    assert!(install_error_matches("`ip` (iproute2) was not found on this machine"));
    assert!(!install_error_matches("something else went wrong"));
}

/// Outcome table for the live install/uninstall sequence (#27,
/// R2A-24): the uninstall error is only acceptable when the
/// install itself failed before any mutation and nothing was
/// registered.
#[test]
fn live_uninstall_outcome_table() {
    // Install failed, uninstall failed: nothing was ever registered.
    assert!(check_live_uninstall(false, Some("resolvectl was not found")).is_ok());
    // Install succeeded, uninstall failed: the registration is left
    // behind, so the test must fail and show the error.
    let err = check_live_uninstall(true, Some("resolvectl revert failed")).unwrap_err();
    assert!(err.contains("resolvectl revert failed"), "{err}");
    assert!(err.contains("left behind"), "{err}");
    // A successful uninstall is fine whatever the install did.
    assert!(check_live_uninstall(true, None).is_ok());
    assert!(check_live_uninstall(false, None).is_ok());
}

#[test]
fn install_error_after_mutation_only_matches_verification_failures() {
    // Both verification-failure wordings from
    // `verify_resolver_registration` (dns.rs): the registration
    // commands already ran, so the resolver may be registered.
    assert!(install_error_after_mutation(
        "cannot verify the resolver registration: resolvectl: exit status 1"
    ));
    assert!(install_error_after_mutation(
        "resolvectl did not report the registration back (dns: \"Link 2 (herd-dns):\", domain: \"\"); inspect it with `resolvectl dns herd-dns`"
    ));
    // A failure at the `resolvectl domain` step also means the
    // `resolvectl dns` step already ran and mutated the link.
    assert!(install_error_after_mutation(
        "resolvectl domain herd-dns ~test failed: exit status 1. Registration needs privilege: run as root, or run `sudo resolvectl domain herd-dns ~test` yourself"
    ));
    // A failure at the `resolvectl dns` step itself is still
    // pre-mutation: nothing was registered yet. The dns-step
    // error names the dns command (in its failure text and in
    // the combined recovery command), which is what keeps it
    // out of the domain-step match.
    assert!(!install_error_after_mutation(
        "resolvectl dns herd-dns 127.0.0.1 failed: exit status 1. Registration needs privilege: run as root, or run `sudo resolvectl dns herd-dns 127.0.0.1 && sudo resolvectl domain herd-dns ~test` yourself"
    ));
    // Every earlier failure happens before any registration.
    assert!(!install_error_after_mutation("systemd-resolved (resolvectl) was not found"));
    assert!(!install_error_after_mutation("`ip` (iproute2) was not found on this machine"));
    assert!(!install_error_after_mutation(
        "cannot create /etc/resolver: Permission denied. Registration needs privilege"
    ));
    assert!(!install_error_after_mutation(
        "Registration needs an elevated PowerShell: run PowerShell as Administrator"
    ));
    assert!(!install_error_after_mutation("something else went wrong"));
}

#[test]
fn install_failed_at_domain_step_still_requires_uninstall() {
    // A failure at the domain step means the dns step already
    // mutated the host resolver, so an uninstall error after it
    // must fail the test instead of being accepted as "nothing
    // was ever registered".
    let mutated = live_install_mutated(
        false,
        Some(
            "resolvectl domain herd-dns ~test failed: exit status 1. Registration needs privilege: run as root, or run `sudo resolvectl domain herd-dns ~test` yourself",
        ),
    );
    assert!(mutated, "a domain-step failure means the dns step already ran");
    let err = check_live_uninstall(mutated, Some("resolvectl revert failed")).unwrap_err();
    assert!(err.contains("left behind"), "{err}");
    // The same uninstall error after a dns-step failure is
    // still fine: nothing was registered yet.
    let mutated = live_install_mutated(
        false,
        Some(
            "resolvectl dns herd-dns 127.0.0.1 failed: exit status 1. Registration needs privilege: run as root, or run `sudo resolvectl dns herd-dns 127.0.0.1 && sudo resolvectl domain herd-dns ~test` yourself",
        ),
    );
    assert!(!mutated);
    assert!(check_live_uninstall(mutated, Some("resolvectl was not found")).is_ok());
}

#[test]
fn install_failed_after_mutation_still_requires_uninstall() {
    // R2A-24: an install that failed at verification still
    // mutated the host resolver, so an uninstall error after it
    // must fail the test instead of being accepted as "nothing
    // was ever registered".
    let mutated = live_install_mutated(
        false,
        Some("resolvectl did not report the registration back (dns: \"\", domain: \"\")"),
    );
    assert!(mutated, "a verification failure means the registration commands already ran");
    let err = check_live_uninstall(mutated, Some("resolvectl revert failed")).unwrap_err();
    assert!(err.contains("left behind"), "{err}");
    // The same uninstall error after a pre-mutation install
    // failure is still fine.
    let mutated = live_install_mutated(false, Some("systemd-resolved (resolvectl) was not found"));
    assert!(!mutated);
    assert!(check_live_uninstall(mutated, Some("resolvectl was not found")).is_ok());
    // A successful install always counts as mutated.
    assert!(live_install_mutated(true, None));
}
