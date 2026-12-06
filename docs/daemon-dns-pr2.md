# Daemon DNS PR-2 (protocol 1.4 introduced the DNS methods;
current protocol is 1.12, see `system.status`)

Embedded DNS server for known `.test` domains, built into the
daemon on hickory-server 0.26.3. Listens on 127.0.0.1:53 (UDP and
TCP). Answers `.test` from the known domains (linked domains
plus the auto-domains of projects at or directly inside a
parked folder), forwards everything else to the system resolver. TLS termination is PR-3 (see
`docs/daemon-tls-pr3.md`); no proxy changes here (PR-1 already
serves HTTP on port 80).

## Answer model

Answers are computed from `state.json` every time they are needed
(on every DNS request); nothing DNS specific is stored. For one
name, in order:

1. A known `.test` name, or a subdomain of one, answers
   127.0.0.1, TTL 60, for A queries. Other query types on a
   known name answer NOERROR with no records (there is no IPv6
   address to give). A link or park made after the server started is
   answered at once; the handler reads the store per request and
   scans the parked folders. Linking a parked project replaces
   its auto-domain with the linked domain, so the auto-domain
   stops resolving.
2. A `.test` name that is not known answers NXDOMAIN.
3. Anything else is forwarded to the upstream resolver.

The forwarder talks TCP only, with a 2s timeout and 1 attempt.
The hickory defaults are 5s x 2 attempts, which the PR-0 spike
measured as a 10s SERVFAIL when the upstream is dead; 2s x 1
fails fast for a local forwarder. TCP forwarding measured a 1ms
median in the spike. The server itself still binds UDP 53 as
well as TCP 53, but DNS-over-UDP could not be tested in the
sandbox (see Limits). An upstream negative answer is preserved,
not flattened to SERVFAIL: NXDOMAIN and NOERROR-with-no-records
keep their response code, their authority records, and their SOA
record (emitted exactly once), and an explicit upstream refusal
(REFUSED, and the other response-code errors) keeps its code
too, so a client can tell "no such name" from "the upstream
is dead". Only a transport failure (timeout, refused connection)
becomes SERVFAIL.

## Methods

Protocol version is `1.12` (`system.status` reports it). The
`1.4` in the title is the protocol version that introduced
these DNS methods.

### `dns.start`

Params: `{"port": 5353, "upstream": "127.0.0.1",
"upstream_port": 53531}`, all optional. Defaults: port 53,
upstream is the first nameserver in `/etc/resolv.conf`
(Unix), upstream port 53. Discovery selects the first IPv4
nameserver only: a `resolv.conf` with only an IPv6 nameserver
(e.g. `::1`) yields no upstream, so pass `--upstream`
explicitly in that case (an explicit IPv6 upstream such as
`::1` is accepted). Listens on 127.0.0.1 only. Returns
`{"running": true, "port": 53, "started_at": <unix>,
"upstream": "198.19.0.1", "upstream_port": 53}`. Errors:

- `-32010` when the DNS server is already running.
- `-32010` when a socket cannot bind, naming the owning
  process when it can be detected on Linux (via `/proc/net/tcp`
  + `/proc/<pid>/fd`, shared with the proxy). An address-in-use
  failure always reports the phrase "Address already in use" on
  every OS (Windows reports a different text natively), the same
  normalization the proxy uses.
- `-32010` when no upstream can be determined and none was
  passed (no `/etc/resolv.conf` nameserver, e.g. Windows):
  the message says to pass `params.upstream` explicitly.
- `-32602` for an out-of-range port or an upstream that is not
  an IP address.

Validation order: the port, the explicit upstream, the upstream
port, and the already-running check all run before the system
upstream is resolved. That order matters on a machine with no
system resolver (Windows): a second start reports "already
running" and a bad upstream port reports -32602, instead of
both being masked by "cannot determine the system DNS
resolver".

`--port` and `--upstream-port` are test/dev escape hatches;
resolvers query port 53, so production use is port 53.

### `dns.stop`

Params: none. Cancels the server shutdown token (no new
accepts), waits up to 2s for queries already accepted to
finish (the drain deadline), then waits for
`block_until_done` to finish. A forwarded query still waiting
on a slow upstream when the deadline expires can still lose
its answer, because hickory drops its per-socket task set
when the accept loop exits. Returns `{"running": false, "port":
53}`. `-32602` when the DNS server is not running.

### `dns.status`

Params: none. Returns `{"running": true, "port": 53,
"started_at": <unix>, "upstream": "198.19.0.1",
"upstream_port": 53, "domains": 2}` or `{"running": false,
"port": null, "started_at": null, "upstream": null,
"upstream_port": null, "domains": 2}`. `domains` is the number
of known `.test` domains currently answered (linked domains
plus parked auto-domains), whether the server is
running or not. A server task that died on its own is reported
as not running, and `dns.start` may replace it without an
explicit stop first.

### `dns.install`

Params: none. Registers the OS resolver so `*.test` queries
reach this daemon. Linux: creates a dummy interface named
`herd-dns` (`ip link add herd-dns type dummy`, then `ip link
set herd-dns up`, then `ip addr add 10.254.254.1/32 dev herd-dns`)
and points it at the daemon (`resolvectl dns
herd-dns 127.0.0.1`, `resolvectl domain herd-dns ~test`). A
dummy interface is used because systemd-resolved refuses DNS
settings on the loopback interface: `resolvectl dns lo ...`
fails with "Link lo is loopback device", and no privilege
bypasses it. The address is there because resolved only
allocates a DNS scope to a link with an address whose scope is
better than link (resolved-link.c: `link_relevant` /
`link_address_relevant`): a bare dummy link has only a
link-local address and stays `Current Scopes: none`, so `*.test`
would not resolve through the system resolver. The address is
a private one with global scope, 10.254.254.1/32; the earlier
127.0.0.2/8 had scope host and was never counted (live-verify
dry-runs 5-6). 10.254.254.1 has no listener and the link
carries no traffic; the address only satisfies the scope gate.
networkd is not a prerequisite for that scope: an unmanaged link
with carrier and a global-scope address gets a DNS scope too
(`link_relevant` skips the managed check for unmanaged links).
networkd only keeps the address and the DNS/Domains settings
applied once it takes over the link, so they are not stripped.
The link is then handed to systemd-networkd with
a unit at `/run/systemd/network/10-herd-dns.network`
(`[Match] Name=herd-dns`, `[Network] DNS=127.0.0.1`,
`Domains=~test`, `Address=10.254.254.1/32`), followed by
`networkctl reload`: the unit must carry the address too,
because networkd removes addresses it did not configure when
it takes over the link. `/run` is ephemeral (gone on reboot),
so the unit never outlives the link. If networkd is not
running (no `networkctl`, or the reload fails), install still
succeeds and the detail says the registration is
resolvectl-only. The `ip` command must exist (`iproute2`);
without
it install fails -32010 with a clear message. macOS: writes
`/etc/resolver/test` (`nameserver 127.0.0.1` plus the ownership
marker `# managed by Herd`); a file without the marker is
treated as foreign, so install refuses to overwrite it and
uninstall never deletes it. The file is nudged to mDNSResponder
after writing; the suggested recovery command creates the
directory first (`sudo mkdir -p /etc/resolver`). Windows:
`Add-DnsClientNrptRule -Namespace ".test" -NameServers
"127.0.0.1" -DisplayName "Herd"` in an elevated PowerShell.
Returns `{"installed": true, "method": "resolvectl",
"detail": "..."}`. Errors:

- `-32010` when the OS mechanism is not available (no
  `resolvectl` on a system without systemd-resolved) or the
  command fails. Registration needs privilege, so as a normal
  user the error names the exact privileged command to run
  instead of pretending it worked.

`dns.install` only registers the resolver; it does not start
the DNS server (run `herd dns start` for that) and it does not
install any helper. There is no setuid/sudo helper in this PR;
that is still an open product decision (plan section 10).

### `dns.uninstall`

Params: none. Removes the registration: Linux removes the
networkd unit `/run/systemd/network/10-herd-dns.network` and
reloads networkd (best effort, so networkd releases the link),
then `resolvectl revert herd-dns` and `ip link del herd-dns`
(tolerated when the interface is already gone; deleting the
link drops its 10.254.254.1/32 address with it, so uninstall
removes nothing else; a link deleted by hand leaves the unit
behind, and the already-absent path drops that file too, with
no reload since there is no link to release). If revert is
refused because networkd still manages the link, uninstall
deletes the link instead, which drops the registration with
it. macOS removes
`/etc/resolver/test`, Windows removes the Herd NRPT rule.
Returns `{"installed": false, "method": "resolvectl",
"detail": "..."}`. Idempotent: a missing registration is not
an error on macOS (the file is simply absent). On macOS only a
missing file is a silent success; any other removal failure
(a root-owned file the daemon cannot remove) is reported as
-32010 with the privileged removal command, instead of
claiming success while macOS keeps using the registration.

### `system.doctor`

Params: none. Checks the three layers and reports each one.
Every probe reports what it actually found; anything that
cannot be detected is `unknown`, never a guessed yes.

```json
{"dns": {
   "daemon_running": true, "port": 53, "domains_answered": 2,
   "direct_answer": "ok",
   "direct_detail": "api.test resolves to 127.0.0.1 via the Herd DNS server",
   "resolver_registered": "no",
   "registration_detail": "resolvectl: herd-dns does not route ~test to 127.0.0.1; run `herd dns install`",
   "system_resolves": "no",
   "system_detail": "api.test does not resolve through the system resolver"
 },
 "proxy": {"running": false, "port": null, "tls_port": null},
 "ca": {"exists": false, "trusted": "no",
        "detail": "no Herd CA yet; run `herd domains secure <domain>` first"}}
```

- DNS, direct: the doctor builds a resolver pointed at the
  daemon's own DNS port and looks up the first known domain
  (sorted). `ok` / `fail` / `not_running` / `no_domain`.
- DNS, registration: Linux reads the live `resolvectl domain
  herd-dns` / `resolvectl dns herd-dns` settings; macOS reads
  `/etc/resolver/test`; Windows reports `unknown` (NRPT
  detection is not implemented yet).
- DNS, end to end: the first known domain is resolved through
  the system resolver (`getaddrinfo`). `yes` only when it
  returns 127.0.0.1.
- Proxy: `proxy.status` (running, port, `tls_port`: null when
  the proxy is stopped, the configured TLS port when it is
  running).
- CA: `exists` is whether `certs/ca.crt` exists. `trusted` on
  Linux checks whether the Debian/Ubuntu bundle
  `/etc/ssl/certs/ca-certificates.crt` contains the CA text;
  on macOS it asks the System keychain and compares the found
  certificate with the current CA (PEM body), so an older Herd
  CA in the keychain does not report the current one as
  trusted; a mismatch reports `no`, and only a CA file that
  cannot be read reports `unknown`. On Windows it checks the
  Local Machine Root store by subject (a stale Herd CA reports
  trusted; see `docs/daemon-tls-pr3.md`). Trust installation
  itself is PR-3 (see `docs/daemon-tls-pr3.md`).

## CLI

```sh
herd dns start [--port 5353] [--upstream 127.0.0.1] [--upstream-port 53531]
herd dns stop
herd dns status
herd dns install
herd dns uninstall
herd doctor
```

## Testing

- Unit tests in `crates/herd-daemon/src/dns.rs` (20 tests):
  local answers (exact, subdomain, child link beats parent),
  NXDOMAIN for unknown `.test` names, non-`.test` names not
  answered locally, case-insensitive and trailing-dot matching,
  suffix lookalikes, parked auto-domains answering the same way
  as linked ones, `resolv.conf` first-nameserver parsing,
  the forwarder timeout (2s) and attempts (1), upstream
  negative answers kept (NXDOMAIN/NOERROR with SOA and
  authorities, transport failure stays SERVFAIL), the Linux
  dummy-interface install/uninstall sequences against fake
  `ip`/`resolvectl` shims, macOS uninstall outcomes (removed,
  missing, other errors reported), and PEM identity matching
  for the macOS CA trust check.
- Integration test `crates/herd-daemon/tests/dns_pr2.rs`: a
  real daemon on a port 0 listener, a fake upstream DNS server
  (a second hickory server in the test) answering
  `example.com` with a fixed IP, and queries over TCP through
  a hickory client plus `dig +tcp` when the binary exists:
  local answers, subdomain, AAAA NOERROR with no records,
  NXDOMAIN, forwarding, a link made after start answered at
  once, start/stop/restart, the -32010 cases, bad params, the
  doctor report, and install/uninstall shape.
- Injected-bug RED proof: changing the local answer IP from
  127.0.0.1 to 127.0.0.2 fails 5 unit tests; restoring the
  hickory defaults (5s timeout, 2 attempts) fails the
  forwarder tuning test. Both reverted green.
- The live install/uninstall part of the integration test only
  runs with `HERD_TEST_LIVE_RESOLVER=1`. Without it the test
  never touches the host resolver: on a privileged machine the
  real `dns.install` would change resolver state without
  restoring it, so the live step is opt-in. The error-message
  contract for install is checked on every run by a unit test
  that accepts the Linux/macOS substrings ("resolvectl",
  "privilege") and the Windows one ("elevated"). Replacing the
  live step with an injected resolver backend is out of scope
  for this PR; the opt-in gate is the honest fix for now.
- Smoke test (manual, real daemon + CLI + dig, no resolver
  registration): link a project to `web.test` first (an
  unlinked `.test` name answers NXDOMAIN), then start the
  server and query it:

  ```sh
  herd projects link ~/web web.test
  herd dns start --port 15353
  dig @127.0.0.1 -p 15353 web.test A +tcp   # answers 127.0.0.1
  ```

  In the sandbox, curl to localhost must use `--noproxy`, or
  it talks to the sandbox egress proxy (MITM) instead.

### Test harness note: blocking calls starve the test runtime

`#[tokio::test]` defaults to a current-thread runtime: the
test future, the daemon serve task, and the DNS server task
all share one thread. The first version of the integration
test called `dig` with blocking `std::process::Command`, which
blocked that thread while dig waited for an answer the starved
server could not produce: dig timed out 3x5s and the test took
30s. The fix is `tokio::process::Command` (async) for the dig
calls. Any subprocess that talks to a server in the same test
must be spawned async, never with a blocking wait.

## Limits (by design, PR-2)

- DNS-over-UDP is bound but untested: the sandbox blocks UDP
  sendto for every binary except dig to the gateway, so no UDP
  packet ever reaches the loopback server. UDP must be verified
  on a real machine before PR-2 merges (spike section 3.4).
- Resolver registration per OS is implemented but not verified
  live: the sandbox has no `resolvectl` and no systemd-resolved,
  and there is no macOS or Windows here. `dns.install` on this
  machine fails -32010 with a clear message, as designed. The
  Linux dummy-interface registration (`herd-dns`) has never
  been tried on a real machine with systemd-resolved; it must
  be verified live before PR-2 merges.
- No setuid/sudo helper: install/uninstall run the OS command
  directly and fail clearly without privilege. The helper is an
  open product decision (plan section 10).
- CA trust install landed in PR-3 (see `docs/daemon-tls-pr3.md`);
  `system.doctor` only reports whether the CA is trusted, it
  never installs trust.
- Windows NRPT detection in the doctor reports `unknown`;
  the install/uninstall commands exist but are untested.
- The macOS 26 `/etc/resolver/` risk from the spike (a single
  bug report that the mechanism silently breaks for TLDs
  outside the IANA root zone, which includes `.test`) is still
  open and needs a live Mac test.
- Firefox uses its own NSS store and will not trust the Herd
  CA from the system store; that needs the enterprise-roots
  step documented in the spike (PR-3 scope, still open after
  PR-3).
- The desktop Tauri test client mock still returns protocol
  `"1.4"` (`apps/desktop/src-tauri/src/client.rs`); it is
  arbitrary test data for the passthrough test, not the real
  version (the client passes the version through, it does not
  enforce it). `tests/smoke_real_daemon.rs` asserts the real
  protocol (`"1.12"`). The workspace test suite does not run
  them (`apps/desktop/src-tauri` is excluded from the
  workspace).
