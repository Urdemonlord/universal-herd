# Daemon TLS PR-3 (protocol 1.5)

TLS termination for linked `.test` domains, built into the
daemon on rustls 0.23.46 + tokio-rustls 0.26.6 with the ring
provider only (no aws-lc: its `prefer-post-quantum` feature
implies `aws_lc_rs`, whose C build needs a macOS SDK / MSVC
toolchain the sandbox does not have; see "Verification" below).
Certificate creation stays with the OpenSSL CLI (`certs.rs`);
this PR only loads and serves what `domains.secure` already
created. Follows the proven spike code (`spike-pr0/src/tls.rs`,
SPIKE-REPORT.md section 4), with SNI selection added: the spike
served one certificate, the daemon serves one leaf per domain.

## Termination model

- `proxy.start` starts two listeners: HTTP on `port`
  (default 80) and TLS on `tls_port` (default 443). Both bind
  127.0.0.1 only. Both are bound before either task starts: if
  the TLS bind fails, the HTTP listener is dropped, never left
  running on its own.
- `tls_port: null` disables the TLS listener, so an
  unprivileged `proxy.start` on a custom HTTP port keeps
  working without a TLS listener.
- The TLS acceptor resolves the certificate from the SNI name
  on every handshake (`tls.rs`, `HerdCertResolver`): it reads
  `<certs>/<name>.crt` + `<certs>/<name>.key` from the daemon's
  certs dir. Reading per handshake (instead of caching) means a
  re-secured domain works without restarting the proxy, and a
  deleted leaf stops serving at once.
- A name with no leaf fails the handshake; it never falls back
  to another domain's certificate. A failed handshake is a
  client error (wrong SNI, plain HTTP on the TLS port): the
  connection is dropped and the listener keeps serving. It does
  not count toward the accept-error termination budget, so a
  port scan cannot kill the proxy.
- Routing after the handshake is by `Host`, exactly like HTTP:
  the same four branches (proxy / static / placeholder / 404)
  serve both listeners. Upstreams see `X-Forwarded-Proto:
  https` on TLS connections and `http` on plain ones.

## Trust install

- New RPC methods `trust.install` / `trust.uninstall`
  (`trust.rs`), and `herd trust install|uninstall` in the CLI.
  The CLI asks for explicit confirmation before calling the
  RPC (anything other than `y`/`yes` aborts); `--yes` skips the
  prompt. The daemon itself never prompts.
- Both are idempotent: installing an already-trusted CA (or
  removing one that was never installed) succeeds with a note.
- Like `dns.install`, there is no setuid/sudo helper: without
  privilege the command fails and the error names the exact
  privileged command to run instead of pretending it worked.

| OS | Install | Uninstall |
| --- | --- | --- |
| Linux (Debian/Ubuntu) | copy CA to `/usr/local/share/ca-certificates/herd-ca.crt`, `update-ca-certificates` | remove the file, `update-ca-certificates` |
| macOS | `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain` | `security remove-trusted-cert -d` (best effort) + `security delete-certificate -c` |
| Windows | PowerShell `.NET X509Store.Add` to LocalMachine Root (no `Cert:` drive: the drive stays missing in non-interactive sessions even after `Import-Module PKI`) | PowerShell `.NET X509Store.Remove` by subject `CN=Herd Local CA` |

- `system.doctor` already reported CA trust (`dns.rs`, moved
  to `trust.rs` with this PR); the Windows probe is new here
  (subject match in the Root store). It still matches by
  subject only, so a stale Herd CA reports trusted; a
  thumbprint compare needs the CA's SHA-1 and is not done yet.

## RPC and CLI

```sh
herd proxy start [--port 8080] [--tls-port 8443] [--no-tls]
herd proxy status        # now reports tls_port
herd proxy stop          # now reports tls_port
herd trust install [--yes]
herd trust uninstall [--yes]
```

- `proxy.start` params: `port` (default 80), `tls_port`
  (default 443, `null` disables TLS). Responses for
  `proxy.start` / `proxy.status` / `proxy.stop` carry
  `tls_port` (a port, or `null`).
- The desktop Domains page Secure button now calls
  `domains.secure` (it was disabled with a "use the CLI" hint);
  the "How local HTTPS works" panel points at
  `herd trust install` instead of trusting in the browser.

## Tests

- `crates/herd-daemon/tests/tls_pr3.rs`: HTTPS serves the
  same routes as HTTP, the upstream sees `https` over TLS and
  `http` over plain HTTP, unsecured and unlinked names fail the
  handshake, plain HTTP on the TLS port gets no HTTP response,
  a taken TLS port fails the whole start (the HTTP listener is
  not left running), `tls_port: null` disables TLS, bad
  `tls_port` values are -32602, and the trust no-CA /
  never-installed paths (safe without privilege).
- Live trust install/uninstall is opt-in
  (`HERD_TEST_LIVE_TRUST=1`, same pattern as
  `HERD_TEST_LIVE_RESOLVER=1`): with privilege it really
  installs the CA and `system.doctor` must report it trusted
  until uninstall removes it. Without privilege it fails
  -32010 before any mutation.

## Verification (this PR)

- `cargo test --workspace`: 100 passed, 0 failed (91 on main
  + 9 new: 7 unit tests in `tls.rs`/`trust.rs`, 2 integration
  tests in `tls_pr3.rs`).
- Live trust cycle proven on Linux as root in the sandbox
  (`HERD_TEST_LIVE_TRUST=1`): install, doctor `trusted: yes`,
  uninstall, doctor `trusted: no`, store verified clean after.
- Live CLI run against a real daemon binary: `herd proxy
  start --port 18080 --tls-port 18443`, curl HTTP and HTTPS
  (verified against the Herd CA) both serve the static site,
  `herd trust install --yes` / `uninstall --yes` round-trip.
- `cargo clippy --workspace --all-targets`: clean on host.
  Cross-target clippy from the sandbox is BLOCKED by ring's C
  build (Windows needs MSVC `lib.exe`, macOS needs an Apple
  toolchain/SDK); the tree was pure Rust before this PR, so
  this is new. The GitHub CI jobs run on real Windows/macOS
  runners where those toolchains exist; they are the
  verification for those targets.
- Desktop crate: `cargo test` 4 passed, `cargo clippy
  --all-targets` clean, `cargo fmt --check` clean,
  `svelte-check` 0 errors.

## Not verified / open

- Trust install/uninstall and the TLS handshake on a real
  macOS / Windows machine (code is compile-gated only; the
  macOS keychain and Windows Root store paths are untested
  live). The live trust test is the vehicle, run it with
  privilege on each OS.
- A real browser opening `https://name.test` after
  `herd trust install` (curl + rustls client only so far).
- Firefox uses its own NSS store and will not trust the Herd
  CA from the system store; that needs the enterprise-roots
  step from the spike, still open.
- Protocol 1.5 also carries the Task 1 `system.shutdown`
  method on its own branch (`fix/pr10-coderabbit-followup`);
  whichever merges second needs a re-bump to 1.6.
