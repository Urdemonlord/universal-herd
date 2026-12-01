# Changelog

All notable changes to Universal Herd. The format follows Keep a Changelog
in spirit: one section per release, grouped by area.

## [0.1.0] - 2026-12-01

First release. Everything below landed on main between 27 Nov and 1 Dec
2026, in PRs #1 to #22 (21 merged, PR #4 closed unmerged). No earlier
release or tag exists. Released 1 Dec 2026.

Protocol version at release: 1.6. Daemon JSON-RPC 2.0 over TCP
127.0.0.1:47831, token in the OS config directory (`daemon.token`, 0600
on Unix).

### Daemon and CLI

- G1 park/link and G4 services: project parking, linking, and service
  management over JSON-RPC (PR #1, protocol 1.1).
- G2 per-project runtime pin and G3 local HTTPS (PR #3, protocol 1.2).
- HTTP proxy with computed routes for `.test` domains (PR #8,
  protocol 1.3).
- Embedded DNS for `.test` domains (PR #9, protocol 1.4). The daemon
  answers on 127.0.0.1:53 with a TCP-only forwarder, 2s timeout,
  1 attempt; upstream failure returns SERVFAIL.
- TLS termination on port 443 and CA trust install (PR #13,
  protocol 1.6). `herd domains secure` plus `herd trust install` make
  `https://myapp.test/` verify against the system trust store.
- Linux DNS install: dummy link `herd-dns` plus resolvectl DNS/domain
  (PR #15, address `10.254.254.1/32`), then managed through a networkd
  unit `/run/systemd/network/10-herd-dns.network` so systemd-resolved
  assigns a DNS scope (PR #16).
- `run_command` now logs every invocation and failure to stderr
  (PR #17) and times out after 30s with process-group kill on Unix, so
  a hung child cannot hang the daemon (PR #18).
- CodeRabbit follow-up fixes across PRs #2, #4, #6, #12, and #21.

### Desktop (Tauri 2 + Svelte 5)

- Tauri shell connected to the Herd daemon, Fase A (PR #5).
- UI rebuilt to the FigCraft v2.9.1 design, Structured Neo-Brutalism
  plus Swiss (PR #7).
- DNS/TLS status shown in Domains, Services, Settings, and Overview
  (PR #19).
- Create-service form on the Services page: name, command, args, port,
  workdir, with client validation mirroring the daemon rules and the
  service catalog (postgres, mysql, redis, mailpit) (PR #22).
- CodeRabbit follow-up fixes (PR #20).

### CI and quality

- Windows build workflow: builds the herd CLI in release mode, stages
  it as the Tauri sidecar, builds the Tauri app, and uploads MSI,
  NSIS, and CLI artifacts (PR #10).
- Pakem v1.2 adopted: `pakem.yaml`, pakem-check in CI, PR template
  (PR #11).
- Manual live-verification workflow for DNS and TLS on real runners
  (PR #14). Runs 8 and 9 are all green on Ubuntu, Windows, and macOS.

### Verified live

Live-verify runs 8 (1 Dec ~02:04 WIB) and 9 (1 Dec ~15:55 WIB, run
46609221950) on main prove end to end on GitHub runners: `*.test`
resolves through the system resolver over UDP and TCP, `https://
myapp.test/` verifies without `--cacert`, and the dead-upstream split
check passes.

### Known issues

- macOS trust uninstall hangs headless: `security remove-trusted-cert
  -d` times out after 30s and the CA stays trusted. Live-verify
  Cleanup treats this as best-effort. No fix yet.
- The networkd second-install and managed-revert paths (F5/F6, PR #21)
  are source-proven and shim-tested only, never reproduced live.
- The desktop app was verified in the sandbox only (svelte-check, vite
  build, cargo test, clippy, fmt). The create-service form was never
  clicked in a real Tauri window, and the app was never installed on a
  real machine.
- `resolver_registered` can report "yes" while `system_resolves` is
  "no". Undecided, not folded into any PR.
- Windows-only installers in this release. Linux and macOS users must
  build from source; no CI job produces Linux or macOS binaries, and
  the sandbox cannot build the Tauri desktop binary either (missing
  gdk-3.0 and webkit2gtk, prerequisite install blocked by a libzstd1
  conflict with the sandbox image, verified 1 Dec ~19:08 WIB).
- The Windows installers are unsigned (no signing step in the build
  workflow, no signing keys in `tauri.conf.json`). Expect a SmartScreen
  warning on first install.
- README.md on main is stale: it still says the desktop shell is not
  connected to the daemon and the daemon only supports `system.status`
  and `projects.scan`. Both claims are outdated since PR #5 and PR #1.

### Not in this release

Logs UI (G5), mail (G6), share (G7), containers and plugins UI, dark
theme, SQLite persistence, runtime pin UI (CLI only).
