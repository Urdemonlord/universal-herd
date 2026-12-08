# Roadmap

Items marked **Diputuskan** come from Arya's recorded decisions. Items marked
**Usulan** are my proposal, not decided. Nothing here is a promise;
versions move when the work is actually done and verified.

The four Laravel Herd parity items (park folder, runtime provisioning,
managed databases, dump viewer) came from a 1 Dec 2026 gap analysis
against Laravel Herd, not from the original G-feature plan.

## Where v0.1.0 stands

v0.1.0 (1 Dec 2026) is the foundation: daemon, CLI,
embedded DNS, proxy, TLS with CA trust, and a desktop shell that talks
to the daemon. Windows-only installers, unsigned. Known gaps are listed
in CHANGELOG.md under Known issues.

**Diputuskan:** the Windows CI MSI is the install path for Arya's own
laptop. The project stays open source (MIT) and follows Pakem
(Context7 first, XP, DDD, Clean Code, KISS).

## v0.2.0 (usulan: make it actually usable on a real machine)

- Fix or formally work around the macOS trust uninstall headless hang.
  **Usulan**, open bug, no design decided.
- Live-verify the networkd second-install and managed-revert paths
  (F5/F6). **Usulan**, needs a live-verify variant or a real Linux
  machine with networkd.
- Install the Windows MSI on a real laptop and click through the
  desktop, including the create-service form. **Usulan**, never done.
- Refresh README.md. Done in PR #24 (merged 1 Dec 2026).
- Decide the `resolver_registered` false positive (reports "yes" while
  `system_resolves` is "no"). **Usulan**, needs Arya's call.
- Park folder auto-serve: projects at or directly inside a parked folder are served
  automatically as folder-name.test (Laravel Herd ~/Herd behavior).
  **Usulan**, implemented: a project at or directly inside a parked folder
  now serves as folder-name.test with no explicit link, DNS and the proxy
  both answer its auto-domain, and linking the project replaces its
  auto-domain with the linked domain; nested projects still get no
  auto-domain and stay link-only.

## v0.3.0 (usulan: close the daily-use gaps)

- Logs UI (G5). **Usulan**, partially implemented: the Services frame shows
  the tail of the selected service's log (100 lines, Refresh
  button); daemon logs are not shown yet.
- SQLite persistence. **Usulan**, implemented: daemon state lives
  in `<config>/state.db` (SQLite, rusqlite bundled, one table per
  entity); a config dir holding only `state.json` migrates once on
  first load and keeps the JSON as a backup.
- Linux and macOS installers from CI. **Usulan**, implemented:
  `.github/workflows/linux-macos.yml` builds `.deb` + `.AppImage`
  on `ubuntu-latest` and `.dmg` + `.app` on `macos-15` (PR #31),
  uploaded as CI artifacts; the release workflow below rebuilds
  the same installers in its own run and attaches them to draft
  GitHub releases. Installers are unsigned, like
  the Windows ones; signing is a separate item.
- Release automation: tag pushes a draft GitHub release with CI
  artifacts attached. **Usulan**, implemented:
  `.github/workflows/release.yml` builds the Windows, Linux, and
  macOS installers plus the herd CLI in one run and creates a draft
  GitHub release with all of them attached on a `v*` tag push (manual
  dispatch with a tag input is also supported but not yet run live,
  PR #32). No release has been
  cut with it yet; the first real tag push is the live test.
- Code-sign the Windows installers to remove the SmartScreen warning.
  **Usulan**, needs a certificate, never discussed with Arya.
- Runtime provisioning: install + per-site switch for PHP/Node/etc.
  (Laravel Herd parity: Herd bundles PHP 7.4-8.5, per-site pin via
  isolate). **Usulan**, implemented (PR-A + PR-B + PR-C):
  `runtimes install`/`uninstall`/`list` for Node (all OS) and PHP
  (Windows zip, macOS/Linux via the OS package manager), schema 1
  to 2, protocol 1.7 (PR-A), 1.8 with `runtimes use`/`which`
  (PR-B), and 1.9 with per-site serve and `herd php`/`composer`
  (PR-C; live PHP execution proven on Linux only, Windows/macOS
  and framework routing not live-tested). Still open: runtime
  pin UI.
- Managed database services: download + manage MySQL, PostgreSQL, Redis
  as named services (Herd Pro parity). **Usulan**, implemented in
  part (v1: PostgreSQL 17 + MySQL 8.0, one instance each, protocol
  1.10, schema 3; v2: Redis (binary detected, not installed;
  the daemon starts/stops `redis-server` and backs up its data
  (`dump.rdb`) but never downloads it) plus `db.wire_env`
  (`.env` wiring per Laravel site), protocol 1.12, schema
  stays 3): `db.*` methods and `herd db ...`; multi-instance
  stays open.

## v0.4.0 (usulan: the remaining G-features)

- Share (G7). **Implemented** in this PR (protocol 1.14):
  Cloudflare Quick Tunnel with `share.*` RPC, `herd share ...` /
  `herd fetch-share-url` CLI, and a desktop Share tab (status,
  live shares + public URL, Start/Stop, `--allowed-mail`).
  Expose provider is a follow-up (provider interface ready).
- Dark theme. **Usulan**, never built.
- Runtime pin UI (pin is CLI-only today). **Usulan**, never built.
- Dump viewer for dump()/dd() output. **Implemented** in this PR (protocol 1.15):
  Rust dump server on 127.0.0.1:9912 with `dumps.*` RPC, `herd dumps ...`
  CLI, and a desktop Dumps tab (status, per-site capture toggle, entries
  table + detail text, search, Keep toggle, Clear, 2s polling).

## Later (usulan, no version attached)

- Containers and plugins UI, then the plugin ecosystem (SDK, sandbox,
  marketplace). Architectural targets from the README, not v0.1
  features.
- React 19 desktop rewrite. **Undecided**: recommended against, Arya
  never answered.
