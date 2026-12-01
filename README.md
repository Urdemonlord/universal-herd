# Universal Herd

<p align="center">
  <img src="assets/logo/herd-logo.svg#gh-light-mode-only" alt="Universal Herd logo" width="128" />
  <img src="assets/logo/herd-logo-cream.svg#gh-dark-mode-only" alt="Universal Herd logo" width="128" />
</p>

**One environment. Infinite extensions.**

Universal Herd is an open, cross-platform local development environment. Its long-term architecture is built around a Rust core, a standalone daemon, a CLI, a Tauri desktop application, and an open plugin ecosystem.

> v0.1.0 is released (1 Dec 2026, see [CHANGELOG.md](CHANGELOG.md)). It includes a JSON-RPC daemon (protocol 1.6), a CLI client, project discovery with parking and linking, per-project runtime install (Rust via rustup) and pinning, service management, embedded DNS and an HTTP proxy for `.test` domains, local HTTPS with CA trust, and a Tauri desktop shell connected to the daemon. Third-party plugins are planned but are not implemented yet.

## Install

Download the latest release from the [releases page](https://github.com/Urdemonlord/universal-herd/releases). v0.1.0 ships Windows installers (MSI and NSIS) and a standalone `herd.exe` CLI.

> The Windows installers are unsigned, so Windows SmartScreen shows a warning on first install.

Linux and macOS users build from source for now; no installers are produced for them yet. See [Run the CLI](#run-the-cli) and [Run the desktop shell](#run-the-desktop-shell).

## Workspace

```text
crates/
  herd-protocol/  Shared JSON-RPC request and response types
  herd-core/      Platform-independent project discovery
  herd-daemon/    Local daemon and authenticated loopback API
apps/
  cli/            `herd` command-line application
  desktop/        Tauri 2 + Svelte 5 desktop shell
```

## Requirements

- Rust stable (edition 2024)
- Node.js 22+
- npm
- Tauri 2 platform prerequisites for your operating system

See the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) before building the desktop app.

## Run the CLI

```bash
cargo run -p herd -- --help
cargo run -p herd -- daemon
```

In another terminal:

```bash
cargo run -p herd -- status
cargo run -p herd -- projects scan . --depth 3
```

The daemon binds to `127.0.0.1:47831`. A random token is created in the operating system's application config directory. On Unix, the token file is created with mode `0600`. Do not expose this endpoint beyond loopback.

## Run the desktop shell

```bash
cd apps/desktop/ui
npm install
npm run dev
```

For a full Tauri build, stage the daemon binary as a sidecar first:
`externalBin` requires `binaries/herd-<target-triple>` to exist, and
the Tauri build fails without it. Build the CLI, copy it into
`apps/desktop/src-tauri/binaries/` (gitignored), then run the Tauri
CLI from `apps/desktop/src-tauri`:

```bash
cargo build --release --bin herd
mkdir -p apps/desktop/src-tauri/binaries
cp target/release/herd "apps/desktop/src-tauri/binaries/herd-$(rustc --print host-tuple)"
```

On Windows the sidecar needs the `.exe` suffix (PowerShell):

```powershell
cargo build --release --bin herd
New-Item -ItemType Directory -Force apps/desktop/src-tauri/binaries | Out-Null
Copy-Item target/release/herd.exe "apps/desktop/src-tauri/binaries/herd-$(rustc --print host-tuple).exe"
```

## Current limitations

- The plugin manager, SDK, sandbox, and marketplace are architectural targets, not v0.1 features.
- Project discovery is manifest-based and intentionally shallow by default.
- macOS trust uninstall hangs when run headless: `security remove-trusted-cert -d` times out after 30s and the CA stays trusted. Live verification treats cleanup as best-effort.
- The networkd second-install and managed-revert paths are proven from the systemd source and shim-tested only, never reproduced live.
- Windows and macOS builds are verified in native CI runners (check matrix plus the Windows build workflow); see the workflow runs for the current status.

## License

MIT. See [LICENSE](LICENSE).
