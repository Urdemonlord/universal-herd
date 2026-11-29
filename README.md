# Universal Herd

**One environment. Infinite extensions.**

Universal Herd is an open, cross-platform local development environment. Its long-term architecture is built around a Rust core, a standalone daemon, a CLI, a Tauri desktop application, and an open plugin ecosystem.

> v0.1 is the project foundation. It includes a JSON-RPC daemon, a CLI client, basic project discovery, and an initial Svelte desktop shell. Runtime installation, service orchestration, domain management, and third-party plugins are planned but are not implemented yet.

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

- The desktop shell is currently a visual foundation and is not yet connected to the daemon.
- The daemon currently supports `system.status` and `projects.scan`.
- Project discovery is manifest-based and intentionally shallow by default.
- Runtime installation and service lifecycle operations are not implemented.
- The plugin manager, SDK, sandbox, and marketplace are architectural targets, not v0.1 features.
- Windows and macOS compilation must be verified in native CI runners; this environment does not include the Rust toolchain.

## License

MIT. See [LICENSE](LICENSE).
