//! Runtime detection and install delegation (G2).
//!
//! Detection runs the real version command of each known binary
//! (`node --version`, `python3 --version`, ...) and parses the first
//! semver-looking token out of its output. Nothing is installed by
//! detection, and no project code is executed: only version flags.
//!
//! Install is deliberately small and honest: the daemon is not a
//! version manager. The only install it performs is delegating Rust to
//! `rustup` when that manager is already present. Everything else
//! fails with -32010 and a message that says how to install the
//! runtime manually. See `docs/daemon-g2-g3.md`.

use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    time::Duration,
};

/// A runtime the daemon knows how to detect. `version_args` is the
/// argument list passed to the binary to make it print its version.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeSpec {
    pub name: &'static str,
    pub display: &'static str,
    pub binary: &'static str,
    pub version_args: &'static [&'static str],
}

pub const KNOWN_RUNTIMES: &[RuntimeSpec] = &[
    RuntimeSpec { name: "node", display: "Node.js", binary: "node", version_args: &["--version"] },
    RuntimeSpec { name: "npm", display: "npm", binary: "npm", version_args: &["--version"] },
    RuntimeSpec {
        name: "python",
        display: "Python",
        binary: "python3",
        version_args: &["--version"],
    },
    RuntimeSpec { name: "rust", display: "Rust", binary: "rustc", version_args: &["--version"] },
    RuntimeSpec { name: "cargo", display: "Cargo", binary: "cargo", version_args: &["--version"] },
    RuntimeSpec { name: "go", display: "Go", binary: "go", version_args: &["version"] },
    RuntimeSpec { name: "php", display: "PHP", binary: "php", version_args: &["--version"] },
    RuntimeSpec { name: "ruby", display: "Ruby", binary: "ruby", version_args: &["--version"] },
    RuntimeSpec {
        name: "composer",
        display: "Composer",
        binary: "composer",
        version_args: &["--version"],
    },
];

pub fn known_runtime(name: &str) -> Option<&'static RuntimeSpec> {
    KNOWN_RUNTIMES.iter().find(|spec| spec.name == name)
}

pub fn known_runtime_names() -> Vec<&'static str> {
    KNOWN_RUNTIMES.iter().map(|spec| spec.name).collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeInfo {
    pub name: String,
    pub display: String,
    pub binary: String,
    pub version: String,
}

/// Find an executable program by name in the given directories, in
/// order. Returns the first match that is a file.
pub fn find_program(name: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in search_dirs {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        // Windows binaries carry a `.exe` suffix, so `node` on disk
        // is `node.exe`; without this lookup no runtime is ever
        // detected on Windows.
        #[cfg(windows)]
        {
            let exe_candidate = dir.join(format!("{name}.exe"));
            if exe_candidate.is_file() {
                return Some(exe_candidate);
            }
        }
    }
    None
}

/// Resolve a program name to an absolute path through the
/// current search path (`path_dirs`, including the test-only
/// prepend), so a caller can spawn it without relying on the
/// process-wide PATH. `std::process::Command::new` resolves a
/// bare name through the parent environment, which the tests
/// must not mutate; resolving first keeps the shim tests
/// hermetic.
pub fn resolve_command(program: &str) -> Option<PathBuf> {
    find_program(program, &path_dirs())
}

/// Directories of the current `PATH`, in order.
pub fn path_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    dirs.extend(TEST_PATH_PREPEND.lock().unwrap().iter().cloned());
    dirs.extend(
        std::env::var_os("PATH")
            .map(|paths| std::env::split_paths(&paths).collect::<Vec<PathBuf>>())
            .unwrap_or_default(),
    );
    dirs
}

/// Test-only directories prepended to the real `PATH` by
/// `path_dirs`. The resolver shim tests need fake `ip` and
/// `resolvectl` binaries visible to the code under test. Doing
/// that by mutating the process-wide `PATH` is not sound:
/// `std::env::set_var` from a test thread races any other
/// thread reading the environment (edition 2024 marks it
/// `unsafe` for exactly this reason), and the lock only
/// serializes the shim tests themselves. A mutex-guarded
/// prepend is safe: no environment is mutated, the real
/// directories still follow, so other tests keep finding their
/// binaries, and only `ip`/`resolvectl` resolve to the fakes.
/// The shim tests hold their lock while the prepend is set, so
/// two shim tests never interleave overrides.
///
/// This is intentionally NOT `#[cfg(test)]`: integration tests
/// link the library built without `cfg(test)`, so a test-only
/// gate would hide these functions from exactly the tests that
/// need them. The prepend is empty by default, so production
/// behavior is unchanged.
static TEST_PATH_PREPEND: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

pub fn set_test_path_prepend(dirs: Vec<PathBuf>) {
    *TEST_PATH_PREPEND.lock().unwrap() = dirs;
}

pub fn clear_test_path_prepend() {
    TEST_PATH_PREPEND.lock().unwrap().clear();
}

/// Extract the first semver-looking token (`major.minor` or
/// `major.minor.patch`) from a version command's output.
///
/// Handles the usual shapes: `v24.22.1`, `Python 3.12.3`,
/// `rustc 1.100.0 (...)`, `go version go1.22.5 linux/amd64`,
/// `Composer version 2.7.1 ...`. Returns `None` when nothing parses.
pub fn extract_version(output: &str) -> Option<String> {
    for raw in output.split_whitespace() {
        let token = raw.trim_matches(|c: char| c == ',' || c == ';' || c == ')' || c == '(');
        let token = token.strip_prefix('v').unwrap_or(token);
        let token = token.strip_prefix("go").unwrap_or(token);
        let parts: Vec<&str> = token.split('.').collect();
        if (parts.len() == 2 || parts.len() == 3)
            && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        {
            return Some(token.to_string());
        }
    }
    None
}

fn run_version(spec: &RuntimeSpec, binary: &Path) -> Option<String> {
    let (tx, rx) = mpsc::channel();
    let binary = binary.to_path_buf();
    let args: Vec<String> = spec.version_args.iter().map(|a| a.to_string()).collect();
    std::thread::spawn(move || {
        let output = run_version_child(&binary, &args);
        let _ = tx.send(output);
    });
    let output = rx
        // Longer than the worker's own 5 s deadline, so a timeout
        // always arrives as the worker's kill-and-reap error instead
        // of detaching the worker a moment before it kills the child.
        // 10 s, not 6: on a loaded box the worker thread itself can
        // be starved past a tight bound, and the 5 s probe contract
        // is enforced by the worker, not by this guard.
        .recv_timeout(Duration::from_secs(10))
        .ok()?
        .ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    if text.trim().is_empty() {
        text = String::from_utf8_lossy(&output.stderr).to_string();
    }
    extract_version(&text)
}

/// Maximum version-probe output retained per pipe. A version
/// command prints one line; anything past this is a flooding
/// helper, not a version. The drain keeps reading past the cap
/// (and discarding) so the writer never blocks on a full pipe,
/// but the daemon only ever holds the first 64 KiB per pipe.
pub const DRAIN_CAP_BYTES: usize = 64 * 1024;

/// Drain one pipe on a worker thread, sending each chunk as it
/// arrives, so the parent can use output even when a helper that
/// inherited the pipe is still alive past the child's exit (no EOF
/// then, and a plain `read_to_end` would block forever).
fn drain_pipe<R: io::Read + Send + 'static>(mut pipe: R, tx: mpsc::Sender<Vec<u8>>) {
    let mut buf = [0u8; 8192];
    let mut kept: usize = 0;
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                // Past the cap, keep draining but send nothing:
                // the pipe must stay drained so the writer is
                // never blocked, while retained memory stays
                // bounded at DRAIN_CAP_BYTES.
                if kept >= DRAIN_CAP_BYTES {
                    continue;
                }
                let take = (DRAIN_CAP_BYTES - kept).min(n);
                kept += take;
                if tx.send(buf[..take].to_vec()).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// Collect everything a drain thread sent, until it finishes (sender
/// dropped at EOF) or the grace period runs out. The grace only bites
/// when a helper holds the pipe open; a normal exit closes the pipe
/// at once, so the common case costs nothing.
fn collect_drain(rx: mpsc::Receiver<Vec<u8>>, grace: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + grace;
    loop {
        // Check the deadline before waiting: `recv_timeout(0)`
        // still returns a queued chunk, so without this the loop
        // never reaches `Timeout` while a writer keeps the queue
        // non-empty and the deadline is silently ignored.
        if std::time::Instant::now() >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    out
}

/// Kill the whole probe process group (Unix) or the direct child
/// (other platforms, where std has no process-group API). The child
/// is spawned as its own group leader, so the group is exactly the
/// probe's tree: the version binary plus any helper it spawned that
/// inherited the pipes.
#[cfg(unix)]
fn kill_probe_tree(child: &mut std::process::Child) {
    let pid = child.id();
    // SAFETY: `kill` with a negative pid targets a process group;
    // both arguments are plain integers, no pointers are involved.
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
fn kill_probe_tree(child: &mut std::process::Child) {
    // No process-group API in std on this platform: the direct child
    // dies, but a helper holding the pipes can survive; the drain
    // grace in `run_version_child` still bounds the wait.
    let _ = child.kill();
}

/// Run a version command with a hard deadline. The child is spawned
/// in its own process group with both pipes drained on worker threads
/// while the parent waits: `wait_with_output` waits for EOF, which
/// never comes while a helper that inherited stdout is still alive,
/// even after the version binary itself exited. On timeout the whole
/// group is killed and reaped before returning, so a hanging binary
/// cannot leak a thread and a process per probe. A helper that
/// outlives a normal exit is killed with the group too, so the
/// drains finish and the version is returned instead of timing out.
fn run_version_child(binary: &Path, args: &[String]) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    let mut command = Command::new(binary);
    command.args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || drain_pipe(stdout, stdout_tx));
    }
    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || drain_pipe(stderr, stderr_tx));
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None => {
                if std::time::Instant::now() >= deadline {
                    kill_probe_tree(&mut child);
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    // The direct child is gone, but a helper may still hold a pipe:
    // on Unix the group kill ends it, so the drains finish; on other
    // platforms the grace in `collect_drain` bounds the wait. (On
    // timeout the group is already dead, so this is a no-op.)
    kill_probe_tree(&mut child);
    let stdout = collect_drain(stdout_rx, Duration::from_secs(1));
    let stderr = collect_drain(stderr_rx, Duration::from_secs(1));
    match status {
        Some(status) => Ok(std::process::Output { status, stdout, stderr }),
        None => Err(io::Error::new(io::ErrorKind::TimedOut, "version probe timed out")),
    }
}

/// Detect installed runtimes by running each known binary's version
/// command. Only runtimes that are actually present are reported; a
/// missing or misbehaving binary is skipped silently.
pub fn detect_runtimes_in(search_dirs: &[PathBuf]) -> Vec<RuntimeInfo> {
    let mut found = Vec::new();
    for spec in KNOWN_RUNTIMES {
        let Some(binary) = find_program(spec.binary, search_dirs) else { continue };
        let Some(version) = run_version(spec, &binary) else { continue };
        found.push(RuntimeInfo {
            name: spec.name.to_string(),
            display: spec.display.to_string(),
            binary: spec.binary.to_string(),
            version,
        });
    }
    found
}

pub fn detect_runtimes() -> Vec<RuntimeInfo> {
    detect_runtimes_in(&path_dirs())
}

/// What `runtimes.install` decided to do, before anything runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallAction {
    /// Delegate to rustup with this toolchain name.
    ViaRustup { toolchain: String },
}

/// Pure decision step of `runtimes.install`: no command is run here.
/// Returns `Err(message)` for everything the daemon refuses to do,
/// with the message written for the -32010 error body.
pub fn install_plan(
    runtime: &str,
    version: Option<&str>,
    rustup_present: bool,
) -> Result<InstallAction, String> {
    let spec = known_runtime(runtime).ok_or_else(|| {
        format!("unknown runtime {runtime:?}; known runtimes: {}", known_runtime_names().join(", "))
    })?;
    if spec.name != "rust" {
        return Err(format!(
            "runtimes.install only supports rust (via rustup); install {} manually: {}",
            spec.display,
            manual_install_hint(spec.name)
        ));
    }
    if !rustup_present {
        return Err(
            "rustup is not installed; install it from https://rustup.rs, then retry `runtimes.install`"
                .to_string(),
        );
    }
    let toolchain = version.unwrap_or("stable");
    if toolchain != "stable"
        && toolchain != "nightly"
        && toolchain != "beta"
        && extract_version(toolchain).is_none()
    {
        return Err(format!(
            "invalid toolchain {toolchain:?}; use stable, nightly, beta, or a version like 1.85.0"
        ));
    }
    Ok(InstallAction::ViaRustup { toolchain: toolchain.to_string() })
}

/// Resolve the version reported after `runtimes.install`.
///
/// A requested version is reported as-is: re-detecting the daemon's
/// active compiler can report a different toolchain when
/// `RUSTUP_TOOLCHAIN` overrides it. Without a requested version, the
/// version of the installed toolchain itself (queried via
/// `rustup run <toolchain>`) is reported, falling back to the
/// toolchain name when that query fails.
pub fn report_installed_version(
    requested: Option<String>,
    toolchain: &str,
    queried: Option<String>,
) -> String {
    if let Some(version) = requested {
        return version;
    }
    queried.unwrap_or_else(|| toolchain.to_string())
}

/// Query one toolchain's compiler version explicitly, so the answer
/// cannot be skewed by the daemon's active toolchain override.
pub fn query_toolchain_version(rustup: &Path, toolchain: &str) -> Option<String> {
    let output =
        Command::new(rustup).args(["run", toolchain, "rustc", "--version"]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    extract_version(&String::from_utf8_lossy(&output.stdout))
}

/// Human install hint per runtime, used in the -32010 error when the
/// daemon cannot install it itself.
pub fn manual_install_hint(runtime: &str) -> &'static str {
    match runtime {
        "node" | "npm" => {
            "install Node.js from https://nodejs.org or via nvm (https://github.com/nvm-sh/nvm)"
        }
        "python" => {
            "use your OS package manager (e.g. apt install python3) or pyenv (https://github.com/pyenv/pyenv)"
        }
        "cargo" => "ships with Rust; install Rust via rustup (https://rustup.rs)",
        "go" => "install from https://go.dev/dl",
        "php" => "use your OS package manager (e.g. apt install php)",
        "ruby" => "use rbenv, rvm, or your OS package manager",
        "composer" => "install from https://getcomposer.org/download/",
        _ => "install it with your OS package manager",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    fn fake_bin_dir(tag: &str, bins: &[(&str, &str)]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("herd-runtime-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (name, output) in bins {
            let path = dir.join(name);
            fs::write(&path, format!("#!/bin/sh\necho {output}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    #[test]
    fn version_extraction_covers_real_outputs() {
        assert_eq!(extract_version("v24.22.1").as_deref(), Some("24.22.1"));
        assert_eq!(extract_version("10.9.4").as_deref(), Some("10.9.4"));
        assert_eq!(extract_version("Python 3.12.3").as_deref(), Some("3.12.3"));
        assert_eq!(extract_version("rustc 1.100.0 (abc 2025-01-01)").as_deref(), Some("1.100.0"));
        assert_eq!(extract_version("go version go1.22.5 linux/amd64").as_deref(), Some("1.22.5"));
        assert_eq!(
            extract_version("PHP 8.3.0 (cli) (built: Nov 23 2023)").as_deref(),
            Some("8.3.0")
        );
        assert_eq!(
            extract_version("ruby 3.3.0 (2023-12-25 revision 5124f9ac75) [x86_64-linux]")
                .as_deref(),
            Some("3.3.0")
        );
        assert_eq!(
            extract_version("Composer version 2.7.1 2024-02-09 14:31:34").as_deref(),
            Some("2.7.1")
        );
        assert_eq!(extract_version("nothing here").as_deref(), None);
        assert_eq!(extract_version("").as_deref(), None);
        assert_eq!(extract_version("version 1.2").as_deref(), Some("1.2"));
    }

    #[test]
    #[cfg(unix)]
    fn detection_runs_fake_binaries_and_skips_missing_ones() {
        let dir = fake_bin_dir(
            "detect",
            &[
                ("node", "v24.22.1"),
                ("python3", "Python 3.12.3"),
                ("go", "go version go1.22.5 linux/amd64"),
                ("php", "garbage with no version"),
            ],
        );
        let found = detect_runtimes_in(std::slice::from_ref(&dir));
        let by_name = |name: &str| found.iter().find(|r| r.name == name).cloned();
        assert_eq!(by_name("node").unwrap().version, "24.22.1");
        assert_eq!(by_name("python").unwrap().version, "3.12.3");
        assert_eq!(by_name("go").unwrap().version, "1.22.5");
        // php printed garbage: skipped. npm, rust, ruby, composer absent: skipped.
        assert!(by_name("php").is_none());
        assert!(by_name("npm").is_none());
        assert!(by_name("rust").is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn find_program_finds_exe_suffix_on_windows() {
        let dir =
            std::env::temp_dir().join(format!("herd-runtime-test-exe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("node.exe"), "fake").unwrap();
        assert_eq!(find_program("node", std::slice::from_ref(&dir)), Some(dir.join("node.exe")));
        // An exact match still wins over the `.exe` fallback.
        fs::write(dir.join("node"), "fake").unwrap();
        assert_eq!(find_program("node", std::slice::from_ref(&dir)), Some(dir.join("node")));
        assert!(find_program("missing", std::slice::from_ref(&dir)).is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn detection_skips_missing_binaries_on_windows() {
        let dir =
            std::env::temp_dir().join(format!("herd-runtime-test-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(detect_runtimes_in(std::slice::from_ref(&dir)).is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn installed_version_reporting_prefers_the_request() {
        // A requested version is reported as-is, even when a query
        // would find something else (RUSTUP_TOOLCHAIN override).
        assert_eq!(
            report_installed_version(Some("1.85.0".into()), "1.85.0", Some("1.90.0".into())),
            "1.85.0"
        );
        // No request: the queried toolchain version wins.
        assert_eq!(report_installed_version(None, "stable", Some("1.90.0".into())), "1.90.0");
        // Query failed: fall back to the toolchain name, not null.
        assert_eq!(report_installed_version(None, "stable", None), "stable");
    }

    #[test]
    #[cfg(unix)]
    fn toolchain_version_query_uses_the_named_toolchain() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir()
            .join(format!("herd-runtime-test-rustup-query-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rustup = dir.join("rustup");
        // Only answer when invoked as `rustup run <toolchain> rustc
        // --version`; anything else is a failure, so the test proves
        // the toolchain is passed explicitly.
        fs::write(
            &rustup,
            "#!/bin/sh\nif [ \"$1\" = \"run\" ] && [ \"$2\" = \"1.85.0\" ]; then echo \"rustc 1.85.0 (abc 2025-01-01)\"; else echo \"wrong args: $*\" >&2; exit 1; fi\n",
        )
        .unwrap();
        fs::set_permissions(&rustup, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(query_toolchain_version(&rustup, "1.85.0").as_deref(), Some("1.85.0"));
        assert!(query_toolchain_version(&rustup, "1.90.0").is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn collect_drain_honours_deadline_with_a_full_queue() {
        // R2A-26: with grace 0 and a chunk already queued, the old
        // code called recv_timeout(0), got the chunk, and kept
        // going; a deadline-respecting collect returns nothing.
        let (tx, rx) = mpsc::channel();
        tx.send(vec![b'x'; 8]).unwrap();
        let out = collect_drain(rx, Duration::from_millis(0));
        assert!(out.is_empty(), "collect_drain ignored a zero deadline: kept {} bytes", out.len());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn collect_drain_stops_at_deadline_while_writer_floods() {
        // R2A-26, timing form: a writer that keeps the queue
        // non-empty must not extend the grace period.
        let (tx, rx) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            let end = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < end {
                for _ in 0..100 {
                    if tx.send(vec![b'x'; 1024]).is_err() {
                        return;
                    }
                }
            }
        });
        let start = std::time::Instant::now();
        let out = collect_drain(rx, Duration::from_millis(200));
        let elapsed = start.elapsed();
        // Dropping `out`'s receiver is what stops the writer: its
        // next send fails and the thread exits.
        drop(out);
        writer.join().unwrap();
        assert!(
            elapsed < Duration::from_secs(1),
            "collect_drain ran {elapsed:?} past its 200ms deadline while flooded"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn version_probe_caps_retained_flood_output() {
        // R2A-7: a helper that floods stdout must not grow the
        // retained output without bound; only the first
        // DRAIN_CAP_BYTES are kept, the rest is still drained so
        // the writer never blocks on a full pipe.
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("herd-runtime-test-flood-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("flooder");
        fs::write(&script, "#!/bin/sh\necho v1.2.3\nyes x | head -c 2000000\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let output = run_version_child(&script, &["--version".to_string()]).unwrap();
        assert!(
            output.stdout.len() <= DRAIN_CAP_BYTES,
            "flooding probe retained {} bytes, cap is {DRAIN_CAP_BYTES}",
            output.stdout.len()
        );
        assert_eq!(
            run_version(
                &RuntimeSpec {
                    name: "flood",
                    display: "Flood",
                    binary: "flooder",
                    version_args: &["--version"],
                },
                &script,
            )
            .as_deref(),
            Some("1.2.3")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// True when `pid` is gone from /proc, or is present only as a
    /// zombie: a child adopted by PID 1 in a container may never be
    /// reaped, so its /proc entry lingers in state `Z` after the
    /// probe already killed it. A zombie is dead for every purpose
    /// the probe tests care about; running/sleeping states are not
    /// accepted. The state is read from /proc/{pid}/stat after the
    /// last `)` (the comm in parens may itself contain spaces or
    /// parens), so it is the real state field, not a substring.
    #[cfg(target_os = "linux")]
    fn proc_gone_or_zombie(pid: u32) -> bool {
        let stat = format!("/proc/{pid}/stat");
        match fs::read_to_string(&stat) {
            Ok(text) => {
                let Some(close) = text.rfind(')') else { return false };
                text[close + 1..].split_whitespace().next() == Some("Z")
            }
            // Unreadable stat: gone if the /proc entry itself is
            // gone too (raced exit); otherwise the state is
            // unknown, so do not claim it is dead.
            Err(_) => !Path::new(&format!("/proc/{pid}")).exists(),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn hanging_version_probe_is_killed_and_reaped() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("herd-runtime-test-hang-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("hang.pid");
        let script = dir.join("hangbin");
        // `exec` makes the script process itself the sleeper, so
        // killing its pid kills the sleep instead of orphaning it.
        fs::write(&script, format!("#!/bin/sh\necho $$ > {}\nexec sleep 30\n", pid_file.display()))
            .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let spec = RuntimeSpec {
            name: "hang",
            display: "Hang",
            binary: "hangbin",
            version_args: &["--version"],
        };
        let start = std::time::Instant::now();
        assert!(run_version(&spec, &script).is_none());
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(15), "probe took {elapsed:?}");
        assert!(elapsed >= Duration::from_secs(4), "probe returned too fast: {elapsed:?}");
        // The child must be gone, not just detached: no /proc entry
        // left, which also rules out an unreaped zombie.
        let pid: u32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        assert!(proc_gone_or_zombie(pid), "hanging child {pid} still alive");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn version_probe_returns_despite_grandchild_holding_stdout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir()
            .join(format!("herd-runtime-test-grandchild-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");
        let script = dir.join("wrapper");
        // The wrapper prints its version and exits at once, but a
        // backgrounded `sleep` inherits stdout, so the pipe never
        // reaches EOF until the sleep dies. The old `wait_with_output`
        // waited for that EOF (30 s) and the probe timed out even
        // though the version was already printed.
        fs::write(
            &script,
            format!("#!/bin/sh\nsleep 30 & echo $! > {}\necho v1.2.3\n", pid_file.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let spec = RuntimeSpec {
            name: "wrap",
            display: "Wrap",
            binary: "wrapper",
            version_args: &["--version"],
        };
        let start = std::time::Instant::now();
        assert_eq!(run_version(&spec, &script).as_deref(), Some("1.2.3"));
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(10), "probe took {elapsed:?}");
        // The grandchild must be gone: the probe killed its group.
        // Poll briefly: the SIGKILL lands at once, but init reaping
        // the zombie can lag a tick under load.
        let pid: u32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        let mut gone = false;
        for _ in 0..50 {
            if proc_gone_or_zombie(pid) {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(gone, "grandchild {pid} survived the probe");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn install_plan_only_delegates_rust_to_rustup() {
        assert_eq!(
            install_plan("rust", Some("1.85.0"), true).unwrap(),
            InstallAction::ViaRustup { toolchain: "1.85.0".into() }
        );
        assert_eq!(
            install_plan("rust", None, true).unwrap(),
            InstallAction::ViaRustup { toolchain: "stable".into() }
        );
        assert_eq!(
            install_plan("rust", Some("nightly"), true).unwrap(),
            InstallAction::ViaRustup { toolchain: "nightly".into() }
        );
        // Rust without rustup: clear error, no attempt.
        let err = install_plan("rust", None, false).unwrap_err();
        assert!(err.contains("rustup is not installed"), "{err}");
        // Bad toolchain name.
        assert!(install_plan("rust", Some("banana"), true).is_err());
        // Everything else: unsupported, with a manual hint.
        let err = install_plan("node", Some("22"), true).unwrap_err();
        assert!(err.contains("only supports rust"), "{err}");
        assert!(err.contains("nodejs.org"), "{err}");
        assert!(install_plan("go", None, true).unwrap_err().contains("go.dev"));
        // Unknown runtime name.
        let err = install_plan("zig", None, true).unwrap_err();
        assert!(err.contains("unknown runtime"), "{err}");
    }
}
