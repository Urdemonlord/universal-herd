//! Runtime detection and install delegation (G2, PR-A).
//!
//! Detection runs the real version command of each known binary
//! (`node --version`, `python3 --version`, ...) and parses the first
//! semver-looking token out of its output. Nothing is installed by
//! detection, and no project code is executed: only version flags.
//!
//! Install delegates Rust to `rustup` when that manager is already
//! present (G2). PR-A adds real installs for Node (official archives
//! from nodejs.org/dist, every OS) and PHP (official Windows zips
//! from windows.php.net; Homebrew/apt/dnf delegation on macOS and
//! Linux). The download/verify/extract work lives in `install.rs`;
//! this module only decides *what* to do (`install_plan`, pure) and
//! where installed files live. See `docs/daemon-g2-g3.md` and
//! `runtime-provisioning-design.md`.

use crate::state::{RuntimeDefault, RuntimeInstall, RuntimePin};
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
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
    /// Absolute path the binary resolved to via `find_program`
    /// (`None` when it was not resolved through a path; today
    /// detection only reports runtimes it resolved, so this is
    /// normally `Some`). The desktop reads this for the Location
    /// column and the source breakdown; `binary` stays the bare
    /// name and must not be changed.
    pub path: Option<String>,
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
            // Node on Windows usually ships only `npm.cmd` (no
            // `npm.exe`): without this probe `runtimes.list` never
            // reports npm. Only npm gets the `.cmd` probe: other
            // names must keep resolving to real executables, so a
            // stray `foo.cmd` can never shadow `foo.exe`.
            // The probe is run through `cmd /C` (see
            // `probe_command`); `Command::new` alone cannot spawn
            // a `.cmd` file.
            if name == "npm" {
                let cmd_candidate = dir.join("npm.cmd");
                if cmd_candidate.is_file() {
                    return Some(cmd_candidate);
                }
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

/// Directories of the current `PATH`, in order. When a test
/// set a path override, only those directories are returned
/// (see `set_test_path_override`); otherwise the test-only
/// prepend comes first, then the real `PATH`.
pub fn path_dirs() -> Vec<PathBuf> {
    if let Some(dirs) = TEST_PATH_OVERRIDE.lock().unwrap().clone() {
        return dirs;
    }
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

/// Test-only directories that REPLACE the real `PATH` in
/// `path_dirs`, for tests that must simulate a missing program:
/// the prepend above cannot hide a binary the machine really
/// has (the sandbox ships a real `ip`, so a shim without one
/// still resolves it). Same shape and same caveats as the
/// prepend: mutex-guarded, no environment is mutated, empty
/// by default so production behavior is unchanged, and the
/// shim tests hold their lock while it is set. A test that
/// sets it must clear it (the `Shims` drop does), or a later
/// test would fail to find its binaries.
static TEST_PATH_OVERRIDE: std::sync::Mutex<Option<Vec<PathBuf>>> = std::sync::Mutex::new(None);

pub fn set_test_path_prepend(dirs: Vec<PathBuf>) {
    *TEST_PATH_PREPEND.lock().unwrap() = dirs;
}

pub fn clear_test_path_prepend() {
    TEST_PATH_PREPEND.lock().unwrap().clear();
}

/// Serializes tests that replace the PATH (see
/// `set_test_path_override`): the override is process-global, so
/// two tests setting it at once would see each other's PATH. Hold
/// this lock for the whole test body. Same shape and caveats as
/// the override itself: not `#[cfg(test)]`, because integration
/// tests link the library built without it.
pub static TEST_PATH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn set_test_path_override(dirs: Option<Vec<PathBuf>>) {
    *TEST_PATH_OVERRIDE.lock().unwrap() = dirs;
}

/// Extract the first semver-looking token (`major.minor` or
/// `major.minor.patch`) from a version command's output.
///
/// Handles the usual shapes: `v24.22.1`, `Python 3.12.3`,
/// `rustc 1.100.0 (...)`, `go version go1.22.5 linux/amd64`,
/// `Composer version 2.7.1 ...`, and the `v=` shape Redis and
/// Valkey print: `Redis server v=8.12.1 sha=...`. Returns `None`
/// when nothing parses.
pub fn extract_version(output: &str) -> Option<String> {
    for raw in output.split_whitespace() {
        let token = raw.trim_matches(|c: char| c == ',' || c == ';' || c == ')' || c == '(');
        let token = token.strip_prefix("v=").unwrap_or(token);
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

/// Why a version probe failed. `run_version` used to collapse
/// every failure into `None`, so a caller could not tell a binary
/// that exits non-zero from one that starved under load (F13):
/// `install_php_windows` then reported a failed probe as
/// "already installed". The reason is surfaced so install flows
/// can retry transient failures and report the rest clearly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VersionProbeError {
    /// The binary could not be started (not executable, or the OS
    /// refused a fork under load).
    Spawn(String),
    /// The version command did not finish within the 5 s worker deadline.
    TimedOut,
    /// The probe worker thread did not answer within the 10 s
    /// guard: the worker itself was starved, not the child.
    RecvTimeout,
    /// The command ran but exited non-zero.
    NonZeroExit,
    /// The command ran and exited zero but printed no parseable version.
    NoVersion,
}

impl VersionProbeError {
    /// A retry can succeed: the binary itself may be fine and the
    /// failure came from load (spawn refused, deadline starved).
    /// A non-zero exit or unparseable output is deterministic.
    fn is_transient(&self) -> bool {
        matches!(
            self,
            VersionProbeError::Spawn(_)
                | VersionProbeError::TimedOut
                | VersionProbeError::RecvTimeout
        )
    }
}

impl std::fmt::Display for VersionProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionProbeError::Spawn(error) => {
                write!(f, "could not start the version probe: {error}")
            }
            VersionProbeError::TimedOut => {
                write!(f, "version probe timed out after 5 seconds")
            }
            VersionProbeError::RecvTimeout => {
                write!(f, "version probe worker did not answer within 10 seconds")
            }
            VersionProbeError::NonZeroExit => {
                write!(f, "version command exited with a non-zero status")
            }
            VersionProbeError::NoVersion => {
                write!(f, "version command printed no parseable version")
            }
        }
    }
}

fn run_version(spec: &RuntimeSpec, binary: &Path) -> Result<String, VersionProbeError> {
    let (tx, rx) = mpsc::channel();
    let binary = binary.to_path_buf();
    let args: Vec<String> = spec.version_args.iter().map(|a| a.to_string()).collect();
    std::thread::spawn(move || {
        let output = run_version_child(&binary, &args);
        let _ = tx.send(output);
    });
    // Longer than the worker's own 5 s deadline, so a timeout
    // always arrives as the worker's kill-and-reap error instead
    // of detaching the worker a moment before it kills the child.
    // 10 s, not 6: on a loaded box the worker thread itself can
    // be starved past a tight bound, and the 5 s probe contract
    // is enforced by the worker, not by this guard.
    let output = match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(output) => output,
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(VersionProbeError::RecvTimeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(VersionProbeError::Spawn(
                "probe worker ended without a result".to_string(),
            ));
        }
    };
    let output = output.map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            VersionProbeError::TimedOut
        } else {
            VersionProbeError::Spawn(error.to_string())
        }
    })?;
    // A probe that prints a version and then exits non-zero is not
    // installed: its output is a failure message that happens to
    // look like a version, not a version.
    if !output.status.success() {
        return Err(VersionProbeError::NonZeroExit);
    }
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    if text.trim().is_empty() {
        text = String::from_utf8_lossy(&output.stderr).to_string();
    }
    extract_version(&text).ok_or(VersionProbeError::NoVersion)
}

/// Maximum version-probe output retained per pipe. A version
/// command prints one line; anything past this is a flooding
/// helper, not a version. The drain keeps reading past the cap
/// (and discarding) so the writer never blocks on a full pipe,
/// but the daemon only ever holds the first 64 KiB per pipe.
pub const DRAIN_CAP_BYTES: usize = 64 * 1024;

/// Bound for the drain channel in `run_child_with_timeout`: the drain
/// coalesces reads into full 8 KiB chunks before sending (see
/// `drain_pipe`), so data sends are at most 8 full chunks of 8 KiB
/// (DRAIN_CAP_BYTES) plus one EOF flush, and 32 always fits the data
/// even when the collector never reads. Past the cap the drain sends
/// only zero-length probes with `try_send` (a full channel is skipped,
/// a dropped receiver ends the drain) instead of blocking forever on
/// a flooding writer.
///
/// Idle flushes (R1) add at most `DRAIN_IDLE_FLUSH_LIMIT` small
/// partial chunks on top: 23 + 8 full + 1 EOF flush is exactly the
/// 32 slots, so a blocking send still never faces a full channel.
/// The rescue take in `collect_drain` (R2) bypasses the channel
/// entirely, so it adds no slot to this count.
pub(crate) const DRAIN_CHANNEL_BOUND: usize = 32;

/// How many partial chunks the drain may flush while the writer is
/// idle (R1). The reserve is the 8 full chunks plus the one EOF
/// flush that are sent with blocking sends: once the idle flushes
/// reach this limit, later partials stay staged instead of taking
/// a slot a blocking send may need (F8).
const DRAIN_IDLE_FLUSH_LIMIT: usize = DRAIN_CHANNEL_BOUND - 9;

/// Drain one pipe on a worker thread, sending each chunk as it
/// arrives, so the parent can use output even when a helper that
/// inherited the pipe is still alive past the child's exit (no EOF
/// then, and a plain `read_to_end` would block forever).
///
/// `cancel` is set by `collect_drain` when collection ends (deadline
/// or disconnect): the drain stops then instead of reading a
/// flooding helper forever. Past the cap the loop also sends a
/// zero-length probe on every discard, so a dropped receiver is
/// observed even when the writer keeps the pipe full: without a
/// send the drain would never notice collection ended. The probe
/// uses `try_send` on a bounded channel: a full channel is skipped
/// (the probe carries no data) and a dropped receiver ends the
/// drain, so the drain never blocks on a flooding writer and the
/// queue cannot grow without bound during a long timeout. A read
/// that would block (Unix non-blocking pipes, see
/// `run_version_child`) sleeps briefly and re-checks the flag
/// instead of spinning.
///
/// Reads are coalesced into full 8 KiB chunks before sending: a pipe
/// read returns whatever is available, often a few bytes, and sending
/// each short read as its own chunk with a blocking send would fill
/// the 32-slot channel after 32 short reads while the collector is
/// not reading yet, stalling the drain and the child behind it until
/// the deadline kills it as a false timeout (F8). At most 8 full
/// chunks plus one EOF flush are ever sent, so the blocking sends
/// below cannot fill the channel.
///
/// While the writer is idle (a read would block), the partial chunk
/// staged so far is flushed with `try_send` instead of waiting for
/// EOF (R1): a child that printed its version and exited while a
/// helper holds the pipe open never produces EOF, so without this
/// the staged bytes would be dropped when the grace expires and
/// the collector cancels the drain. The flush is capped at
/// `DRAIN_IDLE_FLUSH_LIMIT` partials, keeping the 9 slots a
/// blocking send may still need in reserve, and a full channel
/// keeps the partial staged for the next idle gap instead of
/// losing it. On Windows the pipe read blocks (no non-blocking
/// mode: the crate has no Windows API dependency), so this arm
/// never fires there; the drain still never hangs, because
/// `collect_drain` bounds the wait with its grace.
///
/// The staging buffer is shared with the collector (R2): when the
/// grace expires without EOF, `collect_drain` takes whatever is
/// still staged, so a partial chunk is not lost on any platform,
/// including the non-Unix case above (the same limitation shape as
/// the non-Unix `kill_child_tree`, C14, but the kill itself is
/// untouched). Only bytes the drain reads after that take, past
/// the grace deadline, can still be lost. The lock is never held
/// across a send, so the collector can always take the remainder.
pub(crate) fn drain_pipe<R: io::Read + Send + 'static>(
    mut pipe: R,
    tx: mpsc::SyncSender<Vec<u8>>,
    cancel: Arc<AtomicBool>,
    staged: Arc<Mutex<Vec<u8>>>,
) {
    let mut buf = [0u8; 8192];
    let mut kept: usize = 0;
    let mut flushed: usize = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        match pipe.read(&mut buf) {
            Ok(0) => {
                // EOF: flush the pending partial chunk, if any.
                // At most one flush, and at most 8 full chunks
                // went before it, so this blocking send cannot
                // fill the 32-slot channel. Take the chunk out
                // of the shared staging buffer first: the lock
                // is never held across the blocking send, so the
                // collector can still take the remainder after
                // the grace loop.
                let chunk = {
                    let mut staged = staged.lock().unwrap_or_else(|error| error.into_inner());
                    let take = (DRAIN_CAP_BYTES - kept).min(staged.len());
                    let chunk = staged[..take].to_vec();
                    staged.clear();
                    chunk
                };
                if !chunk.is_empty() && tx.send(chunk).is_err() {
                    break;
                }
                break;
            }
            Ok(n) => {
                // Past the cap, keep draining but send nothing:
                // the pipe must stay drained so the writer is
                // never blocked, while retained memory stays
                // bounded at DRAIN_CAP_BYTES.
                if kept >= DRAIN_CAP_BYTES {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    // Zero-length probe: observes a dropped
                    // receiver (collection ended) even while the
                    // writer floods; an empty chunk adds nothing
                    // to the collected output. `try_send`, never a
                    // blocking send: a full bounded channel means
                    // the collector is behind, not gone, so the
                    // probe is skipped and the drain keeps going.
                    match tx.try_send(Vec::new()) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(_)) => {}
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    }
                    continue;
                }
                // Feed the read into the staging buffer, sending
                // full 8 KiB chunks as they complete. A read holds
                // at most 8 KiB, so the buffer fills at most once
                // per read; the chunk that crosses the cap is
                // truncated to it and the rest is post-cap data,
                // discarded like the reads above.
                let mut rest = &buf[..n];
                while !rest.is_empty() {
                    // Append under the lock, and take a full
                    // chunk out before sending it: the lock is
                    // never held across the blocking send below.
                    let full = {
                        let mut staged = staged.lock().unwrap_or_else(|error| error.into_inner());
                        let room = 8192 - staged.len();
                        let take_in = rest.len().min(room);
                        staged.extend_from_slice(&rest[..take_in]);
                        rest = &rest[take_in..];
                        if staged.len() == 8192 {
                            let take_out = (DRAIN_CAP_BYTES - kept).min(staged.len());
                            let chunk = staged[..take_out].to_vec();
                            staged.clear();
                            Some((take_out, chunk))
                        } else {
                            None
                        }
                    };
                    if let Some((take_out, chunk)) = full {
                        kept += take_out;
                        if take_out > 0 && tx.send(chunk).is_err() {
                            return;
                        }
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                // The writer is idle right now: flush what it has
                // produced so far (R1, see the doc comment). The
                // bytes are already read; holding them until EOF
                // loses them when no EOF ever comes. `try_send`,
                // never a blocking send, so the drain cannot stall
                // here; a full channel keeps the partial staged
                // for the next idle gap instead of dropping it.
                if flushed < DRAIN_IDLE_FLUSH_LIMIT {
                    let chunk = {
                        let mut staged = staged.lock().unwrap_or_else(|error| error.into_inner());
                        if staged.is_empty() { None } else { Some(std::mem::take(&mut *staged)) }
                    };
                    if let Some(chunk) = chunk {
                        match tx.try_send(chunk) {
                            Ok(()) => flushed += 1,
                            Err(mpsc::TrySendError::Full(chunk)) => {
                                let mut staged =
                                    staged.lock().unwrap_or_else(|error| error.into_inner());
                                *staged = chunk;
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => break,
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

/// Collect everything a drain thread sent, until it finishes (sender
/// dropped at EOF) or the grace period runs out. The grace only bites
/// when a helper holds the pipe open; a normal exit closes the pipe
/// at once, so the common case costs nothing.
///
/// Sets `cancel` on every return, so the drain thread stops even
/// when it is past the output cap and would otherwise never send
/// (and therefore never observe the dropped receiver).
///
/// After the loop, takes the drain's staged remainder from the
/// shared staging buffer (R2): a partial chunk the drain read but
/// never sent (no EOF before the grace deadline, no idle gap on
/// non-Unix, a read error) is appended here instead of being
/// dropped with the drain thread. The take is capped the same way
/// the channel data is, so `out` never passes `DRAIN_CAP_BYTES`.
pub(crate) fn collect_drain(
    rx: mpsc::Receiver<Vec<u8>>,
    grace: Duration,
    cancel: &AtomicBool,
    staged: &Arc<Mutex<Vec<u8>>>,
) -> Vec<u8> {
    let mut out = collect_drain_inner(rx, grace);
    cancel.store(true, Ordering::Relaxed);
    {
        let mut staged = staged.lock().unwrap_or_else(|error| error.into_inner());
        let take = (DRAIN_CAP_BYTES - out.len()).min(staged.len());
        out.extend_from_slice(&staged[..take]);
        staged.clear();
    }
    out
}

fn collect_drain_inner(rx: mpsc::Receiver<Vec<u8>>, grace: Duration) -> Vec<u8> {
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
            // C-1: retain at most DRAIN_CAP_BYTES, like the
            // production drain path (`drain_pipe`): keep
            // receiving (so the deadline is still honoured and
            // the writer is still drained) but discard past
            // the cap, so a flooding writer cannot grow `out`
            // without bound while the grace runs.
            Ok(chunk) => {
                let take = (DRAIN_CAP_BYTES - out.len()).min(chunk.len());
                out.extend_from_slice(&chunk[..take]);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    out
}

/// Kill the whole child process group (Unix) or the direct child
/// (other platforms, where std has no process-group API). The child
/// is spawned as its own group leader, so the group is exactly the
/// child's tree: the binary plus any helper it spawned that
/// inherited the pipes.
#[cfg(unix)]
pub(crate) fn kill_child_tree(child: &mut std::process::Child) {
    let pid = child.id();
    // SAFETY: `kill` with a negative pid targets a process group;
    // both arguments are plain integers, no pointers are involved.
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
pub(crate) fn kill_child_tree(child: &mut std::process::Child) {
    // No process-group API in std on this platform: the direct child
    // dies, but a helper holding the pipes can survive; the drain
    // grace in `run_version_child` still bounds the wait.
    let _ = child.kill();
}

/// Build the command that runs a version probe. On Windows a
/// `.cmd` shim (npm, see `find_program`) cannot be spawned
/// directly: `CreateProcess` does not run batch files, so it goes
/// through `cmd /C` with the shim path as one argument.
fn probe_command(binary: &Path, args: &[String]) -> Command {
    #[cfg(windows)]
    if binary.extension().is_some_and(|ext| ext == "cmd") {
        let mut command = Command::new("cmd");
        command.arg("/C").arg(binary).args(args);
        return command;
    }
    let mut command = Command::new(binary);
    command.args(args);
    command
}

/// Put a child pipe in non-blocking mode (Unix only), so its drain
/// thread can notice the cancel flag while the writer is idle but
/// still holding the pipe open: a blocking `read` would wait
/// forever and the flag would never be checked.
#[cfg(unix)]
pub(crate) fn set_pipe_nonblocking(pipe: &impl std::os::unix::io::AsRawFd) {
    let fd = pipe.as_raw_fd();
    // SAFETY: `fcntl` with integer arguments only, no pointers.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

fn run_version_child(binary: &Path, args: &[String]) -> io::Result<std::process::Output> {
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    run_child_with_timeout(binary, &args, Duration::from_secs(5), &[])
}

/// Run a child command with a hard deadline. The child is spawned
/// in its own process group with both pipes drained on worker
/// threads while the parent waits: `wait_with_output` waits for
/// EOF, which never comes while a helper that inherited stdout is
/// still alive, even after the binary itself exited. On timeout
/// the whole group is killed and reaped before returning, so a
/// hanging binary cannot leak a thread and a process per call. A
/// helper that outlives a normal exit is killed with the group
/// too, so the drains finish and the output is returned instead
/// of timing out.
///
/// `envs` sets (`Some`) or removes (`None`) environment variables
/// on the child; pass `&[]` to inherit the environment unchanged.
/// Generalized from `run_version_child`, which keeps the 5 s
/// version-probe deadline; database init and client commands
/// need longer ones.
pub(crate) fn run_child_with_timeout(
    binary: &Path,
    args: &[&str],
    timeout: Duration,
    envs: &[(&str, Option<&str>)],
) -> io::Result<std::process::Output> {
    run_child_with_timeout_stdin(binary, args, timeout, envs, None)
}

/// Same as `run_child_with_timeout`, plus optional stdin
/// bytes. The DB admin user creation sends SQL with a
/// password through stdin, so the secret never rides in
/// argv where `ps` would show it.
pub(crate) fn run_child_with_timeout_stdin(
    binary: &Path,
    args: &[&str],
    timeout: Duration,
    envs: &[(&str, Option<&str>)],
    stdin_bytes: Option<&[u8]>,
) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    let mut command =
        probe_command(binary, &args.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    for (key, value) in envs {
        match value {
            Some(value) => {
                command.env(key, value);
            }
            None => {
                command.env_remove(key);
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    if let Some(bytes) = stdin_bytes {
        use std::io::Write;
        // Write on a thread: a child that never reads stdin
        // must not block the timeout loop. The SQL payloads
        // here are a few hundred bytes, far below the pipe
        // buffer, so this finishes immediately in practice.
        let mut stdin = child.stdin.take();
        let bytes = bytes.to_vec();
        std::thread::spawn(move || {
            if let Some(stdin) = stdin.as_mut() {
                let _ = stdin.write_all(&bytes);
            }
        });
    }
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
        set_pipe_nonblocking(&stdout);
        let cancel = Arc::clone(&stdout_cancel);
        let staged = Arc::clone(&stdout_staged);
        std::thread::spawn(move || drain_pipe(stdout, stdout_tx, cancel, staged));
    }
    if let Some(stderr) = child.stderr.take() {
        #[cfg(unix)]
        set_pipe_nonblocking(&stderr);
        let cancel = Arc::clone(&stderr_cancel);
        let staged = Arc::clone(&stderr_staged);
        std::thread::spawn(move || drain_pipe(stderr, stderr_tx, cancel, staged));
    }
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None => {
                if std::time::Instant::now() >= deadline {
                    kill_child_tree(&mut child);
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
    kill_child_tree(&mut child);
    let stdout = collect_drain(stdout_rx, Duration::from_secs(1), &stdout_cancel, &stdout_staged);
    let stderr = collect_drain(stderr_rx, Duration::from_secs(1), &stderr_cancel, &stderr_staged);
    match status {
        Some(status) => Ok(std::process::Output { status, stdout, stderr }),
        None => Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out")),
    }
}

/// Detect installed runtimes by running each known binary's version
/// command. Only runtimes that are actually present are reported; a
/// missing or misbehaving binary is skipped silently.
pub fn detect_runtimes_in(search_dirs: &[PathBuf]) -> Vec<RuntimeInfo> {
    let mut found = Vec::new();
    for spec in KNOWN_RUNTIMES {
        let Some(binary) = find_program(spec.binary, search_dirs) else { continue };
        let Ok(version) = run_version(spec, &binary) else { continue };
        found.push(RuntimeInfo {
            name: spec.name.to_string(),
            display: spec.display.to_string(),
            binary: spec.binary.to_string(),
            // The resolved path, not the bare name: the desktop
            // shows it as Location and counts cargo sources from
            // it (M-46). `binary` above stays the bare name.
            path: Some(binary.to_string_lossy().into_owned()),
            version,
        });
    }
    found
}

/// Detect runtimes in each directory separately and combine the
/// results. `detect_runtimes_in` keeps only the first binary per
/// name across all its dirs (the first dir wins), so with several
/// registered bin dirs an npm in an older Node archive would never
/// appear next to the npm in the newest one. Companions need every
/// version, because a pin names one.
pub fn detect_runtimes_in_each(search_dirs: &[PathBuf]) -> Vec<RuntimeInfo> {
    let mut found = Vec::new();
    for dir in search_dirs {
        found.extend(detect_runtimes_in(std::slice::from_ref(dir)));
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
    /// Download a Node.js archive from nodejs.org/dist.
    ViaNodeArchive { requested: String },
    /// Download a PHP zip from windows.php.net (Windows only).
    ViaPhpZip { requested: String },
    /// Install PHP through the OS package manager.
    ViaSystemManager { manager: SystemManager, package: String, requested: String },
}

/// Which package manager installs PHP on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemManager {
    /// Homebrew (`brew install php@8.3`).
    Brew,
    /// Debian/Ubuntu (`apt-get install -y php8.3`).
    Apt,
    /// Fedora/RHEL (`dnf install -y php`).
    Dnf,
}

/// The environment `install_plan` decides against: the OS plus
/// which installers are present. Pure data, so Windows/macOS
/// planning is unit-testable on Linux: build the env by hand
/// instead of calling `InstallEnv::detect()`.
#[derive(Debug, Clone, Copy)]
pub struct InstallEnv {
    pub os: &'static str,
    pub rustup_present: bool,
    pub brew_present: bool,
    pub apt_present: bool,
    pub dnf_present: bool,
}

impl InstallEnv {
    /// Probe the real machine: `std::env::consts::OS` plus
    /// `find_program` over the current PATH.
    pub fn detect() -> Self {
        let dirs = path_dirs();
        Self {
            os: std::env::consts::OS,
            rustup_present: find_program("rustup", &dirs).is_some(),
            brew_present: find_program("brew", &dirs).is_some(),
            apt_present: find_program("apt-get", &dirs).is_some(),
            dnf_present: find_program("dnf", &dirs).is_some(),
        }
    }

    /// An env for tests: everything absent unless the test says so.
    #[cfg(test)]
    pub fn test(os: &'static str) -> Self {
        Self {
            os,
            rustup_present: false,
            brew_present: false,
            apt_present: false,
            dnf_present: false,
        }
    }
}

/// PHP minor versions the daemon installs (PR-A). Laravel Herd
/// ships 7.4-8.6, but 7.4 and older are EOL and 8.6 is too new to
/// trust without a live check, so the catalog starts at 8.1.
pub const PHP_MINORS: &[&str] = &["8.1", "8.2", "8.3", "8.4", "8.5"];
/// Node.js LTS majors the daemon installs (20/22/24; 16 and 18 are
/// EOL, 25 is not LTS).
pub const NODE_MAJORS: &[&str] = &["20", "22", "24"];

/// `source` values recorded in `runtime_installs` (see `state.rs`).
pub const SOURCE_NODE_ARCHIVE: &str = "node-archive";
pub const SOURCE_PHP_ZIP: &str = "php-zip";
pub const SOURCE_SYSTEM_MANAGER: &str = "system-manager";

/// The `minor` part of a requested PHP/Node version: "8.3" for both
/// "8.3" and "8.3.37"; "22" for both "22" and "22.23.5".
pub(crate) fn minor_of(version: &str) -> String {
    version.split('.').take(2).collect::<Vec<&str>>().join(".")
}

/// Validate a requested install version against the catalog: a PHP
/// minor ("8.3") or full version ("8.3.37"), a Node major ("22")
/// or full version ("22.23.5"). Returns the requested string
/// unchanged; resolving a minor/major to the current patch release
/// needs the network and happens in `install.rs`.
fn validate_install_version(runtime: &str, version: &str) -> Result<(), String> {
    let parts: Vec<&str> = version.split('.').collect();
    let all_numeric =
        parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    let ok = match runtime {
        "php" => {
            all_numeric
                && (parts.len() == 2 || parts.len() == 3)
                && PHP_MINORS.contains(&minor_of(version).as_str())
        }
        "node" => {
            all_numeric && (parts.len() == 1 || parts.len() == 3) && NODE_MAJORS.contains(&parts[0])
        }
        _ => false,
    };
    if ok {
        return Ok(());
    }
    let supported = match runtime {
        "php" => format!("PHP minors {} or a full version like 8.3.37", PHP_MINORS.join(", ")),
        "node" => format!("Node majors {} or a full version like 22.23.5", NODE_MAJORS.join(", ")),
        _ => "a supported version".to_string(),
    };
    Err(format!("invalid {runtime} version {version:?}; supported: {supported}"))
}

/// Pure decision step of `runtimes.install`: no command is run here.
/// Returns `Err(message)` for everything the daemon refuses to do,
/// with the message written for the -32010 error body.
/// True when `text` is a whole plain version (`1.85` or `1.85.0`),
/// with nothing before or after it. `extract_version` is the wrong
/// check for a toolchain descriptor: it finds a version token
/// anywhere in the string, so `"release 1.85.0"` passed validation
/// and was handed to rustup verbatim.
fn is_plain_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    (parts.len() == 2 || parts.len() == 3)
        && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

pub fn install_plan(
    runtime: &str,
    version: Option<&str>,
    env: InstallEnv,
) -> Result<InstallAction, String> {
    let spec = known_runtime(runtime).ok_or_else(|| {
        format!("unknown runtime {runtime:?}; known runtimes: {}", known_runtime_names().join(", "))
    })?;
    match spec.name {
        "rust" => {
            if !env.rustup_present {
                return Err(
                    "rustup is not installed; install it from https://rustup.rs, then retry `runtimes.install`"
                        .to_string(),
                );
            }
            let toolchain = version.unwrap_or("stable");
            if toolchain != "stable"
                && toolchain != "nightly"
                && toolchain != "beta"
                && !is_plain_version(toolchain)
            {
                return Err(format!(
                    "invalid toolchain {toolchain:?}; use stable, nightly, beta, or a version like 1.85.0"
                ));
            }
            Ok(InstallAction::ViaRustup { toolchain: toolchain.to_string() })
        }
        "node" => {
            let requested = version.unwrap_or("22");
            validate_install_version("node", requested)?;
            Ok(InstallAction::ViaNodeArchive { requested: requested.to_string() })
        }
        "php" => {
            let requested = version.unwrap_or("8.4");
            validate_install_version("php", requested)?;
            let minor = minor_of(requested);
            match env.os {
                "windows" => Ok(InstallAction::ViaPhpZip { requested: requested.to_string() }),
                "macos" => {
                    if env.brew_present {
                        Ok(InstallAction::ViaSystemManager {
                            manager: SystemManager::Brew,
                            package: format!("php@{minor}"),
                            requested: requested.to_string(),
                        })
                    } else {
                        Err("PHP on macOS installs through Homebrew, which is not installed; install it from https://brew.sh, then retry `runtimes.install`".to_string())
                    }
                }
                "linux" => {
                    if env.apt_present {
                        Ok(InstallAction::ViaSystemManager {
                            manager: SystemManager::Apt,
                            package: format!("php{minor}"),
                            requested: requested.to_string(),
                        })
                    } else if env.dnf_present {
                        Ok(InstallAction::ViaSystemManager {
                            manager: SystemManager::Dnf,
                            package: "php".to_string(),
                            requested: requested.to_string(),
                        })
                    } else {
                        Err("PHP on Linux installs through apt or dnf, neither of which was found on PATH; install PHP with your OS package manager, then retry `runtimes.install`".to_string())
                    }
                }
                other => Err(format!(
                    "PHP install is not supported on {other}; {}",
                    manual_install_hint("php")
                )),
            }
        }
        _ => Err(format!(
            "runtimes.install only supports rust, node, and php; install {} manually: {}",
            spec.display,
            manual_install_hint(spec.name)
        )),
    }
}

/// The directory Herd-owned runtimes live in:
/// `<config_dir>/runtimes`.
pub fn runtimes_root(config_dir: &Path) -> PathBuf {
    config_dir.join("runtimes")
}

/// The directory one installed version lives in:
/// `<config_dir>/runtimes/<runtime>/<version>`.
pub fn install_dir(config_dir: &Path, runtime: &str, version: &str) -> PathBuf {
    runtimes_root(config_dir).join(runtime).join(version)
}

/// The binary for a registry row: `source` decides the layout.
/// Archive installs keep the upstream layout (a Node archive puts
/// the binary in `bin/` on Unix), while a `system-manager` row
/// stores the directory that holds the binary directly, so the
/// binary is `dir/php` (or `dir/php.exe` on Windows).
pub fn binary_path_for_install(source: &str, runtime: &str, dir: &Path) -> PathBuf {
    let exe = if std::env::consts::EXE_SUFFIX.is_empty() {
        runtime.to_string()
    } else {
        format!("{runtime}.exe")
    };
    match source {
        SOURCE_NODE_ARCHIVE if !cfg!(windows) => dir.join("bin").join(exe),
        _ => dir.join(exe),
    }
}

/// The directory to put on PATH for a registry row: the binary's
/// parent directory.
pub fn bin_dir_for_install(source: &str, runtime: &str, dir: &Path) -> PathBuf {
    binary_path_for_install(source, runtime, dir)
        .parent()
        .map(|parent| parent.to_path_buf())
        .unwrap_or_else(|| dir.to_path_buf())
}

/// The bin directories of registered Herd installs, newest
/// first, de-duplicated. A companion binary (npm inside a Herd
/// Node archive, which has no registry row of its own) lives in
/// one of these dirs.
pub fn herd_bin_dirs(installs: &[RuntimeInstall]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for install in installs.iter().rev() {
        let dir = bin_dir_for_install(&install.source, &install.runtime, Path::new(&install.path));
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Directories to search for runtimes, Herd installs first (newest
/// first) so a Herd-installed version shadows the system one, then
/// the system PATH. Used by `runtimes.list` and by the
/// `set_runtime` check, so a freshly installed version can be
/// pinned right away. Directories are de-duplicated (two
/// system-manager rows can point at the same bin dir when the
/// manager upgrades in place).
pub fn herd_search_dirs(installs: &[RuntimeInstall]) -> Vec<PathBuf> {
    let mut dirs = herd_bin_dirs(installs);
    for dir in path_dirs() {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// A resolved runtime binary (PR-B §4.4): which binary serves a
/// project, which version it reports, where it came from, and which
/// resolution step picked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRuntime {
    /// Absolute path of the binary.
    pub binary: PathBuf,
    /// Full version the binary reports, e.g. "22.23.5".
    pub version: String,
    /// Where the binary lives: "herd" (a registry row) or "system"
    /// (detected on PATH).
    pub source: &'static str,
    /// Which §4.4 step resolved it: "pin" (step 1), "default"
    /// (steps 2-3), or "system" (step 4).
    pub via: &'static str,
}

/// Why a version could not be resolved to a binary. The split
/// decides the JSON-RPC code: `Invalid` is a caller error
/// (-32602, the request cannot be satisfied as given),
/// `Internal` is broken daemon state (-32010, a recorded install
/// whose binary is gone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    Invalid(String),
    Internal(String),
}

impl ResolveError {
    pub fn message(&self) -> &str {
        match self {
            ResolveError::Invalid(message) | ResolveError::Internal(message) => message,
        }
    }
}

/// Resolve one installed version of a runtime (the shared core of
/// §4.4 steps 1-3): an exact registry row wins; else a major/minor
/// prefix ("8.3", "22") matching exactly one row wins (same rule as
/// `runtimes.uninstall`); else a detected version, exact or prefix:
/// a companion binary from a registered bin dir first (npm inside
/// a Herd Node archive has no row of its own, so without this a pin
/// `set_runtime` accepted could never resolve in `runtimes.which`
/// or `runtimes.use` when npm is absent from PATH), then the
/// detected system version. `detected` is PATH-only; `companions`
/// holds the binaries detected in registered bin dirs. The lookup
/// matches by name AND version: with two lists there can be two
/// entries for one runtime, and the first by name alone may name
/// another version. Returns `Ok(None)` when the version is
/// installed nowhere. A row whose binary is gone is an `Internal`
/// error, not a silent fall-through: the install is broken, not
/// absent. An ambiguous prefix is an `Invalid` error naming the
/// versions, never a silent pick. A system-manager row is trusted
/// only when its binary still reports the recorded version: the
/// package manager can upgrade it in place, so a stale row falls
/// through to the detected versions as if it were not there.
pub fn resolve_installed_version(
    installs: &[RuntimeInstall],
    detected: &[RuntimeInfo],
    companions: &[RuntimeInfo],
    runtime: &str,
    wanted: &str,
) -> Result<Option<(PathBuf, String, &'static str)>, ResolveError> {
    let missing_binary = |version: &str, binary: &Path| {
        ResolveError::Internal(format!(
            "version {version:?} of {runtime} is recorded as installed but its binary is missing at {}; run `runtimes.uninstall` and then `runtimes.install` to reinstall it (if the version is pinned by a project or is the global default, clear the pin with `projects.clear_runtime` or the default with `runtimes.use` first)",
            binary.display()
        ))
    };
    if let Some(row) = installs.iter().find(|i| i.runtime == runtime && i.version == wanted) {
        let binary = binary_path_for_install(&row.source, runtime, Path::new(&row.path));
        if !binary.is_file() {
            return Err(missing_binary(&row.version, &binary));
        }
        if row.source == SOURCE_SYSTEM_MANAGER {
            let live = live_system_manager_version(row, runtime)?;
            if live == row.version {
                return Ok(Some((binary, row.version.clone(), "herd")));
            }
            // Stale: the recorded version is gone. Fall through
            // to the detected versions below instead of claiming
            // the row.
        } else {
            return Ok(Some((binary, row.version.clone(), "herd")));
        }
    }
    let prefix = format!("{wanted}.");
    let matches: Vec<&RuntimeInstall> = installs
        .iter()
        .filter(|i| i.runtime == runtime && i.version.starts_with(&prefix))
        .collect();
    if matches.len() > 1 {
        let versions: Vec<&str> = matches.iter().map(|i| i.version.as_str()).collect();
        return Err(ResolveError::Invalid(format!(
            "version {wanted:?} of {runtime} matches several installed versions ({}); use a full version",
            versions.join(", ")
        )));
    }
    if let Some(row) = matches.first() {
        let binary = binary_path_for_install(&row.source, runtime, Path::new(&row.path));
        if !binary.is_file() {
            return Err(missing_binary(&row.version, &binary));
        }
        if row.source == SOURCE_SYSTEM_MANAGER {
            let live = live_system_manager_version(row, runtime)?;
            if live.starts_with(&prefix) {
                return Ok(Some((binary, live, "herd")));
            }
            // Stale for this prefix: fall through to detection.
        } else {
            return Ok(Some((binary, row.version.clone(), "herd")));
        }
    }
    // Several copies of one version are one version, but two
    // distinct versions matching one prefix are ambiguous: the
    // row path above errors the same way, never a silent pick.
    let matches: Vec<&RuntimeInfo> = companions
        .iter()
        .chain(detected.iter())
        .filter(|i| i.name == runtime && (i.version == wanted || i.version.starts_with(&prefix)))
        .collect();
    let mut versions: Vec<&str> = matches.iter().map(|i| i.version.as_str()).collect();
    versions.sort_unstable();
    versions.dedup();
    if versions.len() > 1 {
        return Err(ResolveError::Invalid(format!(
            "version {wanted:?} of {runtime} matches several installed versions ({}); use a full version",
            versions.join(", ")
        )));
    }
    if let Some(info) = matches.first()
        && let Some(path) = &info.path
    {
        let binary = PathBuf::from(path);
        let source = detected_source(installs, &binary);
        return Ok(Some((binary, info.version.clone(), source)));
    }
    Ok(None)
}

/// Probe the version of one runtime in one bin dir, without
/// touching the other runtimes there. `detect_runtimes_in` runs
/// every known binary in the dir, which is wasteful (and slow
/// when an unrelated binary hangs) for a resolve that only needs
/// one runtime.
///
/// Returns `Ok(None)` when the binary is not there at all, and
/// `Err` with the reason when the binary is there but the probe
/// failed.
pub(crate) fn probe_runtime_version(
    runtime: &str,
    bin_dir: &Path,
) -> Result<Option<String>, VersionProbeError> {
    let Some(spec) = known_runtime(runtime) else {
        return Ok(None);
    };
    let bin_dir = bin_dir.to_path_buf();
    let Some(binary) = find_program(spec.binary, std::slice::from_ref(&bin_dir)) else {
        return Ok(None);
    };
    match run_version(spec, &binary) {
        Ok(version) => Ok(Some(version)),
        // One retry on a transient failure: under load the first
        // attempt can starve while the binary itself is fine
        // (F13), and the probe writes nothing, so the retry is
        // safe. A second failure is reported, not hidden.
        Err(error) if error.is_transient() => run_version(spec, &binary).map(Some),
        Err(error) => Err(error),
    }
}

/// Probe the live version of a system-manager row. The binary
/// lives in a shared bin dir the package manager can upgrade in
/// place, so the recorded version is only trustworthy while the
/// binary still reports it. An `Internal` error when the binary
/// reports nothing at all: the install may be broken, or the
/// probe may just have timed out under load, so the message
/// says to retry before reinstalling.
fn live_system_manager_version(
    row: &RuntimeInstall,
    runtime: &str,
) -> Result<String, ResolveError> {
    let dir = Path::new(&row.path);
    let bin_dir = bin_dir_for_install(&row.source, runtime, dir);
    match probe_runtime_version(runtime, &bin_dir) {
        Ok(Some(version)) => Ok(version),
        Ok(None) | Err(_) => Err(ResolveError::Internal(format!(
            "version {:?} of {runtime} is recorded as installed but its binary at {} did not report a version; retry the request, the probe may have timed out, and run `runtimes.uninstall` and then `runtimes.install` to reinstall it only if the problem persists (if the version is pinned by a project or is the global default, clear the pin with `projects.clear_runtime` or the default with `runtimes.use` first)",
            row.version,
            binary_path_for_install(&row.source, runtime, dir).display()
        ))),
    }
}

/// Derive the `source` of a detected binary from the registry bin
/// dirs, as `runtimes.list` does: a binary living in a Herd
/// install's bin dir (npm inside a Herd Node archive, or a Herd
/// bin dir the operator added to PATH by hand) is "herd", anything
/// else detected on PATH is "system".
fn detected_source(installs: &[RuntimeInstall], binary: &Path) -> &'static str {
    let bin_dir = binary.parent().map(|parent| parent.to_path_buf()).unwrap_or_default();
    if installs.iter().any(|install| {
        bin_dir_for_install(&install.source, &install.runtime, Path::new(&install.path)) == bin_dir
    }) {
        "herd"
    } else {
        "system"
    }
}

/// Resolve the global default (steps 2-3): the stored default
/// version through `resolve_installed_version`. A default naming
/// a version that is not installed is an error, not a fallback.
fn resolve_default(
    installs: &[RuntimeInstall],
    detected: &[RuntimeInfo],
    companions: &[RuntimeInfo],
    runtime: &str,
    default: &RuntimeDefault,
) -> Result<ResolvedRuntime, ResolveError> {
    match resolve_installed_version(installs, detected, companions, runtime, &default.version)? {
        Some((binary, version, source)) => {
            Ok(ResolvedRuntime { binary, version, source, via: "default" })
        }
        None => Err(ResolveError::Invalid(format!(
            "global default version {} of {runtime} is not installed; install it with `runtimes.install`",
            default.version
        ))),
    }
}

/// Resolve the system version (step 4): the detected entry for the
/// runtime, whatever version it reports. The `source` is derived
/// from the registry bin dirs, not hard-coded: a Herd bin dir on
/// PATH by hand still reports "herd", as `runtimes.list` does.
fn resolve_system(
    installs: &[RuntimeInstall],
    detected: &[RuntimeInfo],
    runtime: &str,
) -> Result<ResolvedRuntime, ResolveError> {
    match detected.iter().find(|i| i.name == runtime) {
        Some(info) => match &info.path {
            Some(path) => {
                let binary = PathBuf::from(path);
                let source = detected_source(installs, &binary);
                Ok(ResolvedRuntime { binary, version: info.version.clone(), source, via: "system" })
            }
            None => Err(ResolveError::Invalid(format!(
                "runtime {runtime:?} is not installed on this machine; install it with `runtimes.install`"
            ))),
        },
        None => Err(ResolveError::Invalid(format!(
            "runtime {runtime:?} is not installed on this machine; install it with `runtimes.install`"
        ))),
    }
}

/// Resolve the binary serving one project (PR-B §4.4), in order:
/// (1) a pin with a version → that version, Herd-managed or system,
/// failing clearly when it is not installed; (2) a pin without a
/// version → the global default; (3) no pin → the global default;
/// (4) no default → the system version on PATH; (5) nothing at all
/// → an error naming `runtimes.install`. A silent fallback to
/// another version never happens. A pin belongs to one runtime: a
/// pin for another runtime is not a pin for this resolution (a
/// project holds a single pin, `runtime_pins` is keyed by path).
/// `detected` is PATH-only detection, for the system step: Herd
/// installs are covered by the registry rows, so a Herd binary
/// never shadows a system version there. `companions` holds the
/// binaries detected in registered bin dirs (npm inside a Herd
/// Node archive): the pin and default steps consult them, so an
/// explicit pin or default naming a companion binary resolves
/// even when that binary is absent from PATH.
pub fn resolve_runtime_for_project(
    installs: &[RuntimeInstall],
    defaults: &[RuntimeDefault],
    pin: Option<&RuntimePin>,
    detected: &[RuntimeInfo],
    companions: &[RuntimeInfo],
    runtime: &str,
) -> Result<ResolvedRuntime, ResolveError> {
    let pin = pin.filter(|pin| pin.runtime == runtime);
    if let Some(pin) = pin {
        if let Some(wanted) = &pin.version {
            return match resolve_installed_version(installs, detected, companions, runtime, wanted)?
            {
                Some((binary, version, source)) => {
                    Ok(ResolvedRuntime { binary, version, source, via: "pin" })
                }
                None => Err(ResolveError::Invalid(format!(
                    "version {wanted:?} of {runtime} is not installed; install it with `runtimes.install`"
                ))),
            };
        }
        if let Some(default) = defaults.iter().find(|d| d.runtime == runtime) {
            return resolve_default(installs, detected, companions, runtime, default);
        }
        return resolve_system(installs, detected, runtime);
    }
    if let Some(default) = defaults.iter().find(|d| d.runtime == runtime) {
        return resolve_default(installs, detected, companions, runtime, default);
    }
    resolve_system(installs, detected, runtime)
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
    use std::sync::Arc;

    /// Exclusive temp dir: created with `create_dir` (never reused),
    /// removed on drop, so a panicking test cannot leave a dir with
    /// fake executables behind (M-2). Same pattern as the
    /// `TempDirGuard` in the integration tests.
    struct TempDirGuard {
        path: PathBuf,
    }

    static TEMP_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            for _ in 0..100 {
                let n = TEMP_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let path = std::env::temp_dir()
                    .join(format!("{prefix}-{}-{nanos}-{n}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
                }
            }
            panic!("cannot create an exclusive temp dir for {prefix}");
        }

        fn path(&self) -> &PathBuf {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    fn fake_bin_dir(tag: &str, bins: &[(&str, &str)]) -> TempDirGuard {
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new(&format!("herd-runtime-test-{tag}"));
        let dir = guard.path();
        for (name, output) in bins {
            let path = dir.join(name);
            fs::write(&path, format!("#!/bin/sh\necho {output}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        guard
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
        // Redis and Valkey print `v=`: `Redis server v=8.12.1
        // sha=...`, `Valkey server v=8.0.2 sha=...`.
        assert_eq!(
            extract_version("Redis server v=8.12.1 sha=00000000:0 malloc=libc bits=64").as_deref(),
            Some("8.12.1")
        );
        assert_eq!(
            extract_version("Valkey server v=8.0.2 sha=00000000:0 malloc=libc bits=64").as_deref(),
            Some("8.0.2")
        );
    }

    #[test]
    #[cfg(unix)]
    fn detection_runs_fake_binaries_and_skips_missing_ones() {
        let guard = fake_bin_dir(
            "detect",
            &[
                ("node", "v24.22.1"),
                ("python3", "Python 3.12.3"),
                ("go", "go version go1.22.5 linux/amd64"),
                ("php", "garbage with no version"),
            ],
        );
        let dir = guard.path();
        let found = detect_runtimes_in(std::slice::from_ref(dir));
        let by_name = |name: &str| found.iter().find(|r| r.name == name).cloned();
        assert_eq!(by_name("node").unwrap().version, "24.22.1");
        assert_eq!(by_name("python").unwrap().version, "3.12.3");
        assert_eq!(by_name("go").unwrap().version, "1.22.5");
        // php printed garbage: skipped. npm, rust, ruby, composer absent: skipped.
        assert!(by_name("php").is_none());
        assert!(by_name("npm").is_none());
        assert!(by_name("rust").is_none());
        // M-46: each entry carries the resolved path, while
        // `binary` stays the bare name.
        let node = by_name("node").unwrap();
        assert_eq!(node.binary, "node");
        assert_eq!(
            node.path.as_deref(),
            Some(dir.join("node").to_str().unwrap()),
            "resolved path must be the fake binary, not the bare name"
        );
        assert_eq!(
            by_name("python").unwrap().path.as_deref(),
            Some(dir.join("python3").to_str().unwrap())
        );
    }

    #[test]
    #[cfg(windows)]
    fn find_program_finds_exe_suffix_on_windows() {
        let guard = TempDirGuard::new("herd-runtime-test-exe");
        let dir = guard.path();
        fs::write(dir.join("node.exe"), "fake").unwrap();
        assert_eq!(find_program("node", std::slice::from_ref(dir)), Some(dir.join("node.exe")));
        // An exact match still wins over the `.exe` fallback.
        fs::write(dir.join("node"), "fake").unwrap();
        assert_eq!(find_program("node", std::slice::from_ref(dir)), Some(dir.join("node")));
        assert!(find_program("missing", std::slice::from_ref(dir)).is_none());
    }

    #[test]
    #[cfg(windows)]
    fn find_program_finds_npm_cmd_on_windows() {
        // M-1: Node on Windows usually ships only `npm.cmd`, so
        // `find_program("npm", ...)` must resolve it.
        let guard = TempDirGuard::new("herd-runtime-test-npm-cmd");
        let dir = guard.path();
        fs::write(dir.join("npm.cmd"), "@echo 10.9.4").unwrap();
        assert_eq!(find_program("npm", std::slice::from_ref(dir)), Some(dir.join("npm.cmd")));
        // The `.cmd` probe is npm-only: a stray `foo.cmd` must not
        // make `foo` resolve.
        fs::write(dir.join("foo.cmd"), "@echo 1.0.0").unwrap();
        assert!(find_program("foo", std::slice::from_ref(dir)).is_none());
        // And `.exe` still wins over `.cmd` for npm.
        fs::write(dir.join("npm.exe"), "fake").unwrap();
        assert_eq!(find_program("npm", std::slice::from_ref(dir)), Some(dir.join("npm.exe")));
    }

    #[test]
    #[cfg(windows)]
    fn detection_runs_npm_cmd_on_windows() {
        // M-1: resolving `npm.cmd` is only half the fix; the probe
        // must also run it (via `cmd /C`, since CreateProcess
        // cannot spawn a `.cmd` directly) and parse its version.
        let guard = TempDirGuard::new("herd-runtime-test-npm-detect");
        let dir = guard.path();
        fs::write(dir.join("npm.cmd"), "@echo 10.9.4").unwrap();
        let found = detect_runtimes_in(std::slice::from_ref(dir));
        let npm = found.iter().find(|r| r.name == "npm").expect("npm.cmd should be detected");
        assert_eq!(npm.version, "10.9.4");
        assert_eq!(npm.binary, "npm");
        assert_eq!(npm.path.as_deref(), Some(dir.join("npm.cmd").to_str().unwrap()));
    }

    #[test]
    #[cfg(windows)]
    fn detection_skips_missing_binaries_on_windows() {
        let guard = TempDirGuard::new("herd-runtime-test-empty");
        let dir = guard.path();
        assert!(detect_runtimes_in(std::slice::from_ref(dir)).is_empty());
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
        let guard = TempDirGuard::new("herd-runtime-test-rustup-query");
        let dir = guard.path();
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
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn collect_drain_honours_deadline_with_a_full_queue() {
        // R2A-26: with grace 0 and a chunk already queued, the old
        // code called recv_timeout(0), got the chunk, and kept
        // going; a deadline-respecting collect returns nothing.
        let (tx, rx) = mpsc::channel();
        tx.send(vec![b'x'; 8]).unwrap();
        let cancel = AtomicBool::new(false);
        let staged = Arc::new(Mutex::new(Vec::new()));
        let out = collect_drain(rx, Duration::from_millis(0), &cancel, &staged);
        assert!(out.is_empty(), "collect_drain ignored a zero deadline: kept {} bytes", out.len());
        assert!(cancel.load(Ordering::Relaxed), "collect_drain must set the cancel flag");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn collect_drain_stops_at_deadline_while_writer_floods() {
        // R2A-26, timing form: a writer that keeps the queue
        // non-empty must not extend the grace period.
        // C-1: the producer is bounded (`sync_channel(16)`) and
        // the retained output is capped at DRAIN_CAP_BYTES, so
        // the flood cannot grow memory without bound either in
        // the channel queue or in `out`.
        let (tx, rx) = mpsc::sync_channel(16);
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
        let cancel = AtomicBool::new(false);
        let staged = Arc::new(Mutex::new(Vec::new()));
        let out = collect_drain(rx, Duration::from_millis(200), &cancel, &staged);
        let elapsed = start.elapsed();
        assert!(
            out.len() <= DRAIN_CAP_BYTES,
            "collect_drain retained {} bytes under flood, cap is {DRAIN_CAP_BYTES}",
            out.len()
        );
        // Dropping `rx` when `collect_drain` returns is what
        // stops the writer: its next send fails and the thread
        // exits. (`out` is a `Vec<u8>`, not a receiver.)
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
        let guard = TempDirGuard::new("herd-runtime-test-flood");
        let dir = guard.path();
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
            Ok("1.2.3")
        );
    }

    /// True when `pid` has no /proc entry at all. Strict: unlike
    /// `proc_gone_or_zombie`, a zombie (state `Z`) does NOT
    /// count, because a direct child must have been reaped by
    /// the probe's `wait()`; a lingering zombie means the reap
    /// did not happen.
    #[cfg(target_os = "linux")]
    fn proc_gone(pid: u32) -> bool {
        !Path::new(&format!("/proc/{pid}")).exists()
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
        let guard = TempDirGuard::new("herd-runtime-test-hang");
        let dir = guard.path();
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
        assert_eq!(run_version(&spec, &script), Err(VersionProbeError::TimedOut));
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(15), "probe took {elapsed:?}");
        assert!(elapsed >= Duration::from_secs(4), "probe returned too fast: {elapsed:?}");
        // The child must be gone, not just detached: no /proc entry
        // left, which also rules out an unreaped zombie. A zombie
        // would mean the probe's `wait()` did not reap it, so the
        // strict `proc_gone` applies here (C-2); the zombie-tolerant
        // helper is only for the grandchild test, where init does
        // the reaping.
        let pid: u32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        assert!(proc_gone(pid), "hanging child {pid} still alive (or unreaped zombie)");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn version_probe_returns_despite_grandchild_holding_stdout() {
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-runtime-test-grandchild");
        let dir = guard.path();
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
        assert_eq!(run_version(&spec, &script).as_deref(), Ok("1.2.3"));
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
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn version_probe_returns_despite_detached_helper_holding_stdout() {
        // R1 (PR #38 review): the grandchild test above covers a
        // helper in the child's process group, which the group
        // kill ends (EOF follows, the drain flushes). A helper
        // that escapes the group with `setsid` survives the kill,
        // so the pipe never reaches EOF and the version text the
        // child already printed sits in the drain's staging
        // buffer. The drain must flush partial output while the
        // writer is idle, before the 1 s grace expires, or the
        // probe reports no version.
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-runtime-test-detached");
        let dir = guard.path();
        let script = dir.join("wrapper");
        // No redirection on the setsid sleep: it must inherit
        // the pipe, or there is no held-open stdout to test.
        // The sleep outlives the probe by design (it is outside
        // the killed group) and exits on its own after 10 s, so
        // the test does not assert it is gone.
        fs::write(&script, "#!/bin/sh\nsetsid sleep 10 &\necho v1.2.3\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let spec = RuntimeSpec {
            name: "wrap",
            display: "Wrap",
            binary: "wrapper",
            version_args: &["--version"],
        };
        let start = std::time::Instant::now();
        assert_eq!(run_version(&spec, &script).as_deref(), Ok("1.2.3"));
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(10), "probe took {elapsed:?}");
    }

    #[test]
    fn install_plan_only_delegates_rust_to_rustup() {
        let mut env = InstallEnv::test("linux");
        env.rustup_present = true;
        assert_eq!(
            install_plan("rust", Some("1.85.0"), env).unwrap(),
            InstallAction::ViaRustup { toolchain: "1.85.0".into() }
        );
        assert_eq!(
            install_plan("rust", None, env).unwrap(),
            InstallAction::ViaRustup { toolchain: "stable".into() }
        );
        assert_eq!(
            install_plan("rust", Some("nightly"), env).unwrap(),
            InstallAction::ViaRustup { toolchain: "nightly".into() }
        );
        // Rust without rustup: clear error, no attempt.
        let no_rustup = InstallEnv::test("linux");
        let err = install_plan("rust", None, no_rustup).unwrap_err();
        assert!(err.contains("rustup is not installed"), "{err}");
        // Bad toolchain name.
        assert!(install_plan("rust", Some("banana"), env).is_err());
        // M-3: the descriptor must be whole. `extract_version`
        // finds a version token anywhere, so "release 1.85.0"
        // used to pass and reach rustup verbatim.
        assert!(install_plan("rust", Some("release 1.85.0"), env).is_err());
        assert!(install_plan("rust", Some("v1.85.0"), env).is_err());
        assert!(install_plan("rust", Some("1.85.0 "), env).is_err());
        assert!(install_plan("rust", Some("1.85.0.1"), env).is_err());
        assert!(install_plan("rust", Some(""), env).is_err());
        assert!(install_plan("rust", Some("nightly-2025-01-01"), env).is_err());
        // Two-part versions are still fine.
        assert_eq!(
            install_plan("rust", Some("1.85"), env).unwrap(),
            InstallAction::ViaRustup { toolchain: "1.85".into() }
        );
        assert_eq!(
            install_plan("rust", Some("beta"), env).unwrap(),
            InstallAction::ViaRustup { toolchain: "beta".into() }
        );
        // Everything else: unsupported, with a manual hint.
        assert!(install_plan("go", None, env).unwrap_err().contains("go.dev"));
        // Unknown runtime name.
        let err = install_plan("zig", None, env).unwrap_err();
        assert!(err.contains("unknown runtime"), "{err}");
    }

    #[test]
    fn install_plan_node_archive_on_every_os() {
        for os in ["linux", "macos", "windows"] {
            let env = InstallEnv::test(os);
            assert_eq!(
                install_plan("node", Some("22"), env).unwrap(),
                InstallAction::ViaNodeArchive { requested: "22".into() }
            );
            assert_eq!(
                install_plan("node", Some("22.23.5"), env).unwrap(),
                InstallAction::ViaNodeArchive { requested: "22.23.5".into() }
            );
            // No version means the default LTS major.
            assert_eq!(
                install_plan("node", None, env).unwrap(),
                InstallAction::ViaNodeArchive { requested: "22".into() }
            );
        }
    }

    #[test]
    fn install_plan_node_rejects_non_lts_versions() {
        let env = InstallEnv::test("linux");
        // EOL majors, non-LTS majors, two-part versions, junk.
        for bad in ["16", "18", "21", "25", "22.23", "banana", "22.x", "v22", "22.23.5.1"] {
            assert!(install_plan("node", Some(bad), env).is_err(), "{bad}");
        }
    }

    #[test]
    fn install_plan_php_windows_uses_zip() {
        let env = InstallEnv::test("windows");
        assert_eq!(
            install_plan("php", Some("8.3"), env).unwrap(),
            InstallAction::ViaPhpZip { requested: "8.3".into() }
        );
        assert_eq!(
            install_plan("php", Some("8.3.37"), env).unwrap(),
            InstallAction::ViaPhpZip { requested: "8.3.37".into() }
        );
        // No version means the default global minor.
        assert_eq!(
            install_plan("php", None, env).unwrap(),
            InstallAction::ViaPhpZip { requested: "8.4".into() }
        );
    }

    #[test]
    fn install_plan_php_macos_delegates_to_brew() {
        let mut env = InstallEnv::test("macos");
        env.brew_present = true;
        assert_eq!(
            install_plan("php", Some("8.3"), env).unwrap(),
            InstallAction::ViaSystemManager {
                manager: SystemManager::Brew,
                package: "php@8.3".into(),
                requested: "8.3".into(),
            }
        );
        // A full version still installs the minor's formula.
        assert_eq!(
            install_plan("php", Some("8.3.37"), env).unwrap(),
            InstallAction::ViaSystemManager {
                manager: SystemManager::Brew,
                package: "php@8.3".into(),
                requested: "8.3.37".into(),
            }
        );
        // Without Homebrew: a clear error, no download attempt.
        let no_brew = InstallEnv::test("macos");
        let err = install_plan("php", Some("8.3"), no_brew).unwrap_err();
        assert!(err.contains("brew.sh"), "{err}");
    }

    #[test]
    fn install_plan_php_linux_delegates_to_apt_then_dnf() {
        let mut apt = InstallEnv::test("linux");
        apt.apt_present = true;
        assert_eq!(
            install_plan("php", Some("8.3"), apt).unwrap(),
            InstallAction::ViaSystemManager {
                manager: SystemManager::Apt,
                package: "php8.3".into(),
                requested: "8.3".into(),
            }
        );
        let mut dnf = InstallEnv::test("linux");
        dnf.dnf_present = true;
        assert_eq!(
            install_plan("php", Some("8.4"), dnf).unwrap(),
            InstallAction::ViaSystemManager {
                manager: SystemManager::Dnf,
                package: "php".into(),
                requested: "8.4".into(),
            }
        );
        // Neither manager: a clear error, no download attempt.
        let neither = InstallEnv::test("linux");
        let err = install_plan("php", Some("8.3"), neither).unwrap_err();
        assert!(err.contains("apt or dnf"), "{err}");
    }

    #[test]
    fn install_plan_php_rejects_out_of_catalog() {
        let env = InstallEnv::test("windows");
        // 7.4 is EOL, 8.6 is too new for the catalog, 8.10 is not a minor.
        for bad in ["7.4", "8.6", "8.10", "8.3.x", "banana", "8"] {
            assert!(install_plan("php", Some(bad), env).is_err(), "{bad}");
        }
    }

    #[test]
    fn install_dir_and_binary_paths() {
        let config = Path::new("/cfg");
        assert_eq!(runtimes_root(config), PathBuf::from("/cfg/runtimes"));
        assert_eq!(
            install_dir(config, "node", "22.23.5"),
            PathBuf::from("/cfg/runtimes/node/22.23.5")
        );
        let node_dir = install_dir(config, "node", "22.23.5");
        let php_dir = install_dir(config, "php", "8.3.37");
        #[cfg(unix)]
        {
            assert_eq!(
                binary_path_for_install(SOURCE_NODE_ARCHIVE, "node", &node_dir),
                node_dir.join("bin").join("node")
            );
            assert_eq!(
                bin_dir_for_install(SOURCE_NODE_ARCHIVE, "node", &node_dir),
                node_dir.join("bin")
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(
                binary_path_for_install(SOURCE_NODE_ARCHIVE, "node", &node_dir),
                node_dir.join("node.exe")
            );
        }
        assert_eq!(
            binary_path_for_install(SOURCE_PHP_ZIP, "php", &php_dir),
            php_dir.join(if cfg!(windows) { "php.exe" } else { "php" })
        );
        // A system-manager row stores the bin dir itself.
        let brew_bin = PathBuf::from("/opt/homebrew/Cellar/php@8.3/8.3.37/bin");
        assert_eq!(
            binary_path_for_install(SOURCE_SYSTEM_MANAGER, "php", &brew_bin),
            brew_bin.join(if cfg!(windows) { "php.exe" } else { "php" })
        );
        assert_eq!(bin_dir_for_install(SOURCE_SYSTEM_MANAGER, "php", &brew_bin), brew_bin);
    }

    #[test]
    fn herd_search_dirs_orders_herd_first_newest_first() {
        // The PATH override is process-global: hold the lock so
        // no other override test runs concurrently (a poisoned
        // lock from a panicking test is still usable).
        let _path_lock = TEST_PATH_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        // Clears the override on drop, so a failing assert cannot
        // poison later tests with a replaced PATH.
        struct PathOverrideGuard;
        impl Drop for PathOverrideGuard {
            fn drop(&mut self) {
                set_test_path_override(None);
            }
        }
        // The system PATH is replaced, so the tail is deterministic.
        set_test_path_override(Some(vec![PathBuf::from("/usr/bin")]));
        let _guard = PathOverrideGuard;
        let installs = vec![
            RuntimeInstall {
                runtime: "node".into(),
                version: "22.23.5".into(),
                path: "/cfg/runtimes/node/22.23.5".into(),
                source: SOURCE_NODE_ARCHIVE.into(),
                installed_at: 1,
            },
            RuntimeInstall {
                runtime: "php".into(),
                version: "8.3.37".into(),
                path: "/usr/bin".into(),
                source: SOURCE_SYSTEM_MANAGER.into(),
                installed_at: 2,
            },
        ];
        let dirs = herd_search_dirs(&installs);
        // Newest install first (php, then node), then the system PATH.
        assert_eq!(dirs[0], PathBuf::from("/usr/bin"));
        #[cfg(unix)]
        assert_eq!(dirs[1], PathBuf::from("/cfg/runtimes/node/22.23.5/bin"));
        #[cfg(windows)]
        assert_eq!(dirs[1], PathBuf::from("/cfg/runtimes/node/22.23.5"));
        // /usr/bin appears once even though the php row and the
        // system PATH both point at it.
        assert_eq!(dirs.iter().filter(|d| d.as_path() == Path::new("/usr/bin")).count(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn failing_probe_output_is_not_a_version() {
        // M-4: a probe that prints `2.0.0` and then exits 1 is
        // not installed; its output must not be reported.
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-runtime-test-fail-probe");
        let dir = guard.path();
        let script = dir.join("failbin");
        fs::write(&script, "#!/bin/sh\necho v2.0.0\nexit 1\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let spec = RuntimeSpec {
            name: "fail",
            display: "Fail",
            binary: "failbin",
            version_args: &["--version"],
        };
        assert_eq!(run_version(&spec, &script), Err(VersionProbeError::NonZeroExit));
        assert!(detect_runtimes_in(std::slice::from_ref(dir)).iter().all(|r| r.name != "fail"));
        // Same script, exit 0: the version is reported.
        fs::write(&script, "#!/bin/sh\necho v2.0.0\n").unwrap();
        assert_eq!(run_version(&spec, &script).as_deref(), Ok("2.0.0"));
    }

    /// Round 10 (F13): the probe used to collapse every failure
    /// into `None`, so a caller could not tell a binary that
    /// exits non-zero from one that starved under load. The
    /// reason is now returned.
    #[test]
    #[cfg(unix)]
    fn version_probe_reports_why_it_failed() {
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-runtime-test-probe-reasons");
        let dir = guard.path();
        let spec = RuntimeSpec {
            name: "reason",
            display: "Reason",
            binary: "reasonbin",
            version_args: &["--version"],
        };
        let script = dir.join("reasonbin");
        // Exit non-zero: the output may look like a version, but
        // it is a failure message, not a version.
        fs::write(&script, "#!/bin/sh\necho v2.0.0\nexit 1\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(run_version(&spec, &script), Err(VersionProbeError::NonZeroExit));
        // Exit zero with no parseable version.
        fs::write(&script, "#!/bin/sh\necho \"not a version\"\n").unwrap();
        assert_eq!(run_version(&spec, &script), Err(VersionProbeError::NoVersion));
        // Present but not executable: the spawn itself fails.
        fs::write(&script, "#!/bin/sh\necho v2.0.0\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(run_version(&spec, &script), Err(VersionProbeError::Spawn(_))));
    }

    /// Round 10 (F13): a probe that outlives the 5 s worker
    /// deadline reports a timeout, not a silent absence.
    #[test]
    #[cfg(unix)]
    fn version_probe_reports_a_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-runtime-test-probe-timeout");
        let dir = guard.path();
        let script = dir.join("slowbin");
        // `exec` makes the script process itself the sleeper, so
        // killing its pid kills the sleep instead of orphaning it.
        fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let spec = RuntimeSpec {
            name: "slow",
            display: "Slow",
            binary: "slowbin",
            version_args: &["--version"],
        };
        let start = std::time::Instant::now();
        assert_eq!(run_version(&spec, &script), Err(VersionProbeError::TimedOut));
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_secs(4), "probe returned too fast: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(15), "probe took {elapsed:?}");
    }

    /// Round 10 (F13): a probe that fails for a transient reason
    /// (here: a first call slower than the 5 s deadline) is
    /// retried once, so a starved first attempt does not fail
    /// the install.
    #[test]
    #[cfg(unix)]
    fn version_probe_retries_once_after_a_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-runtime-test-probe-retry");
        let dir = guard.path();
        let marker = dir.join("slow-once");
        let script = dir.join("php");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ -f {} ]; then echo \"PHP 8.3.37 (cli)\"; else touch {}; exec sleep 30; fi\n",
                marker.display(),
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(probe_runtime_version("php", dir), Ok(Some("8.3.37".to_string())));
    }

    /// A reader that never runs dry: every `read` returns a full
    /// buffer of `x`. Models a helper flooding a pipe past the cap.
    struct FloodReader;

    impl io::Read for FloodReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            buf.fill(b'x');
            Ok(buf.len())
        }
    }

    /// True when `handle` finishes within `limit`, polling instead
    /// of blocking on `join` so a leaked drain thread fails the
    /// test instead of hanging it.
    fn thread_finishes(handle: std::thread::JoinHandle<()>, limit: Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        while std::time::Instant::now() < deadline {
            if handle.is_finished() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        handle.is_finished()
    }

    #[test]
    fn drain_pipe_stops_when_the_receiver_is_dropped_past_the_cap() {
        // R3N-9: past the 64 KiB cap the old drain loop never
        // called `send`, so dropping the receiver (collection
        // ended) was never observed and the thread drained a
        // flooding helper forever.
        let (tx, rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
        let cancel = Arc::new(AtomicBool::new(false));
        let drain_cancel = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            drain_pipe(FloodReader, tx, drain_cancel, Arc::new(Mutex::new(Vec::new())))
        });
        // Let the drain pass the cap first: it must be in the
        // discard branch when the receiver goes away.
        std::thread::sleep(Duration::from_millis(200));
        drop(rx);
        assert!(
            thread_finishes(handle, Duration::from_secs(2)),
            "drain thread kept draining a flooding pipe after its receiver was dropped"
        );
        drop(cancel);
    }

    #[test]
    fn drain_pipe_stops_when_cancel_is_set_past_the_cap() {
        // R3N-9, flag form: `collect_drain` sets the flag when it
        // returns, and the drain must stop even while the writer
        // keeps the pipe full.
        let (tx, rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
        let cancel = Arc::new(AtomicBool::new(false));
        let drain_cancel = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            drain_pipe(FloodReader, tx, drain_cancel, Arc::new(Mutex::new(Vec::new())))
        });
        std::thread::sleep(Duration::from_millis(200));
        cancel.store(true, Ordering::Relaxed);
        assert!(
            thread_finishes(handle, Duration::from_secs(2)),
            "drain thread ignored the cancel flag past the output cap"
        );
        drop(rx);
    }

    #[test]
    fn drain_pipe_never_blocks_or_grows_past_the_cap_on_a_bounded_channel() {
        // C1: past the 64 KiB cap the old drain sent one
        // zero-length probe per read into an unbounded channel, so
        // a flooding writer grew the queue without bound for the
        // whole timeout (600 s for a database init). With a bounded
        // channel the probes must use `try_send`: a blocking send
        // would stall the drain on the full channel and never see
        // the cancel flag, and an unbounded channel would queue
        // thousands of probes in 200 ms.
        let (tx, rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
        let cancel = Arc::new(AtomicBool::new(false));
        let drain_cancel = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            drain_pipe(FloodReader, tx, drain_cancel, Arc::new(Mutex::new(Vec::new())))
        });
        std::thread::sleep(Duration::from_millis(200));
        cancel.store(true, Ordering::Relaxed);
        assert!(
            thread_finishes(handle, Duration::from_secs(2)),
            "drain thread blocked on a full bounded channel past the output cap"
        );
        let queued = rx.try_iter().count();
        assert!(
            queued <= DRAIN_CHANNEL_BOUND,
            "drain queued {queued} chunks past the cap, bound is {DRAIN_CHANNEL_BOUND}"
        );
    }

    /// A chatty writer: a few bytes per read, forever. A real pipe
    /// read returns whatever is available, often one short line.
    struct ShortReader;

    impl io::Read for ShortReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(7);
            buf[..n].fill(b'x');
            Ok(n)
        }
    }

    #[test]
    fn drain_pipe_coalesces_short_reads_and_never_blocks_on_a_bounded_channel() {
        // F8: reads below the 8 KiB buffer used to be sent one chunk
        // each with a blocking send, so 33 short reads filled the
        // 32-slot channel while the collector was not reading yet,
        // and the drain stalled forever. With coalescing, sends
        // happen only for full 8 KiB chunks plus one EOF flush, so
        // the queue stays bounded and the drain always observes
        // cancel.
        let (tx, rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
        let cancel = Arc::new(AtomicBool::new(false));
        let drain_cancel = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            drain_pipe(ShortReader, tx, drain_cancel, Arc::new(Mutex::new(Vec::new())))
        });
        std::thread::sleep(Duration::from_millis(200));
        cancel.store(true, Ordering::Relaxed);
        assert!(
            thread_finishes(handle, Duration::from_secs(2)),
            "drain thread blocked on a full bounded channel on short reads"
        );
        let queued = rx.try_iter().count();
        assert!(
            queued <= DRAIN_CHANNEL_BOUND,
            "drain queued {queued} chunks on short reads, bound is {DRAIN_CHANNEL_BOUND}"
        );
    }

    /// A writer that idles between short writes, then floods: a
    /// version command that prints a line, pauses, prints more,
    /// then dumps a long tail. The idle gaps surface as
    /// WouldBlock, so the drain flushes a small partial chunk on
    /// each one; the flood then fills a full 8 KiB chunk, which
    /// the drain sends with a blocking send.
    struct BurstyFloodReader {
        reads: usize,
        /// Set once phase 2 has produced all 8 full chunks (reads
        /// past 128), so the test can wait for the work instead of
        /// a fixed sleep.
        done: Arc<AtomicBool>,
    }

    impl io::Read for BurstyFloodReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.reads > 128 {
                self.done.store(true, Ordering::Relaxed);
            }
            // Phase 1 (first 120 reads): one short write, then an
            // idle gap. 60 gaps is far past the 23-chunk reserve
            // for idle flushes: without the reserve the 32-slot
            // channel fills with small chunks and the full-chunk
            // send in phase 2 stalls on it.
            if self.reads <= 120 && self.reads.is_multiple_of(2) {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "idle"));
            }
            if self.reads <= 120 {
                // Phase 1 data read: a short write that stages as
                // a partial, flushed on the following idle gap.
                // (The size matters here: a full-buffer read would
                // send a full chunk at once and leave nothing
                // staged to flush.)
                let n = buf.len().min(7);
                buf[..n].fill(b'x');
                return Ok(n);
            }
            // Phase 2: flood without gaps, a full buffer per read,
            // so the 8 full chunks land in 8 reads. (Short 7-byte
            // reads here made the test timing-bound: ~9500 reads
            // to fill the cap, too slow on a loaded runner.)
            let n = buf.len();
            buf[..n].fill(b'x');
            Ok(n)
        }
    }

    #[test]
    fn drain_pipe_flushes_idle_partials_without_growing_past_the_bound() {
        // R1: the WouldBlock flush must not reopen the F8 hole.
        // The drain stops flushing idle partials once the reserve
        // for full chunks + the EOF flush is reached, so a bursty
        // idle writer cannot fill the channel with small chunks
        // and stall a later full-chunk send; the drain still
        // observes cancel and the queue stays bounded.
        let (tx, rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
        let cancel = Arc::new(AtomicBool::new(false));
        let drain_cancel = Arc::clone(&cancel);
        let flood_done = Arc::new(AtomicBool::new(false));
        let reader_done = Arc::clone(&flood_done);
        let handle = std::thread::spawn(move || {
            drain_pipe(
                BurstyFloodReader { reads: 0, done: reader_done },
                tx,
                drain_cancel,
                Arc::new(Mutex::new(Vec::new())),
            )
        });
        // Wait for the reader to signal that phase 2 has produced
        // all 8 full chunks, instead of a fixed sleep: the 60 x
        // 10 ms WouldBlock sleeps in phase 1 overshoot on a loaded
        // runner, so a fixed wait can cancel before phase 2 (a
        // 1500 ms wait was already too short on macOS CI, and
        // 4000 ms is only a bigger guess). The short grace is for
        // the drain to settle after the last send, not a timing
        // dependency: the 8 full chunks are already queued when
        // the flag is set.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !flood_done.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            flood_done.load(Ordering::Relaxed),
            "bursty reader did not finish phase 2 within 30 s"
        );
        std::thread::sleep(Duration::from_millis(200));
        cancel.store(true, Ordering::Relaxed);
        assert!(
            thread_finishes(handle, Duration::from_secs(2)),
            "drain thread blocked on a full bounded channel on bursty idle reads"
        );
        let queued: Vec<Vec<u8>> = rx.try_iter().collect();
        assert!(
            queued.len() <= DRAIN_CHANNEL_BOUND,
            "drain queued {} chunks on bursty idle reads, bound is {DRAIN_CHANNEL_BOUND}",
            queued.len()
        );
        // The count alone cannot prove the flushes landed: past
        // the cap the drain also queues zero-length probes, so a
        // drain that never flushed still shows 32 chunks. The
        // bytes prove it: without idle flushes the queue holds
        // exactly the 8 full chunks (DRAIN_CAP_BYTES, probes are
        // empty); with them it holds the cap plus the 23 small
        // partials (23 x 7 bytes) that arrived before the flood.
        let bytes: usize = queued.iter().map(|chunk| chunk.len()).sum();
        assert!(
            bytes > DRAIN_CAP_BYTES,
            "drain queued only {bytes} bytes on bursty idle reads: the idle flushes did not land"
        );
    }

    /// A helper that prints one partial line and then holds the
    /// pipe open without EOF and without ever going idle: on
    /// non-Unix the pipe read blocks, so the WouldBlock idle
    /// flush never fires and the drain sits in `read` when the
    /// grace expires.
    struct BlockingReader {
        data: Vec<u8>,
        pos: usize,
        read_done: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }

    impl io::Read for BlockingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos < self.data.len() {
                let n = (self.data.len() - self.pos).min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                self.read_done.store(true, Ordering::Relaxed);
                return Ok(n);
            }
            // No EOF, no WouldBlock: park until the test releases
            // us, then report EOF so the drain can exit.
            while !self.release.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(0)
        }
    }

    #[test]
    fn collect_drain_recovers_staged_partial_when_grace_expires_without_eof() {
        // R2-3/R2-4: a partial chunk the drain already read must
        // not be lost when the grace expires without EOF. On the
        // old code the drain drops `staged` on the cancel-break,
        // so this returns empty; after the fix the collector takes
        // the staged remainder.
        let data = b"herd 1.2.3\n".to_vec();
        let read_done = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let reader = BlockingReader {
            data: data.clone(),
            pos: 0,
            read_done: Arc::clone(&read_done),
            release: Arc::clone(&release),
        };
        let (tx, rx) = mpsc::sync_channel(DRAIN_CHANNEL_BOUND);
        let cancel = Arc::new(AtomicBool::new(false));
        let drain_cancel = Arc::clone(&cancel);
        let staged = Arc::new(Mutex::new(Vec::new()));
        let drain_staged = Arc::clone(&staged);
        let handle = std::thread::spawn(move || drain_pipe(reader, tx, drain_cancel, drain_staged));
        // Wait until the drain has read (and staged) the partial.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !read_done.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(read_done.load(Ordering::Relaxed), "drain never read the partial chunk");
        let out = collect_drain(rx, Duration::from_millis(100), &cancel, &staged);
        release.store(true, Ordering::Relaxed);
        assert_eq!(out, data, "staged partial lost when grace expired without EOF");
        assert!(
            thread_finishes(handle, Duration::from_secs(2)),
            "drain thread stuck after release"
        );
    }

    /// A registry row whose binary exists on disk, so the
    /// resolver's `is_file` check passes.
    fn install_row(dir: &Path, runtime: &str, version: &str, source: &str) -> RuntimeInstall {
        let row_dir = dir.join(runtime).join(version);
        let binary = binary_path_for_install(source, runtime, &row_dir);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::write(&binary, "fake").unwrap();
        RuntimeInstall {
            runtime: runtime.to_string(),
            version: version.to_string(),
            path: row_dir.to_string_lossy().into_owned(),
            source: source.to_string(),
            installed_at: 1_700_000_000,
        }
    }

    fn detected_info(name: &str, version: &str, path: &str) -> RuntimeInfo {
        RuntimeInfo {
            name: name.to_string(),
            display: name.to_string(),
            binary: name.to_string(),
            path: Some(path.to_string()),
            version: version.to_string(),
        }
    }

    fn pin_for(path: &str, runtime: &str, version: Option<&str>) -> RuntimePin {
        RuntimePin {
            path: path.to_string(),
            runtime: runtime.to_string(),
            version: version.map(str::to_string),
        }
    }

    fn default_for(runtime: &str, version: &str) -> RuntimeDefault {
        RuntimeDefault { runtime: runtime.to_string(), version: version.to_string() }
    }

    #[test]
    fn resolve_pin_prefers_exact_herd_row_over_system() {
        let guard = TempDirGuard::new("herd-resolve-pin-herd");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let detected = vec![detected_info("node", "20.0.0", "/usr/bin/node")];
        let pin = pin_for("/srv/web", "node", Some("22.23.5"));
        let resolved =
            resolve_runtime_for_project(&[row], &[], Some(&pin), &detected, &[], "node").unwrap();
        assert_eq!(resolved.via, "pin");
        assert_eq!(resolved.source, "herd");
        assert_eq!(resolved.version, "22.23.5");
        assert_eq!(
            resolved.binary,
            binary_path_for_install(SOURCE_NODE_ARCHIVE, "node", &dir.join("node").join("22.23.5"))
        );
    }

    #[test]
    fn resolve_pin_falls_back_to_system_version() {
        let detected = vec![detected_info("node", "20.0.0", "/usr/bin/node")];
        let pin = pin_for("/srv/web", "node", Some("20.0.0"));
        let resolved =
            resolve_runtime_for_project(&[], &[], Some(&pin), &detected, &[], "node").unwrap();
        assert_eq!(resolved.via, "pin");
        assert_eq!(resolved.source, "system");
        assert_eq!(resolved.version, "20.0.0");
        assert_eq!(resolved.binary, PathBuf::from("/usr/bin/node"));
    }

    #[test]
    fn resolve_pin_missing_version_is_an_error_not_a_fallback() {
        let detected = vec![detected_info("node", "20.0.0", "/usr/bin/node")];
        let pin = pin_for("/srv/web", "node", Some("99.99.99"));
        let error = resolve_runtime_for_project(&[], &[], Some(&pin), &detected, &[], "node")
            .unwrap_err()
            .message()
            .to_string();
        assert!(error.contains("runtimes.install"), "{error}");
        assert!(!error.contains("20.0.0"), "must not fall back to 20.0.0: {error}");
    }

    #[test]
    fn resolve_pin_prefix_matches_one_row() {
        let guard = TempDirGuard::new("herd-resolve-pin-prefix");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let pin = pin_for("/srv/web", "node", Some("22"));
        let resolved =
            resolve_runtime_for_project(&[row], &[], Some(&pin), &[], &[], "node").unwrap();
        assert_eq!(resolved.via, "pin");
        assert_eq!(resolved.version, "22.23.5");
    }

    #[test]
    fn resolve_pin_prefix_ambiguity_is_an_error() {
        let guard = TempDirGuard::new("herd-resolve-pin-ambig");
        let dir = guard.path();
        let rows = vec![
            install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE),
            install_row(dir, "node", "22.22.0", SOURCE_NODE_ARCHIVE),
        ];
        let pin = pin_for("/srv/web", "node", Some("22"));
        let error = resolve_runtime_for_project(&rows, &[], Some(&pin), &[], &[], "node")
            .unwrap_err()
            .message()
            .to_string();
        assert!(error.contains("22.23.5") && error.contains("22.22.0"), "{error}");
    }

    #[test]
    fn resolve_versionless_pin_uses_default() {
        let guard = TempDirGuard::new("herd-resolve-pin-none");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let defaults = vec![default_for("node", "22")];
        let pin = pin_for("/srv/web", "node", None);
        let resolved =
            resolve_runtime_for_project(&[row], &defaults, Some(&pin), &[], &[], "node").unwrap();
        assert_eq!(resolved.via, "default");
        assert_eq!(resolved.source, "herd");
        assert_eq!(resolved.version, "22.23.5");
    }

    #[test]
    fn resolve_no_pin_uses_default() {
        let guard = TempDirGuard::new("herd-resolve-no-pin");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let defaults = vec![default_for("node", "22")];
        let resolved =
            resolve_runtime_for_project(&[row], &defaults, None, &[], &[], "node").unwrap();
        assert_eq!(resolved.via, "default");
        assert_eq!(resolved.version, "22.23.5");
    }

    #[test]
    fn resolve_no_pin_no_default_uses_system() {
        let detected = vec![detected_info("node", "20.0.0", "/usr/bin/node")];
        let resolved = resolve_runtime_for_project(&[], &[], None, &detected, &[], "node").unwrap();
        assert_eq!(resolved.via, "system");
        assert_eq!(resolved.source, "system");
        assert_eq!(resolved.version, "20.0.0");
    }

    #[test]
    fn resolve_nothing_is_an_error_naming_install() {
        let error = resolve_runtime_for_project(&[], &[], None, &[], &[], "node")
            .unwrap_err()
            .message()
            .to_string();
        assert!(error.contains("runtimes.install"), "{error}");
    }

    #[test]
    fn resolve_default_missing_version_is_an_error() {
        let detected = vec![detected_info("node", "20.0.0", "/usr/bin/node")];
        let defaults = vec![default_for("node", "99.99.99")];
        let error = resolve_runtime_for_project(&[], &defaults, None, &detected, &[], "node")
            .unwrap_err()
            .message()
            .to_string();
        assert!(error.contains("99.99.99"), "{error}");
        assert!(error.contains("runtimes.install"), "{error}");
    }

    #[test]
    fn resolve_row_with_missing_binary_is_an_error() {
        let guard = TempDirGuard::new("herd-resolve-missing-bin");
        let dir = guard.path();
        let row_dir = dir.join("node").join("22.23.5");
        let row = RuntimeInstall {
            runtime: "node".to_string(),
            version: "22.23.5".to_string(),
            path: row_dir.to_string_lossy().into_owned(),
            source: SOURCE_NODE_ARCHIVE.to_string(),
            installed_at: 1_700_000_000,
        };
        let pin = pin_for("/srv/web", "node", Some("22.23.5"));
        let error =
            resolve_runtime_for_project(&[row], &[], Some(&pin), &[], &[], "node").unwrap_err();
        // A recorded install with a gone binary is broken daemon
        // state (-32010), not a caller error.
        assert!(matches!(error, ResolveError::Internal(_)), "{error:?}");
        let error = error.message().to_string();
        assert!(error.contains("missing"), "{error}");
        assert!(error.contains("runtimes.install"), "{error}");
    }

    #[test]
    fn resolve_system_prefix_matches_detected() {
        let detected = vec![detected_info("node", "20.0.0", "/usr/bin/node")];
        let pin = pin_for("/srv/web", "node", Some("20"));
        let resolved =
            resolve_runtime_for_project(&[], &[], Some(&pin), &detected, &[], "node").unwrap();
        assert_eq!(resolved.via, "pin");
        assert_eq!(resolved.source, "system");
        assert_eq!(resolved.version, "20.0.0");
    }

    #[test]
    fn resolve_pin_for_another_runtime_is_ignored() {
        // A Node pin on the project must not steer a PHP
        // resolution: with no PHP default, the system PHP wins.
        let detected = vec![detected_info("php", "8.3.37", "/usr/bin/php")];
        let pin = pin_for("/srv/web", "node", Some("22.23.5"));
        let resolved =
            resolve_runtime_for_project(&[], &[], Some(&pin), &detected, &[], "php").unwrap();
        assert_eq!(resolved.via, "system");
        assert_eq!(resolved.source, "system");
        assert_eq!(resolved.version, "8.3.37");
        assert_eq!(resolved.binary, PathBuf::from("/usr/bin/php"));
        // With a PHP default, the pin falls through to it.
        let guard = TempDirGuard::new("herd-resolve-pin-other-runtime");
        let dir = guard.path();
        let row = install_row(dir, "php", "8.3.37", SOURCE_PHP_ZIP);
        let defaults = vec![default_for("php", "8.3")];
        let resolved =
            resolve_runtime_for_project(&[row], &defaults, Some(&pin), &[], &[], "php").unwrap();
        assert_eq!(resolved.via, "default");
        assert_eq!(resolved.version, "8.3.37");
    }

    /// A fake system-manager PHP install: the binary is a shell
    /// script reporting the given live version, in the bin dir
    /// the registry row points at.
    #[cfg(unix)]
    fn system_manager_php_row(dir: &Path, recorded: &str, live: &str) -> RuntimeInstall {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("fake-bin");
        fs::create_dir_all(&bin).unwrap();
        let php = bin.join("php");
        fs::write(&php, format!("#!/bin/sh\necho \"PHP {live} (cli)\"\n")).unwrap();
        fs::set_permissions(&php, fs::Permissions::from_mode(0o755)).unwrap();
        RuntimeInstall {
            runtime: "php".to_string(),
            version: recorded.to_string(),
            path: bin.to_string_lossy().into_owned(),
            source: SOURCE_SYSTEM_MANAGER.to_string(),
            installed_at: 1_700_000_000,
        }
    }

    #[test]
    #[cfg(unix)]
    fn resolve_system_manager_row_uses_live_version() {
        let guard = TempDirGuard::new("herd-resolve-sysmgr");
        let dir = guard.path();
        let row = system_manager_php_row(dir, "8.3.36", "8.3.37");
        // The stale recorded version is gone, not installed.
        let pin = pin_for("/srv/web", "php", Some("8.3.36"));
        let error = resolve_runtime_for_project(
            std::slice::from_ref(&row),
            &[],
            Some(&pin),
            &[],
            &[],
            "php",
        )
        .unwrap_err();
        assert!(error.message().contains("not installed"), "{error:?}");
        // A prefix pin resolves to the live version.
        let pin = pin_for("/srv/web", "php", Some("8.3"));
        let resolved = resolve_runtime_for_project(
            std::slice::from_ref(&row),
            &[],
            Some(&pin),
            &[],
            &[],
            "php",
        )
        .unwrap();
        assert_eq!(resolved.version, "8.3.37");
        assert_eq!(resolved.source, "herd");
        assert_eq!(resolved.via, "pin");
        // A recorded version the binary still reports resolves.
        let row_live = system_manager_php_row(dir, "8.3.37", "8.3.37");
        let pin = pin_for("/srv/web", "php", Some("8.3.37"));
        let resolved =
            resolve_runtime_for_project(&[row_live], &[], Some(&pin), &[], &[], "php").unwrap();
        assert_eq!(resolved.version, "8.3.37");
        assert_eq!(resolved.source, "herd");
    }

    #[test]
    fn resolve_detected_binary_in_herd_bin_dir_is_herd() {
        let guard = TempDirGuard::new("herd-resolve-detected-source");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        // npm ships inside the Herd Node archive: no row of its
        // own, but its binary lives in the Node row's bin dir.
        // The bin dir comes from `bin_dir_for_install`, not a
        // hard-coded `bin/`: a Node archive is flat on Windows.
        let row_dir = dir.join("node").join("22.23.5");
        let npm_bin = bin_dir_for_install(SOURCE_NODE_ARCHIVE, "node", &row_dir).join("npm");
        let detected = vec![detected_info("npm", "10.9.2", npm_bin.to_str().unwrap())];
        let resolved = resolve_installed_version(&[row], &detected, &[], "npm", "10.9.2")
            .unwrap()
            .expect("npm resolves");
        assert_eq!(resolved.2, "herd");
        // The same version on plain PATH stays "system".
        let detected = vec![detected_info("npm", "10.9.2", "/usr/bin/npm")];
        let resolved = resolve_installed_version(&[], &detected, &[], "npm", "10.9.2")
            .unwrap()
            .expect("npm resolves");
        assert_eq!(resolved.2, "system");
    }

    /// A pin naming a companion binary resolves even when that
    /// binary is absent from PATH: npm ships inside the Herd Node
    /// archive and has no registry row of its own, so the pin
    /// step consults the companion list (binaries detected in
    /// registered bin dirs), not only PATH detection. This is the
    /// case `set_runtime` already accepts (it detects
    /// Herd-aware): without the companion list `runtimes.which`
    /// rejected the same pin as "not installed".
    #[test]
    fn resolve_pin_finds_companion_binary_when_absent_from_path() {
        let guard = TempDirGuard::new("herd-resolve-companion-pin");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let row_dir = dir.join("node").join("22.23.5");
        let npm_bin = bin_dir_for_install(SOURCE_NODE_ARCHIVE, "node", &row_dir).join("npm");
        let companions = vec![detected_info("npm", "10.9.2", npm_bin.to_str().unwrap())];
        let pin = pin_for("/srv/web", "npm", Some("10.9.2"));
        let resolved =
            resolve_runtime_for_project(&[row], &[], Some(&pin), &[], &companions, "npm").unwrap();
        assert_eq!(resolved.binary, npm_bin);
        assert_eq!(resolved.version, "10.9.2");
        assert_eq!(resolved.source, "herd");
        assert_eq!(resolved.via, "pin");
    }

    /// Companions do not leak into the system step: with no pin
    /// and no default, a runtime that exists only as a companion
    /// binary is still "not installed on this machine", not the
    /// system version.
    #[test]
    fn resolve_system_step_ignores_companions() {
        let guard = TempDirGuard::new("herd-resolve-companion-system");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let row_dir = dir.join("node").join("22.23.5");
        let npm_bin = bin_dir_for_install(SOURCE_NODE_ARCHIVE, "node", &row_dir).join("npm");
        let companions = vec![detected_info("npm", "10.9.2", npm_bin.to_str().unwrap())];
        let error =
            resolve_runtime_for_project(&[row], &[], None, &[], &companions, "npm").unwrap_err();
        assert!(error.message().contains("not installed on this machine"), "{}", error.message());
    }

    /// The detected lookup matches by name AND version: with a
    /// companion npm 10.9.2 and a PATH npm 9.8.0, a pin for
    /// 10.9.2 resolves to the companion, and a pin for 9.8.0 to
    /// PATH. (A find by name alone would return the first entry
    /// and fail the version check even though a matching entry
    /// exists in the other list.)
    #[test]
    fn resolve_pin_prefers_version_match_across_companion_and_path() {
        let guard = TempDirGuard::new("herd-resolve-companion-version");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let row_dir = dir.join("node").join("22.23.5");
        let npm_bin = bin_dir_for_install(SOURCE_NODE_ARCHIVE, "node", &row_dir).join("npm");
        let companions = vec![detected_info("npm", "10.9.2", npm_bin.to_str().unwrap())];
        let detected = vec![detected_info("npm", "9.8.0", "/usr/bin/npm")];
        let pin = pin_for("/srv/web", "npm", Some("10.9.2"));
        let resolved = resolve_runtime_for_project(
            std::slice::from_ref(&row),
            &[],
            Some(&pin),
            &detected,
            &companions,
            "npm",
        )
        .unwrap();
        assert_eq!(resolved.binary, npm_bin);
        assert_eq!(resolved.version, "10.9.2");
        let pin = pin_for("/srv/web", "npm", Some("9.8.0"));
        let resolved = resolve_runtime_for_project(
            std::slice::from_ref(&row),
            &[],
            Some(&pin),
            &detected,
            &companions,
            "npm",
        )
        .unwrap();
        assert_eq!(resolved.binary, PathBuf::from("/usr/bin/npm"));
        assert_eq!(resolved.version, "9.8.0");
        assert_eq!(resolved.source, "system");
    }

    /// The same companion lookup backs the `runtimes.use`
    /// validation, which calls `resolve_installed_version`
    /// directly: a default naming a companion version is
    /// installed, not rejected.
    #[test]
    fn resolve_companion_version_via_detected_fallback() {
        let guard = TempDirGuard::new("herd-resolve-companion-use");
        let dir = guard.path();
        let row = install_row(dir, "node", "22.23.5", SOURCE_NODE_ARCHIVE);
        let row_dir = dir.join("node").join("22.23.5");
        let npm_bin = bin_dir_for_install(SOURCE_NODE_ARCHIVE, "node", &row_dir).join("npm");
        let companions = vec![detected_info("npm", "10.9.2", npm_bin.to_str().unwrap())];
        let resolved = resolve_installed_version(&[row], &[], &companions, "npm", "10.9.2")
            .unwrap()
            .expect("companion npm resolves");
        assert_eq!(resolved.0, npm_bin);
        assert_eq!(resolved.2, "herd");
    }
    /// A prefix naming two distinct companion versions is an
    /// ambiguity error, never a silent pick of the first archive:
    /// the row path errors the same way, and the helper's doc
    /// promises no silent pick.
    #[test]
    fn resolve_companion_prefix_ambiguity_is_an_error() {
        let companions = vec![
            detected_info("npm", "10.9.2", "/tmp/herd-test/node/22/bin/npm"),
            detected_info("npm", "10.8.2", "/tmp/herd-test/node/20/bin/npm"),
        ];
        let error = resolve_installed_version(&[], &[], &companions, "npm", "10")
            .expect_err("prefix 10 matches two companion versions");
        assert!(error.message().contains("10.9.2"), "{}", error.message());
        assert!(error.message().contains("10.8.2"), "{}", error.message());
    }

    /// Several copies of one version are one version: two
    /// archives carrying the same npm still resolve a prefix.
    #[test]
    fn resolve_companion_prefix_with_same_version_in_two_archives_is_not_ambiguous() {
        let companions = vec![
            detected_info("npm", "10.9.2", "/tmp/herd-test/node/22/bin/npm"),
            detected_info("npm", "10.9.2", "/tmp/herd-test/node/20/bin/npm"),
        ];
        let resolved = resolve_installed_version(&[], &[], &companions, "npm", "10")
            .unwrap()
            .expect("one distinct version resolves");
        assert_eq!(resolved.1, "10.9.2");
    }

    /// An exact version still wins outright, even when another
    /// companion version shares its prefix.
    #[test]
    fn resolve_companion_exact_version_wins_over_other_prefix_matches() {
        let companions = vec![
            detected_info("npm", "10.9.2", "/tmp/herd-test/node/22/bin/npm"),
            detected_info("npm", "10.8.2", "/tmp/herd-test/node/20/bin/npm"),
        ];
        let resolved = resolve_installed_version(&[], &[], &companions, "npm", "10.9.2")
            .unwrap()
            .expect("exact version resolves");
        assert_eq!(resolved.1, "10.9.2");
    }

    /// The ambiguity check spans the whole detected lookup: a
    /// companion version and a different system version matching
    /// one prefix are two installed versions, not a precedence
    /// pick.
    #[test]
    fn resolve_companion_prefix_ambiguity_spans_companion_and_system() {
        let companions = vec![detected_info("npm", "10.9.2", "/tmp/herd-test/node/22/bin/npm")];
        let detected = vec![detected_info("npm", "10.8.2", "/usr/bin/npm")];
        let error = resolve_installed_version(&[], &detected, &companions, "npm", "10")
            .expect_err("prefix 10 matches a companion and a system version");
        assert!(error.message().contains("10.9.2"), "{}", error.message());
        assert!(error.message().contains("10.8.2"), "{}", error.message());
    }

    /// The live probe runs only the requested runtime's binary:
    /// an unrelated binary in the same bin dir is never
    /// executed, even when it would hang or fail.
    #[test]
    #[cfg(unix)]
    fn live_probe_runs_only_the_requested_runtime() {
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-live-probe-single");
        let dir = guard.path();
        let row = system_manager_php_row(dir, "8.3.37", "8.3.37");
        // A node binary that records every execution: if the
        // probe ran it, the marker appears.
        let marker = dir.join("node-was-probed");
        let node = dir.join("fake-bin").join("node");
        fs::write(&node, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
        let live = live_system_manager_version(&row, "php").unwrap();
        assert_eq!(live, "8.3.37");
        assert!(!marker.exists(), "the probe must not execute other runtimes");
    }

    /// Each registered bin dir is detected separately: with npm
    /// 10.9.2 in one Node archive and npm 10.8.2 in another, both
    /// versions appear in the combined result. `detect_runtimes_in`
    /// over both dirs at once keeps only the first npm per name.
    #[test]
    #[cfg(unix)]
    fn detect_runtimes_in_each_keeps_every_bin_dir_version() {
        use std::os::unix::fs::PermissionsExt;
        let guard = TempDirGuard::new("herd-detect-each-dir");
        let dir = guard.path();
        let first = dir.join("first");
        let second = dir.join("second");
        for (bin_dir, version) in [(&first, "10.9.2"), (&second, "10.8.2")] {
            fs::create_dir_all(bin_dir).unwrap();
            let npm = bin_dir.join("npm");
            fs::write(&npm, format!("#!/bin/sh\necho {version}\n")).unwrap();
            fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let each = detect_runtimes_in_each(&[first.clone(), second.clone()]);
        let versions: Vec<&str> = each
            .iter()
            .filter(|info| info.name == "npm")
            .map(|info| info.version.as_str())
            .collect();
        assert_eq!(versions, vec!["10.9.2", "10.8.2"]);
        // The combined call keeps only the first dir's npm.
        let combined = detect_runtimes_in(&[first, second]);
        let versions: Vec<&str> = combined
            .iter()
            .filter(|info| info.name == "npm")
            .map(|info| info.version.as_str())
            .collect();
        assert_eq!(versions, vec!["10.9.2"]);
    }
}
