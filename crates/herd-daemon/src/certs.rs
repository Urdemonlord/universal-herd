//! Local HTTPS certificates (G3).
//!
//! One local CA, created once per config directory, signs one leaf
//! certificate per secured domain. Everything is done by shelling out
//! to the `openssl` CLI; when it is not installed, securing fails
//! with a clear -32010 instead of pretending.
//!
//! Deliberately NOT built here: serving these certificates (no
//! nginx/Caddy wiring), trusting the CA in the system store, and
//! automatic renewal. See `docs/daemon-g2-g3.md`.
//!
//! Layout under the config dir:
//!   certs/ca.key, certs/ca.crt, certs/<domain>.key, certs/<domain>.crt
//! Private keys are written mode 0600. Nothing under `certs/` is ever
//! written into the repository; it lives only in the runtime config
//! dir (and in temp dirs during tests).

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub const CA_DAYS: u64 = 3650;
pub const LEAF_DAYS: u64 = 825;
pub const CA_SUBJECT: &str = "/CN=Herd Local CA";
pub const CA_ISSUER: &str = "Herd Local CA";
/// OpenSSL 3.0 limits `commonName` to 64 characters.
pub const MAX_CN_LEN: usize = 64;

/// Suffix that makes temp/backup paths unique per call, so a failed
/// re-secure never touches the live pair and two calls can never
/// collide on a temp name.
fn unique_suffix() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

/// The certificate subject for a domain. A domain longer than the
/// OpenSSL CN limit is truncated with an ellipsis; the full domain is
/// always carried in `subjectAltName`, so long domains stay securable.
pub fn leaf_cn(domain: &str) -> String {
    if domain.chars().count() <= MAX_CN_LEN {
        domain.to_string()
    } else {
        let head: String = domain.chars().take(MAX_CN_LEN - 3).collect();
        format!("{}...", head.trim_end_matches('.'))
    }
}

pub fn certs_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("certs")
}

pub fn ca_key_path(certs: &Path) -> PathBuf {
    certs.join("ca.key")
}

pub fn ca_crt_path(certs: &Path) -> PathBuf {
    certs.join("ca.crt")
}

pub fn leaf_key_path(certs: &Path, domain: &str) -> PathBuf {
    certs.join(format!("{domain}.key"))
}

pub fn leaf_crt_path(certs: &Path, domain: &str) -> PathBuf {
    certs.join(format!("{domain}.crt"))
}

pub fn leaf_exists(certs: &Path, domain: &str) -> bool {
    leaf_key_path(certs, domain).is_file() && leaf_crt_path(certs, domain).is_file()
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Run a command, returning stdout on success or a one-line error
/// carrying the tail of stderr on failure.
fn run(program: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|error| format!("cannot run {}: {error}", program.display()))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).to_string());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail = stderr.lines().last().unwrap_or("openssl failed").trim();
    Err(format!("openssl failed: {tail}"))
}

#[cfg(unix)]
fn chmod_0600(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// Restrict a private key file to the owning user. Unix: chmod 0600.
/// Windows: an owner-only icacls ACL (see `restrict_key_windows`).
/// Other platforms: no OS API is available through std, so this is a
/// no-op; the key still lives under the config dir.
fn restrict_key_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        chmod_0600(path)
    }
    #[cfg(windows)]
    {
        restrict_key_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Arguments for `icacls <path> /inheritance:r /grant:r <user>:(F)`:
/// strip inherited ACEs, then grant only the owning user full
/// control. Pure so it can be unit-tested on any platform; only the
/// runner is Windows-only.
#[cfg(any(windows, test))]
fn icacls_restrict_args(path: &Path, user: &str) -> Vec<String> {
    vec![
        path.to_string_lossy().to_string(),
        "/inheritance:r".to_string(),
        "/grant:r".to_string(),
        format!("{user}:(F)"),
    ]
}

/// Arguments for `icacls <path> /inheritance:r`: drop inherited
/// ACEs without touching explicit ones (they are removed
/// separately, per principal, so the removal is auditable).
#[cfg(any(windows, test))]
fn icacls_inheritance_args(path: &Path) -> Vec<String> {
    vec![path.to_string_lossy().to_string(), "/inheritance:r".to_string()]
}

/// Arguments for `icacls <path> /remove <principal>`: drop every
/// ACE (grant and deny) of one principal.
#[cfg(any(windows, test))]
fn icacls_remove_args(path: &Path, principal: &str) -> Vec<String> {
    vec![path.to_string_lossy().to_string(), "/remove".to_string(), principal.to_string()]
}

/// Arguments for `icacls <path>`: print the file's ACL, for the
/// read-back verification step. Windows-only: its only callers are
/// in `restrict_key_windows`, so compiling it for tests on other
/// platforms would leave it unused.
#[cfg(windows)]
fn icacls_list_args(path: &Path) -> Vec<String> {
    vec![path.to_string_lossy().to_string()]
}

/// Principals listed in `icacls <path>` output, one per ACE line.
/// The first ACE may share its line with the printed path, and the
/// summary line (`Successfully processed ...`) is not an ACE.
/// Pure so it can be unit-tested on any platform.
#[cfg(any(windows, test))]
fn icacls_principals(output: &str, path: &Path) -> Vec<String> {
    let path_str = path.to_string_lossy();
    let mut principals = Vec::new();
    for line in output.lines() {
        let mut line = line.trim();
        if line.is_empty() || line.starts_with("Successfully processed") {
            continue;
        }
        if let Some(rest) = line.strip_prefix(path_str.as_ref()) {
            line = rest.trim();
            if line.is_empty() {
                continue;
            }
        }
        if let Some((principal, _)) = line.split_once(":(")
            && let principal = principal.trim()
            && !principal.is_empty()
        {
            principals.push(principal.to_string());
        }
    }
    principals
}

/// True when `principal` (as printed by icacls, usually
/// `DOMAIN\user`) is the owning `user` (from `USERNAME` or
/// `whoami`, bare or domain-qualified). The bare name after the
/// last backslash is compared case-insensitively, so both
/// spellings of the same account match.
#[cfg(any(windows, test))]
fn principal_is_owner(principal: &str, user: &str) -> bool {
    fn bare(name: &str) -> &str {
        name.rsplit('\\').next().unwrap_or(name)
    }
    bare(principal).eq_ignore_ascii_case(bare(user)) || principal.eq_ignore_ascii_case(user)
}

/// Explicit ACE holders other than the owner. A `Mandatory Label`
/// entry is not an account grant (it is the integrity label), so
/// it is not treated as another account.
#[cfg(any(windows, test))]
fn other_principals<'a>(principals: &'a [String], user: &str) -> Vec<&'a str> {
    principals
        .iter()
        .map(String::as_str)
        .filter(|principal| {
            !principal_is_owner(principal, user)
                && !principal.to_ascii_lowercase().starts_with("mandatory label\\")
        })
        .collect()
}

/// Lock a key file down to the owning user on Windows, via icacls
/// (which ships with Windows, like openssl is expected to be
/// installed). Fails closed: a key that cannot be restricted is
/// reported instead of left readable by other local users.
///
/// R2A-21: `/inheritance:r` alone only drops inherited ACEs;
/// an explicit grant to another account survives it, so the old
/// grant-only call left the key readable by that account while
/// claiming owner-only. The ACL is therefore rebuilt here:
/// inheritance off, every other explicit principal removed, the
/// owner granted, then the ACL is read back and the call fails
/// if any other account is still listed.
#[cfg(windows)]
fn restrict_key_windows(path: &Path) -> io::Result<()> {
    let user = match std::env::var("USERNAME") {
        Ok(user) if !user.trim().is_empty() => user,
        _ => {
            let output = Command::new("whoami").output()?;
            let user = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if output.status.success() && !user.is_empty() {
                user
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "cannot determine the current Windows user (USERNAME unset and whoami failed)",
                ));
            }
        }
    };
    run_icacls(&icacls_inheritance_args(path), path)?;
    let listed = run_icacls(&icacls_list_args(path), path)?;
    for principal in other_principals(&icacls_principals(&listed, path), &user) {
        run_icacls(&icacls_remove_args(path, principal), path)?;
    }
    run_icacls(&icacls_restrict_args(path, &user), path)?;
    let verified = run_icacls(&icacls_list_args(path), path)?;
    let verified_principals = icacls_principals(&verified, path);
    let others = other_principals(&verified_principals, &user);
    if !others.is_empty() {
        return Err(io::Error::other(format!(
            "icacls could not restrict {} to the owner only; other accounts remain: {}",
            path.display(),
            others.join(", ")
        )));
    }
    Ok(())
}

/// Run one icacls invocation, returning stdout on success or an
/// error carrying the tail of stderr on failure.
#[cfg(windows)]
fn run_icacls(args: &[String], path: &Path) -> io::Result<String> {
    let output = Command::new("icacls").args(args).output()?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).to_string());
    }
    Err(io::Error::other(format!(
        "icacls failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Create the local CA if it does not exist yet. Idempotent: when
/// both files are present, nothing is done.
pub fn ensure_ca(certs: &Path, openssl: &Path) -> Result<(), String> {
    let key = ca_key_path(certs);
    let crt = ca_crt_path(certs);
    if key.is_file() && crt.is_file() {
        // R2A-2: an existing CA key must be restricted too. Without
        // this, an upgrade carrying a legacy-permission ca.key (or
        // a retry after a failed post-generate restrict) leaves a
        // readable CA key in place while reporting success.
        restrict_key_file(&key).map_err(|e| format!("cannot restrict {}: {e}", key.display()))?;
        return Ok(());
    }
    fs::create_dir_all(certs).map_err(|e| format!("cannot create {}: {e}", certs.display()))?;
    #[cfg(windows)]
    {
        // Create the key file first (empty, if absent) and lock its
        // ACL down before openssl writes: openssl truncates the file
        // in place, so the restricted ACL survives the write. Without
        // this, openssl creates ca.key with the parent directory's
        // inherited ACL, readable by other local users.
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .open(&key)
            .map_err(|e| format!("cannot create {}: {e}", key.display()))?;
        restrict_key_file(&key).map_err(|e| format!("cannot restrict {}: {e}", key.display()))?;
    }
    run(
        openssl,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            crt.to_str().unwrap(),
            "-days",
            &CA_DAYS.to_string(),
            "-nodes",
            "-subj",
            CA_SUBJECT,
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    )?;
    // Re-applied after openssl runs, in case it recreated the file
    // instead of truncating it (which would drop the ACL set above).
    restrict_key_file(&key).map_err(|e| format!("cannot restrict {}: {e}", key.display()))?;
    Ok(())
}

/// Create (or replace) the leaf certificate for a domain, signed by
/// the local CA. Returns the expiry as a unix timestamp, computed
/// from the validity requested (`LEAF_DAYS` from now).
///
/// The replacement pair is generated in temporary files and installed
/// with renames; the live key is never written directly. If any step
/// fails, the previous pair stays untouched.
pub fn create_leaf(certs: &Path, domain: &str, openssl: &Path) -> Result<u64, String> {
    ensure_ca(certs, openssl)?;
    let key = leaf_key_path(certs, domain);
    let crt = leaf_crt_path(certs, domain);
    let csr = certs.join(format!("{domain}.csr"));
    let ext = certs.join(format!("{domain}.ext"));
    let serial = certs.join("ca.srl");
    // The SAN cannot be passed with `-addext` to `x509 -req`
    // (`-addext` is an option of `req`, not `x509`), so it goes
    // through a small extensions file instead.
    fs::write(&ext, format!("[v3_req]\nsubjectAltName=DNS:{domain}\n"))
        .map_err(|e| format!("cannot write {}: {e}", ext.display()))?;
    let suffix = unique_suffix();
    let key_tmp = certs.join(format!("{domain}.key.tmp-{suffix}"));
    let crt_tmp = certs.join(format!("{domain}.crt.tmp-{suffix}"));
    let key_bak = certs.join(format!("{domain}.key.bak-{suffix}"));
    let crt_bak = certs.join(format!("{domain}.crt.bak-{suffix}"));
    let result = (|| {
        run(
            openssl,
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_tmp.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-nodes",
                "-subj",
                &format!("/CN={}", leaf_cn(domain)),
            ],
        )?;
        run(
            openssl,
            &[
                "x509",
                "-req",
                "-in",
                csr.to_str().unwrap(),
                "-CA",
                ca_crt_path(certs).to_str().unwrap(),
                "-CAkey",
                ca_key_path(certs).to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                crt_tmp.to_str().unwrap(),
                "-days",
                &LEAF_DAYS.to_string(),
                "-extfile",
                ext.to_str().unwrap(),
                "-extensions",
                "v3_req",
            ],
        )?;
        restrict_key_file(&key_tmp)
            .map_err(|e| format!("cannot restrict {}: {e}", key_tmp.display()))?;
        install_pair(&key, &crt, &key_tmp, &crt_tmp, &key_bak, &crt_bak)?;
        Ok::<(), String>(())
    })();
    // Cleanup is best-effort and covers every temp file. The backups
    // are removed only once the new pair is installed: when the
    // install failed and a restore failed too, the `.bak` files are
    // the only surviving copy of the previous pair, so deleting them
    // would destroy it.
    let installed = result.is_ok();
    let _ = fs::remove_file(&csr);
    let _ = fs::remove_file(&ext);
    let _ = fs::remove_file(&serial);
    let _ = fs::remove_file(&key_tmp);
    let _ = fs::remove_file(&crt_tmp);
    if installed {
        let _ = fs::remove_file(&key_bak);
        let _ = fs::remove_file(&crt_bak);
    }
    result?;
    Ok(unix_now() + LEAF_DAYS * 86400)
}

/// Move a freshly generated (key, crt) pair into place, preserving
/// the previous pair until the new one is fully installed. On any
/// failure the old pair is restored and the error returned, so a
/// half-installed pair can never be observed.
fn install_pair(
    key: &Path,
    crt: &Path,
    key_tmp: &Path,
    crt_tmp: &Path,
    key_bak: &Path,
    crt_bak: &Path,
) -> Result<(), String> {
    let mut backed_up_key = false;
    let mut backed_up_crt = false;
    let mut installed_key = false;
    let mut installed_crt = false;
    let result = (|| -> Result<(), String> {
        if key.is_file() {
            fs::rename(key, key_bak)
                .map_err(|e| format!("cannot back up {}: {e}", key.display()))?;
            backed_up_key = true;
        }
        if crt.is_file() {
            fs::rename(crt, crt_bak)
                .map_err(|e| format!("cannot back up {}: {e}", crt.display()))?;
            backed_up_crt = true;
        }
        fs::rename(key_tmp, key).map_err(|e| format!("cannot install {}: {e}", key.display()))?;
        installed_key = true;
        fs::rename(crt_tmp, crt).map_err(|e| format!("cannot install {}: {e}", crt.display()))?;
        installed_crt = true;
        Ok(())
    })();
    if let Err(error) = result {
        if installed_key {
            let _ = fs::remove_file(key);
        }
        if installed_crt {
            let _ = fs::remove_file(crt);
        }
        // A failed restore is reported, not swallowed: the caller
        // must know the previous pair is not back in place, and the
        // backup file is left where it is for manual recovery.
        let mut message = error;
        for restore_error in
            restore_backups(key, crt, key_bak, crt_bak, backed_up_key, backed_up_crt)
        {
            message.push_str("; ");
            message.push_str(&restore_error);
            message.push_str(" (backup kept)");
        }
        return Err(message);
    }
    Ok(())
}

/// Move backed-up files back to their live paths, one message per
/// restore that failed. A backup whose restore failed is left in
/// place: it may be the only surviving copy of the previous pair.
fn restore_backups(
    key: &Path,
    crt: &Path,
    key_bak: &Path,
    crt_bak: &Path,
    backed_up_key: bool,
    backed_up_crt: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    for (backed_up, backup, live) in [(backed_up_key, key_bak, key), (backed_up_crt, crt_bak, crt)]
    {
        if backed_up && let Err(error) = fs::rename(backup, live) {
            errors.push(format!(
                "cannot restore {} from {}: {error}",
                live.display(),
                backup.display()
            ));
        }
    }
    errors
}

/// A copy of a live leaf pair held aside while a replacement is
/// installed or the pair is deleted. The staged copies are the
/// fallback when the operation's record save fails after the live
/// files were already replaced or removed.
pub struct StashedLeaf {
    key_stash: Option<PathBuf>,
    crt_stash: Option<PathBuf>,
}

impl StashedLeaf {
    /// Copy the staged files back over the live pair (which the
    /// failed operation removed or replaced). A staged key is
    /// restricted to owner-only again after the copy.
    pub fn restore(&self, certs: &Path, domain: &str) -> io::Result<()> {
        if let Some(stash) = &self.key_stash {
            let live = leaf_key_path(certs, domain);
            fs::copy(stash, &live)?;
            restrict_key_file(&live)?;
        }
        if let Some(stash) = &self.crt_stash {
            fs::copy(stash, leaf_crt_path(certs, domain))?;
        }
        Ok(())
    }

    /// Drop the staged copies: the live pair is settled.
    pub fn discard(&self) {
        if let Some(path) = &self.key_stash {
            let _ = fs::remove_file(path);
        }
        if let Some(path) = &self.crt_stash {
            let _ = fs::remove_file(path);
        }
    }

    /// Staged copy paths, for error messages when a restore fails
    /// and the copies are kept as the last copy of the pair.
    pub fn staged_paths(&self) -> Vec<&Path> {
        self.key_stash.iter().chain(self.crt_stash.iter()).map(PathBuf::as_path).collect()
    }
}

/// Copy the live leaf pair (if any) to unique staging names, so a
/// later failure can put it back. Missing files are simply not
/// stashed. A staged key copy is restricted to owner-only at once,
/// so the staging copy is never more permissive than the live key.
pub fn stash_leaf(certs: &Path, domain: &str) -> io::Result<StashedLeaf> {
    let suffix = unique_suffix();
    let mut stash = StashedLeaf { key_stash: None, crt_stash: None };
    let key = leaf_key_path(certs, domain);
    if key.is_file() {
        let staged = certs.join(format!("{domain}.key.keep-{suffix}"));
        if let Err(error) = stage_file(&key, &staged, true) {
            // R2A-19: a failed staging must not leave a partial
            // staged copy behind; the stash only exists when the
            // whole staging succeeded.
            stash.discard();
            return Err(error);
        }
        stash.key_stash = Some(staged);
    }
    let crt = leaf_crt_path(certs, domain);
    if crt.is_file() {
        let staged = certs.join(format!("{domain}.crt.keep-{suffix}"));
        if let Err(error) = stage_file(&crt, &staged, false) {
            stash.discard();
            return Err(error);
        }
        stash.crt_stash = Some(staged);
    }
    Ok(stash)
}

/// Copy one file to its staging path (restricting staged keys at
/// once, so the copy is never more permissive than the live key).
/// A partial staged copy is removed when any step fails, so a
/// failed staging leaves nothing behind.
fn stage_file(src: &Path, staged: &Path, restrict: bool) -> io::Result<()> {
    let result = (|| {
        fs::copy(src, staged)?;
        if restrict {
            restrict_key_file(staged)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(staged);
    }
    result
}

/// Delete a domain's leaf key and certificate. Missing files are fine.
pub fn remove_leaf(certs: &Path, domain: &str) -> io::Result<()> {
    for path in [leaf_key_path(certs, domain), leaf_crt_path(certs, domain)] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtimes::{find_program, path_dirs};

    fn openssl_or_skip() -> Option<PathBuf> {
        find_program("openssl", &path_dirs())
    }

    fn tmp_certs(tag: &str) -> TempCertsDir {
        TempCertsDir::new(tag)
    }

    /// Temp dir for cert tests that removes itself on drop,
    /// including on panic, so a failing test never leaves
    /// private keys behind (R2A-20). The dir name is unique
    /// per process and creation time, so parallel tests never
    /// share one.
    struct TempCertsDir {
        path: PathBuf,
    }

    impl TempCertsDir {
        fn new(tag: &str) -> Self {
            for _ in 0..10 {
                let dir = std::env::temp_dir().join(format!(
                    "herd-certs-test-{tag}-{}-{}",
                    std::process::id(),
                    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
                ));
                match fs::create_dir(&dir) {
                    Ok(()) => return Self { path: dir },
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("cannot create temp certs dir {}: {error}", dir.display()),
                }
            }
            panic!("cannot create a unique temp certs dir for {tag}");
        }
    }

    impl Drop for TempCertsDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    impl std::ops::Deref for TempCertsDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.path
        }
    }

    impl AsRef<Path> for TempCertsDir {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    /// Extract the CN value from `openssl x509 -subject` / `-issuer`
    /// output. Tolerates both spellings vendors print: `CN = value`
    /// (OpenSSL 3.0 default) and `CN=value` (newer OpenSSL and
    /// LibreSSL, which is what the GitHub runners print). Only the
    /// value up to the next RDN separator is returned, so extra
    /// fields after the CN do not matter.
    fn cn_of_dn(output: &str) -> Option<String> {
        let normalized = output.replace(" = ", "=");
        let rest = normalized.split("CN=").nth(1)?;
        Some(rest.split([',', '\n']).next()?.trim().to_string())
    }

    #[test]
    fn ca_and_leaf_roundtrip_with_real_openssl() {
        let Some(openssl) = openssl_or_skip() else {
            // No openssl on this machine: the error path is the test.
            let dir = tmp_certs("missing");
            assert!(find_program("openssl", std::slice::from_ref(&dir.path)).is_none());
            return;
        };
        let dir = tmp_certs("roundtrip");
        ensure_ca(&dir, &openssl).unwrap();
        assert!(ca_key_path(&dir).is_file());
        assert!(ca_crt_path(&dir).is_file());
        // Second call is a no-op (same files, no regeneration).
        let before = fs::read(ca_crt_path(&dir)).unwrap();
        ensure_ca(&dir, &openssl).unwrap();
        assert_eq!(fs::read(ca_crt_path(&dir)).unwrap(), before);

        let before_now = unix_now();
        let expires = create_leaf(&dir, "myapp.test", &openssl).unwrap();
        assert!(expires > before_now + LEAF_DAYS * 86400 - 60);
        assert!(leaf_exists(&dir, "myapp.test"));
        // The leaf carries the domain as a SAN and is signed by our CA.
        let text = run(
            &openssl,
            &[
                "x509",
                "-in",
                leaf_crt_path(&dir, "myapp.test").to_str().unwrap(),
                "-noout",
                "-text",
            ],
        )
        .unwrap();
        assert!(text.contains("DNS:myapp.test"), "{text}");
        // The issuer is checked on its own line, not in the -text dump,
        // so the assertion does not depend on how this openssl spells
        // the DN (see cn_of_dn).
        let issuer = run(
            &openssl,
            &[
                "x509",
                "-in",
                leaf_crt_path(&dir, "myapp.test").to_str().unwrap(),
                "-noout",
                "-issuer",
            ],
        )
        .unwrap();
        assert_eq!(cn_of_dn(&issuer).as_deref(), Some(CA_ISSUER), "{issuer}");
        let verify = run(
            &openssl,
            &[
                "verify",
                "-CAfile",
                ca_crt_path(&dir).to_str().unwrap(),
                leaf_crt_path(&dir, "myapp.test").to_str().unwrap(),
            ],
        )
        .unwrap();
        assert!(verify.contains("OK"), "{verify}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                fs::metadata(leaf_key_path(&dir, "myapp.test")).unwrap().permissions().mode()
                    & 0o777;
            assert_eq!(mode, 0o600);
        }
        remove_leaf(&dir, "myapp.test").unwrap();
        assert!(!leaf_exists(&dir, "myapp.test"));
    }

    #[test]
    fn leaf_cn_is_bounded() {
        assert_eq!(leaf_cn("myapp.test"), "myapp.test");
        assert_eq!(leaf_cn(&"a".repeat(64)), "a".repeat(64));
        let long = format!("{}.test", "a".repeat(60));
        assert_eq!(long.chars().count(), 65);
        let cn = leaf_cn(&long);
        // 61-char prefix ends on the '.' before "test", so it is
        // trimmed before the ellipsis is added.
        assert_eq!(cn, format!("{}...", "a".repeat(60)));
        assert_eq!(leaf_cn(&"a".repeat(65)), format!("{}...", "a".repeat(61)));
    }

    #[test]
    fn cn_extraction_tolerates_both_dn_spellings() {
        // OpenSSL 3.0 default.
        assert_eq!(cn_of_dn("subject=CN = myapp.test\n").as_deref(), Some("myapp.test"));
        // Newer OpenSSL and LibreSSL: no spaces around '='.
        assert_eq!(cn_of_dn("subject=CN=myapp.test\n").as_deref(), Some("myapp.test"));
        // Extra RDN fields after the CN stop the value.
        assert_eq!(
            cn_of_dn("issuer=CN = Herd Local CA, O = Meow Labs\n").as_deref(),
            Some("Herd Local CA")
        );
        assert_eq!(cn_of_dn("subject=CN=aaa...\n").as_deref(), Some("aaa..."));
        assert_eq!(cn_of_dn("subject=OU = nobody here\n"), None);
    }

    /// The modulus of a key and its certificate must match; comparing
    /// them is how a mismatched pair (the old re-secure bug) is caught.
    fn modulus(openssl: &Path, kind: &str, path: &Path) -> String {
        run(openssl, &[kind, "-in", path.to_str().unwrap(), "-noout", "-modulus"]).unwrap()
    }

    fn no_temp_files_left(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.contains(".tmp-") && !name.contains(".bak-"),
                "leftover temp file: {name}"
            );
        }
    }

    #[test]
    fn re_securing_keeps_key_and_cert_matched() {
        let Some(openssl) = openssl_or_skip() else { return };
        let dir = tmp_certs("resecure");
        create_leaf(&dir, "myapp.test", &openssl).unwrap();
        let key_before = fs::read(leaf_key_path(&dir, "myapp.test")).unwrap();
        let crt_before = fs::read(leaf_crt_path(&dir, "myapp.test")).unwrap();
        assert_eq!(
            modulus(&openssl, "rsa", &leaf_key_path(&dir, "myapp.test")),
            modulus(&openssl, "x509", &leaf_crt_path(&dir, "myapp.test"))
        );
        // Re-securing regenerates the pair; key and cert still match.
        create_leaf(&dir, "myapp.test", &openssl).unwrap();
        assert_ne!(fs::read(leaf_key_path(&dir, "myapp.test")).unwrap(), key_before);
        assert_ne!(fs::read(leaf_crt_path(&dir, "myapp.test")).unwrap(), crt_before);
        assert_eq!(
            modulus(&openssl, "rsa", &leaf_key_path(&dir, "myapp.test")),
            modulus(&openssl, "x509", &leaf_crt_path(&dir, "myapp.test"))
        );
        let verify = run(
            &openssl,
            &[
                "verify",
                "-CAfile",
                ca_crt_path(&dir).to_str().unwrap(),
                leaf_crt_path(&dir, "myapp.test").to_str().unwrap(),
            ],
        )
        .unwrap();
        assert!(verify.contains("OK"), "{verify}");
        no_temp_files_left(&dir);
    }

    #[test]
    fn long_domain_secures_with_truncated_cn() {
        let Some(openssl) = openssl_or_skip() else { return };
        let dir = tmp_certs("longdomain");
        // 60 'a' + ".test" = 65 chars: over the OpenSSL CN limit.
        let domain = format!("{}.test", "a".repeat(60));
        create_leaf(&dir, &domain, &openssl).unwrap();
        assert!(leaf_exists(&dir, &domain));
        let text = run(
            &openssl,
            &["x509", "-in", leaf_crt_path(&dir, &domain).to_str().unwrap(), "-noout", "-text"],
        )
        .unwrap();
        assert!(text.contains(&format!("DNS:{domain}")), "{text}");
        // The full domain is in the SAN; the CN is truncated to 64.
        let subject = run(
            &openssl,
            &["x509", "-in", leaf_crt_path(&dir, &domain).to_str().unwrap(), "-noout", "-subject"],
        )
        .unwrap();
        let expected_cn = format!("{}...", "a".repeat(60));
        assert_eq!(cn_of_dn(&subject).as_deref(), Some(expected_cn.as_str()), "{subject}");
        no_temp_files_left(&dir);
    }

    #[test]
    fn restore_backups_reports_a_failed_restore_and_keeps_the_backup() {
        let dir = tmp_certs("restore-fail");
        let key = dir.join("app.test.key");
        let crt = dir.join("app.test.crt");
        let key_bak = dir.join("app.test.key.bak-1");
        let crt_bak = dir.join("app.test.crt.bak-1");
        fs::write(&key_bak, "old-key").unwrap();
        fs::write(&crt_bak, "old-crt").unwrap();
        // A directory at the live key path makes the key restore
        // fail, while the crt restores fine.
        fs::create_dir(&key).unwrap();
        let errors = restore_backups(&key, &crt, &key_bak, &crt_bak, true, true);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("app.test.key"), "{}", errors[0]);
        assert_eq!(fs::read_to_string(&crt).unwrap(), "old-crt");
        assert!(!crt_bak.exists(), "restored backup must be gone");
        assert!(key_bak.is_file(), "failed backup must be kept for manual recovery");
    }

    #[test]
    fn restore_backups_moves_both_files_back() {
        let dir = tmp_certs("restore-ok");
        let key = dir.join("app.test.key");
        let crt = dir.join("app.test.crt");
        let key_bak = dir.join("app.test.key.bak-1");
        let crt_bak = dir.join("app.test.crt.bak-1");
        fs::write(&key_bak, "old-key").unwrap();
        fs::write(&crt_bak, "old-crt").unwrap();
        assert!(restore_backups(&key, &crt, &key_bak, &crt_bak, true, true).is_empty());
        assert_eq!(fs::read_to_string(&key).unwrap(), "old-key");
        assert_eq!(fs::read_to_string(&crt).unwrap(), "old-crt");
        assert!(!key_bak.exists());
        assert!(!crt_bak.exists());
    }

    #[test]
    fn failed_leaf_install_keeps_previous_pair() {
        let Some(openssl) = openssl_or_skip() else { return };
        let dir = tmp_certs("install-fail");
        create_leaf(&dir, "myapp.test", &openssl).unwrap();
        let key_before = fs::read(leaf_key_path(&dir, "myapp.test")).unwrap();
        let crt_before = fs::read(leaf_crt_path(&dir, "myapp.test")).unwrap();
        // Replace the live crt with a directory: the crt install
        // rename fails, so the install must roll back to the
        // previous pair instead of leaving a half-installed one.
        fs::remove_file(leaf_crt_path(&dir, "myapp.test")).unwrap();
        fs::create_dir(leaf_crt_path(&dir, "myapp.test")).unwrap();
        let error = create_leaf(&dir, "myapp.test", &openssl).unwrap_err();
        assert!(error.contains("cannot install"), "{error}");
        assert_eq!(fs::read(leaf_key_path(&dir, "myapp.test")).unwrap(), key_before);
        let _ = crt_before;
        // Remove the blocker: a retry succeeds with a fresh pair.
        fs::remove_dir(leaf_crt_path(&dir, "myapp.test")).unwrap();
        create_leaf(&dir, "myapp.test", &openssl).unwrap();
        assert!(leaf_exists(&dir, "myapp.test"));
        no_temp_files_left(&dir);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn stage_file_removes_the_partial_copy_when_copying_fails() {
        // R2A-19: a symlink to /proc/self/mem reads as a regular
        // file, but its reads fail (EIO without ptrace), so
        // `fs::copy` creates the staged file and then fails
        // partway. Without cleanup the empty staged file stays.
        use std::os::unix::fs::symlink;
        let dir = tmp_certs("stage-fail");
        let src = dir.join("unreadable");
        symlink("/proc/self/mem", &src).unwrap();
        let staged = dir.join("staged.key");
        let error = stage_file(&src, &staged, true).unwrap_err();
        assert!(!staged.exists(), "partial staged copy must be removed (error: {error})");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn stash_leaf_removes_partial_staging_when_the_crt_copy_fails() {
        // R2A-19: the key is staged first; when the crt staging
        // fails afterwards, the staged key must not be left
        // behind either.
        use std::os::unix::fs::symlink;
        let dir = tmp_certs("stash-fail");
        let key = leaf_key_path(&dir, "myapp.test");
        let crt = leaf_crt_path(&dir, "myapp.test");
        fs::write(&key, "fake-key").unwrap();
        symlink("/proc/self/mem", &crt).unwrap();
        let error = match stash_leaf(&dir, "myapp.test") {
            Ok(_) => panic!("stash_leaf must fail when the crt cannot be copied"),
            Err(error) => error,
        };
        for entry in fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains(".keep-"), "staged copy left behind: {name} (error: {error})");
        }
        // The live files are untouched by the failed staging.
        assert_eq!(fs::read(&key).unwrap(), b"fake-key");
    }

    #[test]
    fn stash_leaf_stages_and_discards_the_pair() {
        let dir = tmp_certs("stash");
        let key = leaf_key_path(&dir, "myapp.test");
        let crt = leaf_crt_path(&dir, "myapp.test");
        fs::write(&key, "fake-key").unwrap();
        fs::write(&crt, "fake-crt").unwrap();
        let stash = stash_leaf(&dir, "myapp.test").unwrap();
        assert_eq!(stash.staged_paths().len(), 2);
        for path in stash.staged_paths() {
            assert!(path.is_file(), "staged copy missing: {}", path.display());
        }
        stash.discard();
        assert!(stash.staged_paths().iter().all(|path| !path.exists()));
        // Staging and discarding never touch the live pair.
        assert!(key.is_file() && crt.is_file());
    }

    #[test]
    fn icacls_principals_parses_acl_output() {
        // R2A-21: the first ACE shares its line with the path,
        // the summary line is not an ACE.
        let path = Path::new("C:\\herd\\certs\\ca.key");
        let output = "C:\\herd\\certs\\ca.key NT AUTHORITY\\SYSTEM:(F)\n                   CORP\\arya:(F)\n                   BUILTIN\\Users:(RX)\nSuccessfully processed 1 files; Failed processing 0 files\n";
        assert_eq!(
            icacls_principals(output, path),
            vec!["NT AUTHORITY\\SYSTEM", "CORP\\arya", "BUILTIN\\Users"]
        );
        assert!(
            icacls_principals("Successfully processed 1 files; Failed processing 0 files\n", path)
                .is_empty()
        );
    }

    #[test]
    fn principal_matching_tolerates_domain_spelling() {
        assert!(principal_is_owner("CORP\\arya", "arya"));
        assert!(principal_is_owner("arya", "CORP\\arya"));
        assert!(principal_is_owner("CORP\\Arya", "corp\\arya"));
        assert!(!principal_is_owner("CORP\\budi", "arya"));
        assert!(!principal_is_owner("BUILTIN\\Users", "arya"));
    }

    #[test]
    fn other_principals_keeps_only_non_owner_accounts() {
        let principals = vec![
            "CORP\\arya".to_string(),
            "NT AUTHORITY\\SYSTEM".to_string(),
            "Everyone".to_string(),
            "Mandatory Label\\High Mandatory Level".to_string(),
        ];
        assert_eq!(other_principals(&principals, "arya"), vec!["NT AUTHORITY\\SYSTEM", "Everyone"]);
    }

    #[test]
    fn icacls_remove_args_drop_one_principal() {
        let args = icacls_remove_args(Path::new("C:\\herd\\certs\\ca.key"), "BUILTIN\\Users");
        assert_eq!(args, vec!["C:\\herd\\certs\\ca.key", "/remove", "BUILTIN\\Users"]);
        let args = icacls_inheritance_args(Path::new("C:\\herd\\certs\\ca.key"));
        assert_eq!(args, vec!["C:\\herd\\certs\\ca.key", "/inheritance:r"]);
    }

    #[test]
    fn icacls_restrict_args_grant_only_the_owner() {
        let args = icacls_restrict_args(Path::new("C:\\herd\\certs\\ca.key"), "arya");
        assert_eq!(args, vec!["C:\\herd\\certs\\ca.key", "/inheritance:r", "/grant:r", "arya:(F)"]);
        // A domain user keeps its DOMAIN\user spelling, which icacls
        // accepts; no other principal is ever granted.
        let args = icacls_restrict_args(Path::new("C:\\herd\\certs\\ca.key"), "CORP\\arya");
        assert_eq!(args[3], "CORP\\arya:(F)");
        assert!(!args.iter().any(|a| a.contains("Everyone") || a.contains("Users")));
    }

    #[test]
    #[cfg(unix)]
    fn restrict_key_file_sets_owner_only_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_certs("restrict");
        let key = dir.join("ca.key");
        fs::write(&key, "fake").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        restrict_key_file(&key).unwrap();
        let mode = fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    #[cfg(unix)]
    fn ensure_ca_restricts_an_existing_ca_key() {
        // R2A-2: the early-return path must restrict a pre-existing
        // CA key, not only a freshly generated one.
        use std::os::unix::fs::PermissionsExt;
        let Some(openssl) = openssl_or_skip() else { return };
        let dir = tmp_certs("ensure-restrict");
        ensure_ca(&dir, &openssl).unwrap();
        let key = ca_key_path(&dir);
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o644);
        // Second call is a no-op for the cert itself, but must
        // still lock the key down.
        let before = fs::read(ca_crt_path(&dir)).unwrap();
        ensure_ca(&dir, &openssl).unwrap();
        assert_eq!(fs::read(ca_crt_path(&dir)).unwrap(), before);
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn leaf_paths_are_deterministic() {
        let dir = PathBuf::from("/cfg/certs");
        assert_eq!(leaf_crt_path(&dir, "api.test"), PathBuf::from("/cfg/certs/api.test.crt"));
        assert_eq!(leaf_key_path(&dir, "api.test"), PathBuf::from("/cfg/certs/api.test.key"));
        assert!(!leaf_exists(&dir, "api.test"));
    }
}
