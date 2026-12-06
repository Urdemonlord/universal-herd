//! Line-based `.env` editor for `db.wire_env` (v2).
//!
//! Pure apart from the file read/write itself: the parser works
//! on text, so every rule is unit-testable without a daemon.
//! The rules mirror phpdotenv (vlucas/phpdotenv, the parser
//! Laravel uses), verified from source in the v2 spike
//! (`db-v2-verification.md`):
//!
//! - An entry is `KEY=value`, a bare `KEY` (null value), or a
//!   line starting with `export ` followed by an entry; blank
//!   lines and `#` comments are preserved verbatim and never
//!   count as entries, so a commented-out key in `.env.example`
//!   does not count as present.
//! - Values are unquoted (ending at `#` or end of line;
//!   internal whitespace is an error, matching phpdotenv's
//!   'unexpected whitespace'), single-quoted (fully literal,
//!   ending at the next `'`), or double-quoted (only `\"`,
//!   `\\`, `\$`, `\f`, `\n`, `\r`, `\t`, `\v` escapes;
//!   any other escape is an error, matching phpdotenv's
//!   'unexpected escape sequence'; may span several lines).
//!   After a quoted value only whitespace, then an optional
//!   `#` comment, then end of line is allowed.
//! - A line that is neither a comment, blank, nor a clean
//!   entry is a malformed file, not something to guess past:
//!   phpdotenv throws on it too, and silently appending a
//!   second definition of a key would leave phpdotenv reading
//!   the LAST one: within one load, an instance may overwrite
//!   a variable it wrote itself, so the appended value would
//!   silently win over the operator's earlier one.
//!   `createImmutable` only protects variables already in the
//!   real environment, not a second assignment in the file
//!   (R4-R3). The URL check is stricter still (R5-C1): it
//!   refuses when ANY occurrence of the URL key is non-empty,
//!   because `createImmutable` keeps an already-exported value
//!   over every file entry, so a set-then-empty file can still
//!   connect Laravel to the remote URL.
//!
//! The writer is fail-closed: a file with a duplicate target
//! key is refused (two definitions of one key leave the
//! writer guessing which value Laravel reads, so the file is
//! refused rather than edited), a missing `.env` is an error, a symlinked `.env` is
//! edited through its target (or refused when the target sits
//! outside the project), and the write is atomic (temp file in
//! the same dir + rename, re-reading the target just before the
//! rename, so a concurrent edit that landed before the re-read
//! is refused instead of silently overwritten — an edit in the
//! instant between the re-read and the rename can still be
//! lost, since no publication mechanism can synchronize with a
//! writer that does not cooperate)
//! with a backup (`.env.universal-herd.bak`) taken once, before
//! the first change, and never overwritten (published through a
//! staging file, so a failed backup copy can never leave a
//! partial backup behind).

use crate::install::unique_suffix;
use std::fs;
use std::path::{Path, PathBuf};

/// Suffix of the backup file the writer takes before the first
/// change (`.env` -> `.env.universal-herd.bak`).
pub const ENV_BACKUP_SUFFIX: &str = ".universal-herd.bak";
/// Prefix of the temp file the atomic write uses, in the same
/// dir as the `.env` (so the rename stays on one filesystem).
pub const ENV_TMP_PREFIX: &str = ".env.universal-herd-tmp-";

/// How an old value was written. The writer keeps the style
/// when it replaces a value: the new values are simple tokens,
/// valid in all three styles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueStyle {
    /// `KEY=value`, ends at `#` or end of line.
    Unquoted,
    /// `KEY='value'`, fully literal.
    Single,
    /// `KEY="value"`, escapes only; may span several lines.
    Double,
    /// A bare `KEY` with no `=` (a null value in phpdotenv).
    Bare,
}

/// One parsed piece of a `.env` file.
#[derive(Debug, Clone)]
enum Part {
    /// A blank or comment line, verbatim including its ending.
    Raw(String),
    /// One entry, possibly spanning several physical lines
    /// (a multiline double-quoted value).
    Entry(Entry),
}

/// One `.env` entry, with the exact text needed to reproduce
/// it verbatim or to replace its value in place.
#[derive(Debug, Clone)]
struct Entry {
    name: String,
    /// Text before the value: leading whitespace, an `export `
    /// prefix, the name (quoted or not), whitespace, `=` (when
    /// present), whitespace after `=`, and the opening quote
    /// for quoted values.
    lead: String,
    /// The old value exactly as written, quotes included
    /// (empty for a bare key).
    value_raw: String,
    /// The parsed old value (`None` for a bare key).
    value: Option<String>,
    style: ValueStyle,
    /// Text after the value: whitespace and an optional `#`
    /// comment, up to (excluding) the line ending.
    trail: String,
    /// The entry's line ending (`\n`, `\r\n`, or "" at EOF).
    ending: String,
}

impl Entry {
    /// The entry exactly as read, for verbatim output.
    fn original(&self) -> String {
        format!("{}{}{}{}", self.lead, self.value_raw, self.trail, self.ending)
    }

    /// The entry with its value replaced by `new_value`,
    /// keeping the prefix, the quote style, and the trailing
    /// comment. A bare key gains an `=`.
    fn render(&self, new_value: &str) -> String {
        let rendered = match self.style {
            ValueStyle::Unquoted => new_value.to_string(),
            ValueStyle::Single => format!("'{new_value}'"),
            ValueStyle::Double => format!("\"{new_value}\""),
            ValueStyle::Bare => format!("={new_value}"),
        };
        format!("{}{}{}{}", self.lead, rendered, self.trail, self.ending)
    }
}

/// Whether a byte can start a `.env` key name.
fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

/// Whether a byte can continue a `.env` key name.
fn is_name_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'-'
}

/// Parse a whole `.env` text into parts. A line that is
/// neither blank, a comment, nor a clean entry is an error
/// naming the line number.
fn parse_env(text: &str) -> Result<Vec<Part>, String> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut pos = 0;
    let mut line_no = 1;
    while pos < bytes.len() {
        let rest = &text[pos..];
        match parse_entry(rest, line_no)? {
            Some((entry, consumed_lines)) => {
                parts.push(Part::Entry(entry));
                for _ in 0..consumed_lines {
                    pos = match text[pos..].find('\n') {
                        Some(offset) => pos + offset + 1,
                        None => bytes.len(),
                    };
                    line_no += 1;
                }
            }
            None => {
                // Blank or comment line: verbatim, one physical
                // line. Anything else reaching here cannot
                // happen: `parse_entry` errors on it.
                let next_pos = match rest.find('\n') {
                    Some(offset) => pos + offset + 1,
                    None => bytes.len(),
                };
                parts.push(Part::Raw(text[pos..next_pos].to_string()));
                pos = next_pos;
                line_no += 1;
            }
        }
    }
    Ok(parts)
}

/// Try to parse the entry starting at the first line of
/// `rest` (which starts at a line start). Returns `None` for
/// a blank or comment line, `Some((entry, lines))` for an
/// entry (with how many physical lines it consumed: more than
/// one only for a multiline double-quoted value), or an error
/// for a malformed line.
fn parse_entry(rest: &str, line_no: usize) -> Result<Option<(Entry, usize)>, String> {
    let bytes = rest.as_bytes();
    let line_end = rest.find('\n').unwrap_or(bytes.len());
    let has_newline = line_end < bytes.len();
    let mut content_end = line_end;
    let mut ending = "";
    if has_newline {
        ending = "\n";
        if content_end > 0 && bytes[content_end - 1] == b'\r' {
            content_end -= 1;
            ending = "\r\n";
        }
    }
    let content = &rest[..content_end];
    let content_bytes = content.as_bytes();
    let mut i = 0;
    while i < content_bytes.len() && (content_bytes[i] == b' ' || content_bytes[i] == b'\t') {
        i += 1;
    }
    if i >= content_bytes.len() || content_bytes[i] == b'#' {
        return Ok(None);
    }
    // Optional `export ` prefix: exactly the word `export`
    // followed by whitespace, mirroring phpdotenv's
    // `EntryParser::parseName`.
    if content[i..].starts_with("export") && content[i + 6..].starts_with([' ', '\t']) {
        i += 6;
        while i < content_bytes.len() && (content_bytes[i] == b' ' || content_bytes[i] == b'\t') {
            i += 1;
        }
    }
    // The name, optionally quoted.
    let name_start = i;
    let mut quoted_name = false;
    if i < content_bytes.len() && (content_bytes[i] == b'"' || content_bytes[i] == b'\'') {
        let quote = content_bytes[i];
        i += 1;
        let start = i;
        while i < content_bytes.len() && content_bytes[i] != quote {
            i += 1;
        }
        if i >= content_bytes.len() {
            return Err(format!("line {line_no}: unterminated quoted key name"));
        }
        if start == i {
            return Err(format!("line {line_no}: empty quoted key name"));
        }
        quoted_name = true;
        i += 1;
    } else {
        if i >= content_bytes.len() || !is_name_start(content_bytes[i]) {
            return Err(format!(
                "line {line_no} is not a comment, blank line, or KEY=value entry: {content:?}"
            ));
        }
        i += 1;
        while i < content_bytes.len() && is_name_char(content_bytes[i]) {
            i += 1;
        }
    }
    let name = if quoted_name {
        content[name_start + 1..i - 1].to_string()
    } else {
        content[name_start..i].to_string()
    };
    // Whitespace, then `=`, a comment, or end of line.
    let after_name = i;
    while i < content_bytes.len() && (content_bytes[i] == b' ' || content_bytes[i] == b'\t') {
        i += 1;
    }
    if i >= content_bytes.len() {
        // Bare `KEY`: the value is null in phpdotenv.
        return Ok(Some((
            Entry {
                name,
                lead: content[..after_name].to_string(),
                value_raw: String::new(),
                value: None,
                style: ValueStyle::Bare,
                trail: String::new(),
                ending: ending.to_string(),
            },
            1,
        )));
    }
    if content_bytes[i] == b'#' {
        // Bare `KEY` with a trailing comment.
        return Ok(Some((
            Entry {
                name,
                lead: content[..after_name].to_string(),
                value_raw: String::new(),
                value: None,
                style: ValueStyle::Bare,
                trail: content[after_name..].to_string(),
                ending: ending.to_string(),
            },
            1,
        )));
    }
    if content_bytes[i] != b'=' {
        return Err(format!(
            "line {line_no} is not a comment, blank line, or KEY=value entry: {content:?}"
        ));
    }
    i += 1;
    while i < content_bytes.len() && (content_bytes[i] == b' ' || content_bytes[i] == b'\t') {
        i += 1;
    }
    if i >= content_bytes.len() {
        // `KEY=` with an empty value.
        return Ok(Some((
            Entry {
                name,
                lead: content[..i].to_string(),
                value_raw: String::new(),
                value: Some(String::new()),
                style: ValueStyle::Unquoted,
                trail: String::new(),
                ending: ending.to_string(),
            },
            1,
        )));
    }
    match content_bytes[i] {
        b'\'' => {
            // Single-quoted: literal until the next `'`.
            let value_start = i + 1;
            let mut j = value_start;
            while j < content_bytes.len() && content_bytes[j] != b'\'' {
                j += 1;
            }
            if j >= content_bytes.len() {
                return Err(format!("line {line_no}: unterminated single-quoted value"));
            }
            let value = content[value_start..j].to_string();
            let trail = parse_trail(content, j + 1, line_no)?;
            Ok(Some((
                Entry {
                    name,
                    lead: content[..i].to_string(),
                    value_raw: content[i..=j].to_string(),
                    value: Some(value),
                    style: ValueStyle::Single,
                    trail,
                    ending: ending.to_string(),
                },
                1,
            )))
        }
        b'"' => {
            // Double-quoted: escapes only, may span lines, so
            // it scans the rest of the file from the opening
            // quote (offsets in `rest` match `content` up to
            // the first newline).
            parse_double_quoted(rest, i, name, line_no)
        }
        b'#' => {
            // `KEY=# comment`: an empty unquoted value.
            Ok(Some((
                Entry {
                    name,
                    lead: content[..i].to_string(),
                    value_raw: String::new(),
                    value: Some(String::new()),
                    style: ValueStyle::Unquoted,
                    trail: content[i..].to_string(),
                    ending: ending.to_string(),
                },
                1,
            )))
        }
        _ => {
            // Unquoted: until `#` or end of line, trailing
            // whitespace trimmed from the value.
            let value_start = i;
            let mut j = i;
            while j < content_bytes.len() && content_bytes[j] != b'#' {
                j += 1;
            }
            let mut value_end = j;
            while value_end > value_start
                && (content_bytes[value_end - 1] == b' ' || content_bytes[value_end - 1] == b'\t')
            {
                value_end -= 1;
            }
            // phpdotenv rejects internal whitespace in an
            // unquoted value ('unexpected whitespace'): `NOTE=two
            // words` fails to load in Laravel, so wiring a file
            // containing it and reporting success would be a lie.
            // Trailing whitespace before a comment is fine: it
            // was trimmed above.
            if content[value_start..value_end].chars().any(|c| c == ' ' || c == '\t') {
                return Err(format!("line {line_no}: unexpected whitespace in unquoted value"));
            }
            let value = content[value_start..value_end].to_string();
            let trail = content[value_end..].to_string();
            Ok(Some((
                Entry {
                    name,
                    lead: content[..value_start].to_string(),
                    value_raw: content[value_start..value_end].to_string(),
                    value: Some(value),
                    style: ValueStyle::Unquoted,
                    trail,
                    ending: ending.to_string(),
                },
                1,
            )))
        }
    }
}

/// Text after a quoted value on its line: whitespace, then an
/// optional `#` comment, then end of line. Anything else is
/// malformed.
fn parse_trail(content: &str, mut i: usize, line_no: usize) -> Result<String, String> {
    let bytes = content.as_bytes();
    let trail_start = i;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() {
        return Ok(content[trail_start..].to_string());
    }
    if bytes[i] == b'#' {
        return Ok(content[trail_start..].to_string());
    }
    Err(format!("line {line_no}: unexpected text after a quoted value: {:?}", &content[i..]))
}

/// Parse a double-quoted value starting at `rest[i]` (the
/// opening `"`), scanning past the first line when the value
/// spans lines. Only `\"`, `\\`, `\$`, `\f`, `\n`, `\r`,
/// `\t`, `\v` are escapes (phpdotenv); anything else is an
/// error ('unexpected escape sequence', matching phpdotenv).
fn parse_double_quoted(
    rest: &str,
    i: usize,
    name: String,
    line_no: usize,
) -> Result<Option<(Entry, usize)>, String> {
    let bytes = rest.as_bytes();
    let mut j = i + 1;
    let mut value = String::new();
    let mut lines = 1;
    loop {
        if j >= bytes.len() {
            return Err(format!("line {line_no}: unterminated double-quoted value"));
        }
        match bytes[j] {
            b'"' => break,
            b'\\' => {
                if j + 1 >= bytes.len() {
                    return Err(format!("line {line_no}: unterminated double-quoted value"));
                }
                let escaped = bytes[j + 1];
                let unescaped = match escaped {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'$' => '$',
                    b'f' => '\u{000C}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'v' => '\u{000B}',
                    _ => {
                        // phpdotenv rejects every other escape
                        // ('an unexpected escape sequence'): a
                        // file with one cannot load in Laravel,
                        // so keeping it and reporting a
                        // successful wire would be a lie. This
                        // also covers a backslash before a line
                        // break or a multi-byte character, which
                        // phpdotenv rejects the same way.
                        return Err(format!("line {line_no}: unexpected escape sequence"));
                    }
                };
                value.push(unescaped);
                j += 2;
            }
            b'\n' => {
                value.push('\n');
                lines += 1;
                j += 1;
            }
            _ => {
                // Copy one UTF-8 character (a byte slice would
                // split multibyte characters). The text was
                // validated as UTF-8 before parsing, and `j`
                // always sits on a character boundary.
                let ch_len = utf8_len(bytes[j]);
                value.push_str(&rest[j..j + ch_len]);
                j += ch_len;
            }
        }
    }
    // `j` is the closing quote. The trail is the rest of that
    // physical line, and the ending is that line's ending.
    let after = j + 1;
    let line_end = rest[after..].find('\n').map(|o| after + o).unwrap_or(bytes.len());
    let mut trail_end = line_end;
    let mut entry_ending = "";
    if line_end < bytes.len() {
        entry_ending = "\n";
        if trail_end > after && bytes[trail_end - 1] == b'\r' {
            trail_end -= 1;
            entry_ending = "\r\n";
        }
    }
    let trail = parse_trail(&rest[after..trail_end], 0, line_no)?;
    Ok(Some((
        Entry {
            name,
            lead: rest[..i].to_string(),
            value_raw: rest[i..=j].to_string(),
            value: Some(value),
            style: ValueStyle::Double,
            trail,
            ending: entry_ending.to_string(),
        },
        lines,
    )))
}

/// Length in bytes of the UTF-8 character starting with `byte`.
fn utf8_len(byte: u8) -> usize {
    if byte < 0x80 {
        1
    } else if byte >> 5 == 0b110 {
        2
    } else if byte >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Result of `apply_env_writes`.
#[derive(Debug, Clone)]
pub struct EnvWriteResult {
    /// Keys actually written (added or changed).
    pub keys: Vec<String>,
    /// Backup path when a backup was created by this call;
    /// `None` when no backup was needed (nothing changed) or
    /// one already existed.
    pub backup: Option<PathBuf>,
    /// Whether the file changed.
    pub changed: bool,
}

/// Read and validate a `.env` file for the given writes,
/// without changing it: UTF-8, no NUL, no bare CR, parseable,
/// no duplicate target key. Shared by `apply_env_writes` and
/// the pre-write check in `db.wire_env`, so a broken file fails
/// the wire before any side effect (like creating a database).
/// Returns the path to operate on: a symlinked `.env` resolves
/// to its target (see `resolve_env_path`), anything else comes
/// back unchanged.
fn read_and_validate_env(
    path: &Path,
    writes: &[(String, String)],
) -> Result<(PathBuf, String, Vec<Part>), String> {
    let path = resolve_env_path(path)?;
    let bytes = fs::read(&path)
        .map_err(|e| format!("no .env file at {}; refusing to create one: {e}", path.display()))?;
    let text = String::from_utf8(bytes)
        .map_err(|e| format!("{} is not valid UTF-8: {e}", path.display()))?;
    if text.contains('\0') {
        return Err(format!("{} contains a NUL byte; refusing to edit it", path.display()));
    }
    // phpdotenv splits lines on `\r\n`, `\n`, or `\r`
    // (Parser.php), so a bare `\r` is a line break there, not a
    // character inside a value. Refuse a file with one:
    // parsing it as `\n`-only lines would misread entries
    // (a quoted value split by a bare `\r` looks whole here
    // but is unterminated to phpdotenv).
    for (i, byte) in text.as_bytes().iter().enumerate() {
        if *byte == b'\r' && text.as_bytes().get(i + 1) != Some(&b'\n') {
            return Err(format!(
                "{} contains a bare carriage return; refusing to edit it",
                path.display()
            ));
        }
    }
    let parts = parse_env(&text)?;
    for (key, _) in writes {
        let count = parts.iter().filter(|p| matches!(p, Part::Entry(e) if e.name == *key)).count();
        if count > 1 {
            return Err(format!(
                "refusing to edit {}: key {key:?} appears {count} times; remove the duplicate first",
                path.display()
            ));
        }
    }
    Ok((path, text, parts))
}

/// Resolve the `.env` path to operate on. A symlinked `.env`
/// is edited through its target: the reader and the backup
/// follow the link, but the final rename would replace the
/// link itself, leaving the target unedited and the project no
/// longer following it. The target must sit inside the project
/// dir (the link's parent): a link out of the project would
/// edit a file this wire was never asked to touch.
fn resolve_env_path(path: &Path) -> Result<PathBuf, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("no .env file at {}; refusing to create one: {e}", path.display()))?;
    if !metadata.file_type().is_symlink() {
        return Ok(path.to_path_buf());
    }
    let target = fs::canonicalize(path)
        .map_err(|e| format!("cannot resolve symlinked .env at {}: {e}", path.display()))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|e| format!("cannot resolve {}: {e}", parent.display()))?;
    if !target.starts_with(&canonical_parent) {
        return Err(format!(
            "refusing to edit {}: it is a symlink to {} outside the project",
            path.display(),
            target.display()
        ));
    }
    Ok(target)
}

/// A non-empty entry for `key` anywhere in the file, if
/// one exists. Last-wins (R4-R3) is NOT the right read here:
/// phpdotenv's `createImmutable` keeps a variable already set
/// in the real environment over EVERY file entry, so a set
/// entry anywhere can be the value Laravel reads when the
/// process was started with that variable exported — with
/// `DB_URL=remote` followed by `DB_URL=` (empty last), the
/// file's last value is empty but the exported value survives
/// and Laravel still connects remote (R5-C1). The check is
/// therefore fail-closed over every occurrence; an operator
/// who wants the wire must remove the stale line.
fn any_non_empty_url_entry<'a>(parts: &'a [Part], key: &str) -> Option<&'a Entry> {
    parts.iter().find_map(|p| match p {
        Part::Entry(e) if e.name == key => {
            e.value.as_ref().filter(|value| !value.trim().is_empty()).map(|_| e)
        }
        _ => None,
    })
}

/// Refuse when `url_key` holds a non-empty value: Laravel
/// lets `DB_URL` / `REDIS_URL` override the individual host
/// and port fields, so wiring a file that sets one would
/// report success while the project keeps connecting to the
/// URL's host. Empty, commented-out, and bare keys do not
/// trigger it. Shared by the preflight (`validate_env_writes`)
/// and the writer (`apply_env_writes`), so an edit that lands
/// between the two is still caught (R4-R4).
fn check_url_key(path: &Path, parts: &[Part], url_key: Option<&str>) -> Result<(), String> {
    if let Some(key) = url_key
        && any_non_empty_url_entry(parts, key).is_some()
    {
        return Err(format!(
            "refusing to wire {}: {key} is set to a non-empty value, and Laravel lets it override the host and port this wire writes; remove it first",
            path.display()
        ));
    }
    Ok(())
}

/// Check a `.env` file can be edited for `writes`, without
/// changing it. The writer re-validates at write time; this is
/// only a fail-fast check so the caller can refuse before any
/// side effect. A concurrent external edit between this check
/// and the write is still caught by the writer's re-read
/// (except one landing in the instant between the re-read and
/// the rename; see R3-C3).
/// When `url_key` is set, a non-empty value for it refuses the
/// check too: Laravel lets `DB_URL` / `REDIS_URL` override the
/// individual host and port fields, so wiring a file that sets
/// one would report success while the project keeps connecting
/// to the URL's host. Empty, commented-out, and bare keys do
/// not trigger it.
pub(crate) fn validate_env_writes(
    path: &Path,
    writes: &[(String, String)],
    url_key: Option<&str>,
) -> Result<(), String> {
    let (_, _, parts) = read_and_validate_env(path, writes)?;
    check_url_key(path, &parts, url_key)
}

/// Remove a backup this call made (best effort). Only a
/// backup this call published (`Some`) is ever removed; a
/// backup from an earlier wire (`None`) is never touched.
/// Used on every failure after the backup is published, so a
/// failed wire never leaves a backup that holds bytes an
/// external edit has since replaced (R3-C4 for the publish
/// failure, R4-R5 for the temp-file failures).
fn remove_own_backup(backup: &Option<PathBuf>) {
    if let Some(backup_path) = backup {
        let _ = fs::remove_file(backup_path);
    }
}

/// Test-only hook (R4-R6): a test registers a callback that
/// runs just before `publish_env_write`, so an edit can be
/// placed deterministically after the writer's snapshot and
/// before publication. Production code never sets it; the
/// hook fires only for the registered path, so parallel lib
/// tests on other paths are unaffected.
#[cfg(test)]
type TestPublishHook = Option<(PathBuf, Box<dyn Fn(&Path) + Send>)>;

#[cfg(test)]
static TEST_PUBLISH_HOOK: std::sync::Mutex<TestPublishHook> = std::sync::Mutex::new(None);

#[cfg(test)]
fn run_test_publish_hook(path: &Path) {
    let guard = TEST_PUBLISH_HOOK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((registered, hook)) = guard.as_ref()
        && registered == path
    {
        hook(path);
    }
}

/// Write `writes` into the `.env` at `path`, preserving
/// comments, order, and quote styles, and refusing duplicate
/// target keys. A missing `.env` is an error, not a file to
/// create: wiring a project without one would invent config
/// the operator never wrote. When `url_key` is set, the check
/// for it runs again against the snapshot this call parsed,
/// so an edit that landed after the preflight (`validate_env_writes`)
/// is still refused (R4-R4); the preflight's only job is to
/// fail fast before the auto-create.
pub fn apply_env_writes(
    path: &Path,
    writes: &[(String, String)],
    url_key: Option<&str>,
) -> Result<EnvWriteResult, String> {
    let (path, text, parts) = read_and_validate_env(path, writes)?;
    check_url_key(&path, &parts, url_key)?;
    let ending = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut new_text = String::new();
    let mut written: Vec<String> = Vec::new();
    let mut changed = false;
    for part in &parts {
        match part {
            Part::Raw(raw) => new_text.push_str(raw),
            Part::Entry(entry) => {
                match writes.iter().find(|(key, _)| *key == entry.name) {
                    Some((_, new_value)) => {
                        // Already the desired value: keep the
                        // entry verbatim (a bare key always
                        // counts as a change: it has no value).
                        if entry.value.as_deref() == Some(new_value.as_str()) {
                            new_text.push_str(&entry.original());
                        } else {
                            new_text.push_str(&entry.render(new_value));
                            written.push(entry.name.clone());
                            changed = true;
                        }
                    }
                    None => new_text.push_str(&entry.original()),
                }
            }
        }
    }
    for (key, value) in writes {
        if parts.iter().any(|p| matches!(p, Part::Entry(e) if e.name == *key)) {
            continue;
        }
        if !new_text.is_empty() && !new_text.ends_with('\n') {
            new_text.push_str(ending);
        }
        new_text.push_str(&format!("{key}={value}{ending}"));
        written.push(key.clone());
        changed = true;
    }
    if !changed {
        return Ok(EnvWriteResult { keys: Vec::new(), backup: None, changed: false });
    }
    // Backup once, before the first change; an existing backup
    // is never overwritten (it may hold the operator's
    // pre-Herd values from an earlier wire).
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".env".to_string());
    let backup_path = path.with_file_name(format!("{file_name}{ENV_BACKUP_SUFFIX}"));
    let backup = if backup_path.exists() {
        None
    } else {
        // Publish through a staging file: a direct copy to
        // the final path can leave a partial backup behind
        // (disk full mid-copy), and the next retry would see
        // the path, skip the backup, and overwrite `.env`
        // with no complete original to unwind to.
        let staging =
            path.with_file_name(format!(".env.universal-herd-backup-tmp-{}", unique_suffix()));
        if let Err(error) = fs::copy(&path, &staging) {
            let _ = fs::remove_file(&staging);
            return Err(format!("failed to back up {}: {error}", path.display()));
        }
        match publish_no_overwrite(&staging, &backup_path) {
            Ok(true) => Some(backup_path),
            // A backup appeared in between: keep it, it holds
            // an older original, which is what the backup is for.
            Ok(false) => None,
            Err(error) => {
                let _ = fs::remove_file(&staging);
                return Err(format!(
                    "failed to back up {} to {}: {error}",
                    path.display(),
                    backup_path.display()
                ));
            }
        }
    };
    // Atomic write: temp file in the same dir, then rename.
    // The temp file is created with the original's
    // permissions BEFORE any data is written (a 0600 `.env`
    // must never sit briefly as 0644 under the process umask),
    // and a failure to set them aborts the write instead of
    // being ignored.
    let tmp_path = path.with_file_name(format!("{ENV_TMP_PREFIX}{}", unique_suffix()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = fs::metadata(&path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600);
        let mut tmp_file =
            match fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp_path) {
                Ok(file) => file,
                Err(error) => {
                    // R4-R5: the backup is already published;
                    // a failed wire must not leave it behind.
                    remove_own_backup(&backup);
                    return Err(format!("failed to write {}: {error}", tmp_path.display()));
                }
            };
        if let Err(error) = tmp_file.write_all(new_text.as_bytes()) {
            let _ = fs::remove_file(&tmp_path);
            remove_own_backup(&backup);
            return Err(format!("failed to write {}: {error}", tmp_path.display()));
        }
        if let Err(error) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp_path);
            remove_own_backup(&backup);
            return Err(format!("failed to set permissions on {}: {error}", tmp_path.display()));
        }
        drop(tmp_file);
    }
    #[cfg(not(unix))]
    {
        if let Err(error) = fs::write(&tmp_path, &new_text) {
            let _ = fs::remove_file(&tmp_path);
            // R4-R5: the backup is already published; a failed
            // wire must not leave it behind.
            remove_own_backup(&backup);
            return Err(format!("failed to write {}: {error}", tmp_path.display()));
        }
    }
    // R4-R6: test-only hook, placed after the snapshot and the
    // temp write and before the re-read, so a test can edit
    // the file deterministically in that window. Production
    // code never sets it.
    #[cfg(test)]
    run_test_publish_hook(&path);
    // R2-R10: re-read before the rename, so a concurrent edit
    // that landed before the re-read is refused instead of
    // silently overwritten (an edit in the instant between the
    // re-read and the rename can still be lost; see R3-C3).
    if let Err(error) = publish_env_write(&path, &tmp_path, &text) {
        // R3-C4: the wire failed after the backup was
        // published, so the backup holds bytes an external edit
        // has since replaced. It must not stand as "the
        // original" for a retry, which would overwrite the edit
        // with no backup of it. Removing it is safe on every
        // publish failure: the target is untouched on all of
        // them (the rename only happens on success), so the
        // retry backs up whatever is current then.
        remove_own_backup(&backup);
        return Err(error);
    }
    Ok(EnvWriteResult { keys: written, backup, changed: true })
}

/// Publish `tmp` as `file` without overwriting an existing
/// file: hard link first (fails EEXIST when the target
/// exists), falling back to a rename of the complete staging
/// file on filesystems without hard links. Returns whether the
/// file was published (`false` when it already existed). The
/// temp file is removed on every path. Only the hard-link
/// path is atomic against a target appearing in between; the
/// rename fallback re-checks the target just before the
/// rename, and that check-then-rename is NOT atomic against
/// an external writer (R4-C2). The never-overwrite guarantee
/// for the fallback rests on the database lock: the only
/// daemon writer runs under it (single writer), so no daemon
/// writer can appear in between — an operator creating the
/// backup path in that instant would still have it
/// overwritten, the same class of window as the re-read race
/// (R3-C3). No portable no-replace rename exists on the
/// fallback filesystems (`renameat2(RENAME_NOREPLACE)` is
/// Linux-only, `renameatx_np(RENAME_EXCL)` is macOS-only),
/// so the guarantee is documented here, not claimed as
/// atomic.
fn publish_no_overwrite(tmp: &Path, file: &Path) -> Result<bool, String> {
    match fs::hard_link(tmp, file) {
        Ok(()) => {
            let _ = fs::remove_file(tmp);
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(tmp);
            Ok(false)
        }
        // No hard links (exFAT/FAT32): move the complete
        // staging file into place. A rename is atomic and keeps
        // the staging file's mode (copied from the original by
        // `fs::copy`), where creating the target and copying
        // into it would expose a 0644 window under the process
        // umask and a partial file a retry would trust as the
        // backup. The target is re-checked just before the
        // rename (see `publish_staging_by_rename`): the only
        // caller runs under the database lock (single writer),
        // so no daemon writer can appear in between.
        Err(_) => publish_staging_by_rename(tmp, file),
    }
}

/// Move the complete staging file `tmp` into place as `file`.
/// The exists-check just before the rename is NOT atomic
/// against an external writer (R4-C2): an operator creating
/// `file` in the check-to-rename instant would have it
/// overwritten, even though this returns `false` when the
/// file already existed at the check. The caller must run
/// under the database lock, which serializes the daemon's own
/// writers; the check only protects against a target that
/// existed before the call. Returns whether the file was
/// published (`false` when it already existed at the check).
/// The staging file is removed on every path.
fn publish_staging_by_rename(tmp: &Path, file: &Path) -> Result<bool, String> {
    if file.exists() {
        let _ = fs::remove_file(tmp);
        return Ok(false);
    }
    if let Err(error) = fs::rename(tmp, file) {
        let _ = fs::remove_file(tmp);
        return Err(format!("failed to publish backup into {}: {error}", file.display()));
    }
    Ok(true)
}

/// Move the finished temp file into place as `.env`, but only
/// when the target still holds the text this write was built
/// from: an external edit between the initial read and the
/// re-read must not be silently overwritten. An edit that lands
/// after the re-read, in the instant before the rename, can
/// still be lost: the re-read narrows the window to that
/// instant, it does not close it (R3-C3). The temp file is
/// removed on every path.
fn publish_env_write(path: &Path, tmp_path: &Path, expected: &str) -> Result<(), String> {
    match fs::read(path) {
        Ok(current) if current == expected.as_bytes() => {}
        Ok(_) => {
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "{} changed since it was read; refusing to overwrite the new content",
                path.display()
            ));
        }
        Err(error) => {
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "failed to re-read {} before publishing the write: {error}",
                path.display()
            ));
        }
    }
    if let Err(error) = fs::rename(tmp_path, path) {
        let _ = fs::remove_file(tmp_path);
        return Err(format!(
            "failed to move {} into {}: {error}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Whether `dir` looks like a Laravel project (design doc
/// Q10): an `artisan` file at the root, or a `composer.json`
/// whose `require` or `require-dev` names
/// `laravel/framework`. An unparsable `composer.json` means
/// not Laravel, unless `artisan` exists (fail closed).
pub fn looks_like_laravel(dir: &Path) -> bool {
    if dir.join("artisan").is_file() {
        return true;
    }
    let Ok(text) = fs::read_to_string(dir.join("composer.json")) else {
        return false;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    ["require", "require-dev"].iter().any(|section| {
        json.get(section)
            .and_then(|value| value.as_object())
            .is_some_and(|requires| requires.contains_key("laravel/framework"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(text: &str, writes: &[(&str, &str)]) -> Result<(String, EnvWriteResult), String> {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, text).unwrap();
        let owned: Vec<(String, String)> =
            writes.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let result = apply_env_writes(&path, &owned, None)?;
        let after = fs::read_to_string(&path).unwrap();
        let _ = fs::remove_dir_all(&dir);
        Ok((after, result))
    }

    #[test]
    fn replaces_value_preserving_comments_order_and_quotes() {
        let text = "# Laravel app\nAPP_NAME=MyApp\n\nDB_HOST=oldhost # keep me\nDB_PORT='5432'\nDB_PASSWORD=\"secret\"\n";
        let (after, result) = apply(
            text,
            &[
                ("DB_HOST", "127.0.0.1"),
                ("DB_PORT", "5432"),
                ("DB_PASSWORD", ""),
                ("DB_DATABASE", "appdb"),
            ],
        )
        .unwrap();
        assert_eq!(
            after,
            "# Laravel app\nAPP_NAME=MyApp\n\nDB_HOST=127.0.0.1 # keep me\nDB_PORT='5432'\nDB_PASSWORD=\"\"\nDB_DATABASE=appdb\n"
        );
        assert_eq!(result.keys, vec!["DB_HOST", "DB_PASSWORD", "DB_DATABASE"]);
        assert!(result.changed);
        assert!(result.backup.is_some(), "first change takes a backup");
    }

    #[test]
    fn already_correct_values_change_nothing_and_take_no_backup() {
        let text = "DB_HOST=127.0.0.1\nDB_PORT=6379\n";
        let (after, result) =
            apply(text, &[("DB_HOST", "127.0.0.1"), ("DB_PORT", "6379")]).unwrap();
        assert_eq!(after, text);
        assert!(!result.changed);
        assert!(result.keys.is_empty());
        assert!(result.backup.is_none());
    }

    #[test]
    fn backup_is_not_overwritten_by_a_second_wire() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, "DB_HOST=old\n").unwrap();
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        let first = apply_env_writes(&path, &writes, None).unwrap();
        let backup = first.backup.clone().unwrap();
        assert_eq!(fs::read_to_string(&backup).unwrap(), "DB_HOST=old\n");
        fs::write(&path, "DB_HOST=other\n").unwrap();
        let second = apply_env_writes(&path, &writes, None).unwrap();
        assert!(second.backup.is_none(), "existing backup is kept");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "DB_HOST=old\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_target_key_is_refused() {
        let text = "DB_HOST=one\nDB_HOST=two\n";
        let err = apply(text, &[("DB_HOST", "127.0.0.1")]).unwrap_err();
        assert!(err.contains("appears 2 times"), "{err}");
        // A duplicate of an unrelated key does not block wiring.
        let (after, _) = apply(text, &[("DB_PORT", "5432")]).unwrap();
        assert_eq!(after, "DB_HOST=one\nDB_HOST=two\nDB_PORT=5432\n");
    }

    #[test]
    fn validate_env_writes_checks_without_changing_the_file() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        // A good file validates and is left byte-for-byte.
        fs::write(&path, "DB_HOST=old\n").unwrap();
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        validate_env_writes(&path, &writes, None).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "DB_HOST=old\n");
        // A duplicate target key, a missing file, and a bare CR
        // all fail the check.
        fs::write(&path, "DB_HOST=one\nDB_HOST=two\n").unwrap();
        let err = validate_env_writes(&path, &writes, None).unwrap_err();
        assert!(err.contains("appears 2 times"), "{err}");
        fs::write(&path, "DB_HOST=old\rDB_PORT=1\n").unwrap();
        let err = validate_env_writes(&path, &writes, None).unwrap_err();
        assert!(err.contains("bare carriage return"), "{err}");
        let missing = dir.join("no-such.env");
        let err = validate_env_writes(&missing, &writes, None).unwrap_err();
        assert!(err.contains("no .env file"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_env_writes_refuses_a_set_url_key() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        // A non-empty URL key refuses the wire, naming the key.
        fs::write(&path, "DB_HOST=old\nDB_URL=postgres://root@db:5432/app\n").unwrap();
        let err = validate_env_writes(&path, &writes, Some("DB_URL")).unwrap_err();
        assert!(err.contains("DB_URL"), "{err}");
        // Empty, commented-out, and bare keys do not trigger it.
        for text in [
            "DB_HOST=old\nDB_URL=\n",
            "DB_HOST=old\nDB_URL=\"\"\n",
            "DB_HOST=old\n# DB_URL=postgres://root@db:5432/app\n",
            "DB_HOST=old\nDB_URL\n",
        ] {
            fs::write(&path, text).unwrap();
            validate_env_writes(&path, &writes, Some("DB_URL")).unwrap();
        }
        // The refusal is per key: a set REDIS_URL does not
        // block a database wire, and vice versa.
        fs::write(&path, "DB_HOST=old\nREDIS_URL=redis://127.0.0.1:6379\n").unwrap();
        validate_env_writes(&path, &writes, Some("DB_URL")).unwrap();
        let err = validate_env_writes(&path, &writes, Some("REDIS_URL")).unwrap_err();
        assert!(err.contains("REDIS_URL"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn url_check_refuses_any_non_empty_assignment() {
        // R5-C1: last-wins (R4-R3) is the wrong read for the
        // URL check — `createImmutable` keeps an
        // already-exported value over EVERY file entry, so a
        // set entry anywhere in the file can be what Laravel
        // reads. The check refuses when ANY occurrence is
        // non-empty; all-empty duplicates still pass.
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        // Empty first, set last: refused.
        fs::write(&path, "DB_HOST=old\nDB_URL=\nDB_URL=postgres://remote/app\n").unwrap();
        let err = validate_env_writes(&path, &writes, Some("DB_URL")).unwrap_err();
        assert!(err.contains("DB_URL"), "{err}");
        // Set first, empty last: ALSO refused — the exported
        // value survives the empty last entry, so Laravel
        // still connects remote. The old last-wins read let
        // this through.
        fs::write(&path, "DB_HOST=old\nDB_URL=postgres://remote/app\nDB_URL=\n").unwrap();
        let err = validate_env_writes(&path, &writes, Some("DB_URL")).unwrap_err();
        assert!(err.contains("DB_URL"), "{err}");
        // All-empty duplicates pass.
        fs::write(&path, "DB_HOST=old\nDB_URL=\nDB_URL=\n").unwrap();
        validate_env_writes(&path, &writes, Some("DB_URL")).unwrap();
        // Same rule for REDIS_URL.
        fs::write(&path, "DB_HOST=old\nREDIS_URL=redis://remote:6379\nREDIS_URL=\n").unwrap();
        let err = validate_env_writes(&path, &writes, Some("REDIS_URL")).unwrap_err();
        assert!(err.contains("REDIS_URL"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writer_rechecks_the_url_key_against_its_own_snapshot() {
        // R4-R4: an edit that adds a URL key after the
        // preflight but before the writer's read must be
        // refused by the writer itself. The preflight passes
        // here; the editor's addition lands between the two
        // calls, exactly the window the finding names.
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        fs::write(&path, "DB_HOST=old\n").unwrap();
        validate_env_writes(&path, &writes, Some("DB_URL")).unwrap();
        fs::write(&path, "DB_HOST=old\nDB_URL=postgres://remote/app\n").unwrap();
        let err = apply_env_writes(&path, &writes, Some("DB_URL")).unwrap_err();
        assert!(err.contains("DB_URL"), "{err}");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "DB_HOST=old\nDB_URL=postgres://remote/app\n",
            "a refused writer must leave the file alone"
        );
        assert!(
            !dir.join(".env.universal-herd.bak").exists(),
            "a writer refused before the backup must not leave one behind"
        );
        // Without the URL key the same edit is accepted and
        // preserved, as before.
        let result = apply_env_writes(&path, &writes, None).unwrap();
        assert!(result.changed);
        assert!(fs::read_to_string(&path).unwrap().contains("DB_URL=postgres://remote/app\n"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn symlinked_env_is_edited_through_its_target() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.env");
        fs::write(&target, "DB_HOST=old\n").unwrap();
        let link = dir.join(".env");
        symlink(&target, &link).unwrap();
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        let result = apply_env_writes(&link, &writes, None).unwrap();
        assert!(result.changed);
        // The link survives; the target holds the new value.
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "DB_HOST=127.0.0.1\n");
        // The backup sits next to the target, not the link.
        assert!(dir.join("real.env.universal-herd.bak").exists());
        assert!(!dir.join(".env.universal-herd.bak").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn symlinked_env_outside_the_project_is_refused() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        let outside =
            std::env::temp_dir().join(format!("herd-env-test-{}-outside", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let target = outside.join("shared.env");
        fs::write(&target, "DB_HOST=old\n").unwrap();
        let link = dir.join(".env");
        symlink(&target, &link).unwrap();
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        let err = validate_env_writes(&link, &writes, None).unwrap_err();
        assert!(err.contains("outside the project"), "{err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "DB_HOST=old\n");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn backup_leaves_no_staging_file_behind() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, "DB_HOST=old\n").unwrap();
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        let first = apply_env_writes(&path, &writes, None).unwrap();
        let backup = first.backup.clone().unwrap();
        assert_eq!(fs::read_to_string(&backup).unwrap(), "DB_HOST=old\n");
        // A second wire finds the backup already there and
        // takes no new one; neither wire leaves a staging file.
        fs::write(&path, "DB_HOST=other\n").unwrap();
        let second = apply_env_writes(&path, &writes, None).unwrap();
        assert!(second.backup.is_none(), "existing backup is kept");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "DB_HOST=old\n");
        let staging_left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("backup-tmp"))
            .collect();
        assert!(staging_left.is_empty(), "staging files left: {staging_left:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn temp_file_keeps_the_original_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        for mode in [0o600, 0o644] {
            fs::write(&path, "DB_HOST=old\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            apply_env_writes(&path, &writes, None).unwrap();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                mode,
                "wiring must preserve the original mode {mode:o}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_env_write_refuses_a_changed_target() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, "DB_HOST=old\n").unwrap();
        let tmp = dir.join("tmp.env");
        fs::write(&tmp, "DB_HOST=127.0.0.1\n").unwrap();
        publish_env_write(&path, &tmp, "DB_HOST=old\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "DB_HOST=127.0.0.1\n");
        assert!(!tmp.exists(), "the temp file is consumed by the rename");
        // An external edit between the read and the rename is
        // refused: the new content survives and the temp file
        // is removed.
        fs::write(&tmp, "DB_HOST=127.0.0.1\n").unwrap();
        let err = publish_env_write(&path, &tmp, "DB_HOST=old\n").unwrap_err();
        assert!(err.contains("changed since it was read"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "DB_HOST=127.0.0.1\n");
        assert!(!tmp.exists(), "the temp file is removed on refusal");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_staging_by_rename_moves_the_complete_file_with_its_mode() {
        // R3-C1: the no-hard-link fallback must publish the
        // complete staging file atomically and keep its mode,
        // not create the target with default permissions and
        // fill it in place (a 0600 `.env` would become a 0644
        // backup, and a crash mid-copy would leave a partial
        // file a retry trusts).
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let staging = dir.join("staging");
        let target = dir.join("backup");
        fs::write(&staging, "original\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staging, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(publish_staging_by_rename(&staging, &target).unwrap());
        assert!(!staging.exists(), "the staging file is consumed by the rename");
        assert_eq!(fs::read_to_string(&target).unwrap(), "original\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600,
                "the published backup keeps the staging file's mode"
            );
        }
        // An existing target is never overwritten.
        fs::write(&staging, "second\n").unwrap();
        assert!(!publish_staging_by_rename(&staging, &target).unwrap());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original\n");
        assert!(!staging.exists(), "the staging file is removed even when not published");
        // A missing staging file is an error, and leaves no
        // target behind.
        let missing = dir.join("missing-staging");
        let fresh = dir.join("fresh-target");
        assert!(publish_staging_by_rename(&missing, &fresh).is_err());
        assert!(!fresh.exists(), "a failed publish leaves no target behind");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn backup_keeps_the_original_mode() {
        // R3-C1 (guard): the backup of a 0600 `.env` is 0600,
        // not 0644 under the process umask — on filesystems
        // with hard links the link keeps the mode, and the
        // rename fallback keeps the staging file's (copied)
        // mode. This passes on the hard-link path already; it
        // pins the requirement the fallback must also meet.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, "DB_HOST=old\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        let result = apply_env_writes(&path, &writes, None).unwrap();
        let backup = result.backup.expect("first change takes a backup");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "DB_HOST=old\n");
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600,
            "the backup keeps the original's mode"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Register a test-only publish hook for `path` that runs
    /// `edit` just before `publish_env_write`; unregisters on
    /// drop, so a panic cannot leak it into another test.
    struct PublishHookGuard;
    impl PublishHookGuard {
        fn set(path: &Path, edit: impl Fn(&Path) + Send + 'static) -> Self {
            let mut guard = TEST_PUBLISH_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some((path.to_path_buf(), Box::new(edit)));
            PublishHookGuard
        }
    }
    impl Drop for PublishHookGuard {
        fn drop(&mut self) {
            let mut guard = TEST_PUBLISH_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
    }

    #[test]
    fn failed_publish_removes_the_backup_this_call_made() {
        // R3-C4 + R4-R6: when the publish fails (here: a
        // concurrent edit between the snapshot and the
        // re-read), the backup this call published must go
        // with it — it holds bytes the edit has since
        // replaced, and a retry would treat it as permanent
        // and overwrite the edit with no backup of that
        // state. The edit is placed deterministically by the
        // test-only publish hook, so one attempt is enough:
        // the old ten-attempt timing loop could fail even
        // when the cleanup was correct, whenever the editor
        // finished before the writer's read.
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let backup_path = dir.join(".env.universal-herd.bak");
        fs::write(&path, "DB_HOST=old\n").unwrap();
        let writes = vec![("DB_HOST".to_string(), "127.0.0.1".to_string())];
        let hook = PublishHookGuard::set(&path, |p| {
            let text = fs::read_to_string(p).unwrap();
            fs::write(p, text.replace("DB_HOST=old\n", "DB_HOST=edited\n")).unwrap();
        });
        let err = apply_env_writes(&path, &writes, None).unwrap_err();
        assert!(err.contains("changed since it was read"), "{err}");
        assert!(!backup_path.exists(), "the backup of a failed wire must not survive it");
        drop(hook);
        // A retry now backs up the edited bytes, not the
        // pre-edit ones: the unwinding story is intact.
        let result = apply_env_writes(&path, &writes, None).unwrap();
        let backup = result.backup.expect("the retry takes a fresh backup");
        assert!(
            fs::read_to_string(&backup).unwrap().contains("DB_HOST=edited\n"),
            "the retry's backup must hold the edited bytes"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_prefix_and_bare_key_and_commented_key() {
        let text = "export DB_HOST=old\nDB_PORT\n# DB_PASSWORD=commented-out\n";
        let (after, result) =
            apply(text, &[("DB_HOST", "127.0.0.1"), ("DB_PORT", "5432"), ("DB_PASSWORD", "")])
                .unwrap();
        assert_eq!(
            after,
            "export DB_HOST=127.0.0.1\nDB_PORT=5432\n# DB_PASSWORD=commented-out\nDB_PASSWORD=\n"
        );
        assert_eq!(result.keys, vec!["DB_HOST", "DB_PORT", "DB_PASSWORD"]);
    }

    #[test]
    fn interpolation_and_multiline_double_quoted_values() {
        let text = "APP_URL=https://example.test\nNOTE=\"line one\nline two ${APP_URL}\"\nTAIL=1\n";
        let (after, result) = apply(text, &[("TAIL", "2")]).unwrap();
        assert_eq!(
            after,
            "APP_URL=https://example.test\nNOTE=\"line one\nline two ${APP_URL}\"\nTAIL=2\n"
        );
        assert_eq!(result.keys, vec!["TAIL"]);
    }

    #[test]
    fn multiline_double_quoted_target_is_replaced_whole() {
        let text = "DB_PASSWORD=\"old\nvalue\"\nNEXT=1\n";
        let (after, result) = apply(text, &[("DB_PASSWORD", "")]).unwrap();
        assert_eq!(after, "DB_PASSWORD=\"\"\nNEXT=1\n");
        assert_eq!(result.keys, vec!["DB_PASSWORD"]);
    }

    #[test]
    fn backslash_before_multibyte_char_is_rejected() {
        // A backslash before a multi-byte character is not a
        // phpdotenv escape ('an unexpected escape sequence'):
        // phpdotenv rejects the file, so Herd must too instead
        // of keeping the character. (Round 1 kept it; that was
        // a divergence from phpdotenv, not fidelity. The panic
        // the round-1 test guarded against is gone by
        // rejection instead of preservation.)
        let text = "KEY=\"a\\\u{e9}\"\nOTHER=1\n";
        let err = apply(text, &[("OTHER", "2")]).unwrap_err();
        assert!(err.contains("unexpected escape sequence"), "{err}");
    }

    #[test]
    fn backslash_newline_inside_double_quotes_is_rejected() {
        // Same rule for a backslash before a line break:
        // phpdotenv rejects it, so the entry after it is never
        // reached as a separate entry.
        let text = "KEY=\"a\\\nb\"\nOTHER=1\n";
        let err = apply(text, &[("OTHER", "2")]).unwrap_err();
        assert!(err.contains("unexpected escape sequence"), "{err}");
    }

    #[test]
    fn unsupported_escape_in_double_quotes_is_rejected() {
        let text = "KEY=\"a\\q\"\nOTHER=1\n";
        let err = apply(text, &[("OTHER", "2")]).unwrap_err();
        assert!(err.contains("unexpected escape sequence"), "{err}");
    }

    #[test]
    fn recognized_escapes_and_literal_multibyte_stay_valid() {
        let text = "KEY=\"a\\nb\u{e9}\"\nOTHER=1\n";
        let (after, result) = apply(text, &[("OTHER", "2")]).unwrap();
        assert_eq!(after, "KEY=\"a\\nb\u{e9}\"\nOTHER=2\n");
        assert_eq!(result.keys, vec!["OTHER"]);
    }

    #[test]
    fn unquoted_value_with_internal_whitespace_is_rejected() {
        // phpdotenv rejects `NOTE=two words` ('unexpected
        // whitespace'); a quoted value with spaces stays valid.
        let text = "NOTE=two words\nOTHER=1\n";
        let err = apply(text, &[("OTHER", "2")]).unwrap_err();
        assert!(err.contains("unexpected whitespace"), "{err}");
        let text = "NOTE=\"two words\"\nOTHER=1\n";
        let (after, _) = apply(text, &[("OTHER", "2")]).unwrap();
        assert_eq!(after, "NOTE=\"two words\"\nOTHER=2\n");
    }

    #[test]
    fn crlf_endings_are_preserved() {
        let text = "DB_HOST=old\r\nDB_PORT=5432\r\n";
        let (after, result) = apply(text, &[("DB_HOST", "127.0.0.1")]).unwrap();
        assert_eq!(after, "DB_HOST=127.0.0.1\r\nDB_PORT=5432\r\n");
        assert_eq!(result.keys, vec!["DB_HOST"]);
    }

    #[test]
    fn malformed_lines_and_unterminated_quotes_are_refused() {
        for text in [
            "DB_HOST=old\nthis is not an entry\n",
            "DB_PASSWORD=\"unterminated\n",
            "DB_PASSWORD='unterminated\n",
            "DB_HOST=\"value\" junk\n",
            "DB_HOST=\nDB_PORT=\"a\rb\"\n",
        ] {
            let err = apply(text, &[("DB_HOST", "127.0.0.1")]).unwrap_err();
            assert!(!err.is_empty(), "{text:?} should fail");
        }
    }

    #[test]
    fn missing_env_is_an_error_not_a_file_to_create() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let err =
            apply_env_writes(&path, &[("DB_HOST".to_string(), "127.0.0.1".to_string())], None)
                .unwrap_err();
        assert!(err.contains("no .env file"), "{err}");
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nul_byte_is_refused() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, b"DB_HOST=ok\nBAD=\0\n").unwrap();
        let err =
            apply_env_writes(&path, &[("DB_HOST".to_string(), "127.0.0.1".to_string())], None)
                .unwrap_err();
        assert!(err.contains("NUL"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn looks_like_laravel_checks_artisan_and_composer() {
        let dir = std::env::temp_dir().join(format!("herd-env-test-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        assert!(!looks_like_laravel(&dir));
        fs::write(dir.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
            .unwrap();
        assert!(looks_like_laravel(&dir));
        fs::write(dir.join("composer.json"), r#"{"require": {"php": "^8.2"}}"#).unwrap();
        assert!(!looks_like_laravel(&dir));
        fs::write(dir.join("composer.json"), "{not json").unwrap();
        assert!(!looks_like_laravel(&dir), "unparsable composer.json is not Laravel");
        fs::write(dir.join("artisan"), "#!/usr/bin/env php\n").unwrap();
        assert!(looks_like_laravel(&dir), "artisan alone counts");
        let _ = fs::remove_dir_all(&dir);
    }
}
