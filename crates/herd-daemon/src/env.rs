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
//! - Values are unquoted (ending at `#` or end of line),
//!   single-quoted (fully literal, ending at the next `'`),
//!   or double-quoted (only `\"`, `\\`, `\$`, `\f`, `\n`,
//!   `\r`, `\t`, `\v` escapes; may span several lines).
//!   After a quoted value only whitespace, then an optional
//!   `#` comment, then end of line is allowed.
//! - A line that is neither a comment, blank, nor a clean
//!   entry is a malformed file, not something to guess past:
//!   phpdotenv throws on it too, and silently appending a
//!   second definition of a key would leave phpdotenv reading
//!   the first (wrong) one, since `createImmutable` never
//!   overwrites an existing variable.
//!
//! The writer is fail-closed: a file with a duplicate target
//! key is refused (phpdotenv would silently ignore the later
//! one), a missing `.env` is an error, and the write is atomic
//! (temp file in the same dir + rename) with a backup
//! (`.env.universal-herd.bak`) taken once, before the first
//! change, and never overwritten.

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
/// `\t`, `\v` are escapes (phpdotenv); anything else keeps its
/// backslash.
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
                        // Not a phpdotenv escape: the backslash
                        // stays, like the source character. Copy
                        // the whole UTF-8 character: `escaped as
                        // char` would map a multibyte lead byte
                        // to a Latin-1 code point and split the
                        // character (the next iteration then
                        // slices a continuation byte and panics).
                        // A backslash before a line break still
                        // ends a physical line, so count it, or
                        // the caller advances too few lines and
                        // re-parses the continuation as a new
                        // entry.
                        if escaped == b'\n' {
                            lines += 1;
                        }
                        value.push('\\');
                        let ch = rest[j + 1..].chars().next().unwrap();
                        value.push(ch);
                        j += 1 + ch.len_utf8();
                        continue;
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

/// Write `writes` into the `.env` at `path`, preserving
/// comments, order, and quote styles, and refusing duplicate
/// target keys. A missing `.env` is an error, not a file to
/// create: wiring a project without one would invent config
/// the operator never wrote.
/// Read and validate a `.env` file for the given writes,
/// without changing it: UTF-8, no NUL, no bare CR, parseable,
/// no duplicate target key. Shared by `apply_env_writes` and
/// the pre-write check in `db.wire_env`, so a broken file fails
/// the wire before any side effect (like creating a database).
fn read_and_validate_env(
    path: &Path,
    writes: &[(String, String)],
) -> Result<(String, Vec<Part>), String> {
    let bytes = fs::read(path)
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
    Ok((text, parts))
}

/// Check a `.env` file can be edited for `writes`, without
/// changing it. The writer re-validates at write time; this is
/// only a fail-fast check so the caller can refuse before any
/// side effect. A concurrent external edit between this check
/// and the write is still caught by the writer.
pub(crate) fn validate_env_writes(path: &Path, writes: &[(String, String)]) -> Result<(), String> {
    read_and_validate_env(path, writes).map(|_| ())
}

pub fn apply_env_writes(
    path: &Path,
    writes: &[(String, String)],
) -> Result<EnvWriteResult, String> {
    let (text, parts) = read_and_validate_env(path, writes)?;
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
        fs::copy(path, &backup_path).map_err(|e| {
            format!("failed to back up {} to {}: {e}", path.display(), backup_path.display())
        })?;
        Some(backup_path)
    };
    // Atomic write: temp file in the same dir, same
    // permissions as the original on Unix, then rename.
    let tmp_path = path.with_file_name(format!("{ENV_TMP_PREFIX}{}", unique_suffix()));
    if let Err(error) = fs::write(&tmp_path, &new_text) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write {}: {error}", tmp_path.display()));
    }
    #[cfg(unix)]
    {
        if let Ok(metadata) = fs::metadata(path) {
            let _ = fs::set_permissions(&tmp_path, metadata.permissions());
        }
    }
    if let Err(error) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to move {} into {}: {error}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(EnvWriteResult { keys: written, backup, changed: true })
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
        let result = apply_env_writes(&path, &owned)?;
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
        let first = apply_env_writes(&path, &writes).unwrap();
        let backup = first.backup.clone().unwrap();
        assert_eq!(fs::read_to_string(&backup).unwrap(), "DB_HOST=old\n");
        fs::write(&path, "DB_HOST=other\n").unwrap();
        let second = apply_env_writes(&path, &writes).unwrap();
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
        validate_env_writes(&path, &writes).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "DB_HOST=old\n");
        // A duplicate target key, a missing file, and a bare CR
        // all fail the check.
        fs::write(&path, "DB_HOST=one\nDB_HOST=two\n").unwrap();
        let err = validate_env_writes(&path, &writes).unwrap_err();
        assert!(err.contains("appears 2 times"), "{err}");
        fs::write(&path, "DB_HOST=old\rDB_PORT=1\n").unwrap();
        let err = validate_env_writes(&path, &writes).unwrap_err();
        assert!(err.contains("bare carriage return"), "{err}");
        let missing = dir.join("no-such.env");
        let err = validate_env_writes(&missing, &writes).unwrap_err();
        assert!(err.contains("no .env file"), "{err}");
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
    fn backslash_before_multibyte_char_keeps_the_character() {
        // A backslash before a multi-byte character is not a
        // phpdotenv escape: the backslash and the whole
        // character survive. (The old code mapped the lead byte
        // to a Latin-1 code point and then sliced a UTF-8
        // continuation byte, which panics.)
        let text = "KEY=\"a\\\u{e9}\"\nOTHER=1\n";
        let (after, result) = apply(text, &[("OTHER", "2")]).unwrap();
        assert_eq!(after, "KEY=\"a\\\u{e9}\"\nOTHER=2\n");
        assert_eq!(result.keys, vec!["OTHER"]);
    }

    #[test]
    fn backslash_newline_inside_double_quotes_keeps_the_next_entry() {
        // A backslash before a line break is not a phpdotenv
        // escape either, but the newline still ends a physical
        // line: the entry after it must parse as its own entry,
        // not as a continuation of this one.
        let text = "KEY=\"a\\\nb\"\nOTHER=1\n";
        let (after, result) = apply(text, &[("OTHER", "2")]).unwrap();
        assert_eq!(after, "KEY=\"a\\\nb\"\nOTHER=2\n");
        assert_eq!(result.keys, vec!["OTHER"]);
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
        let err = apply_env_writes(&path, &[("DB_HOST".to_string(), "127.0.0.1".to_string())])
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
        let err = apply_env_writes(&path, &[("DB_HOST".to_string(), "127.0.0.1".to_string())])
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
