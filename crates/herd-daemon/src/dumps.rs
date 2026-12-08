//! Dump viewer (v0.4.0, Dumps).
//!
//! The daemon runs a dump server speaking the Symfony VarDumper
//! `server` format on 127.0.0.1:9912 and injects the capture into
//! a site's `php -S` process with `-d auto_prepend_file` (design
//! §5, Q12–Q17). All dump behaviour lives here; `lib.rs` holds
//! only thin RPC handlers (parse params, take the `dumps` lock,
//! call this module, shape JSON).
//!
//! Port of the S1 spike (`v0.4.0-spikes/s1/main.rs`, 808 lines,
//! std-only), adapted for production:
//!
//! - The spike panics on malformed input (`panic!` / `unwrap()`);
//!   this module returns `Err` instead. A payload from an app
//!   must never kill the daemon, so a bad line is dropped with a
//!   warn log.
//! - Base64 comes from the `base64` crate (already a dependency),
//!   not the spike's hand-rolled decoder.
//! - The spike printed to stdout; this module returns a
//!   `ParsedDump` the daemon stores in a ring buffer.
//!
//! Facts verified against the Symfony 7.3.0 source
//! (`v0.4.0-spikes/symfony-src`, read directly):
//!
//! - Wire format: TCP, newline-delimited lines, each line
//!   `base64_encode(serialize([$data, $context]))`
//!   (`Server/Connection.php::write`).
//! - Context providers: `timestamp` plus `cli`, `request`,
//!   `source` (`Dumper/ContextProvider/*`).
//! - `VarDumper::register()` is `private static`
//!   (`VarDumper.php:63`); the bootstrap must never call it.
//!   `dump()` registers lazily on the first call.
//! - `dd()` is `dump()` then `exit(1)`
//!   (`Resources/functions/dump.php`): the wire carries NO
//!   marker distinguishing `dd` from `dump`, so every entry
//!   here has kind `"dump"` (see `KIND` below and
//!   `docs/daemon-dumps.md`).
//! - `Data` tree: positions, keys, `maxDepth` default 20,
//!   `maxItemsPerDepth` -1; `Stub` type defaults to TYPE_REF
//!   when the property is omitted (`__sleep` drops defaults).
//! - Array in a tree is `[0 => cut]` plus `[class => position]`,
//!   class 1 ASSOC or 2 INDEXED; an empty array stays `[]`.
//! - Private keys are `"\0Class\0prop"`, protected
//!   `"\0*\0prop"`, virtual caster keys `"\0~\0prop"`.
//! - `r:`/`R:` references count VALUES only, never array keys
//!   (proven by the spike: `r:9` in `rec.b64` resolves to the
//!   Stub, not the array).
//!
//! Divergences decided in the spike (S1) and kept here:
//!
//! - A binary string renders as valid UTF-8 (high bytes as
//!   U+00XX), not PHP's raw 0xFF 0xFE bytes: JSON-RPC must be
//!   valid UTF-8. Fixture `021` expects the Rust render.

use crate::DaemonState;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tracing::warn;

/// The Symfony VarDumper server port (the `VAR_DUMPER_SERVER`
/// default; design §5.1).
pub const DUMP_SERVER_PORT: u16 = 9912;

/// Ring buffer capacity (design Q15): the same 500 as the
/// Mailpit default.
pub const DUMP_RING_CAPACITY: usize = 500;

/// One payload line is dropped (and the connection closed) past
/// this size: without a cap, one faulty client could grow daemon
/// memory without bound. A 20.000-char string dump is ~27 KB of
/// base64, far below the cap.
pub const MAX_DUMP_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum `serialize()` nesting depth the parser descends.
/// VarDumper stores the tree flat by position, so a legitimate
/// payload nests only ~10 levels deep; 128 is far above that.
/// Without a cap, a 16 MiB line could nest ~1.7M arrays and
/// overflow the stack: the same debug test overflowed with the
/// cap at 512 (two unoptimized frames per level), so the cap
/// sits well below that.
const MAX_PARSE_DEPTH: usize = 128;

/// The kind every wire entry gets. `dd()` sends exactly the
/// same payload shape as `dump()` (then exits the PHP process),
/// so the daemon cannot tell them apart; `dumps.list`
/// `--type dd` matches nothing in v0.4.0 by design, and the
/// docs say so instead of pretending otherwise.
pub const KIND_DUMP: &str = "dump";

/// The bootstrap file name in the config dir (design §6.2).
pub const DUMP_BOOTSTRAP_FILENAME: &str = "dump-bootstrap.php";

/// The bootstrap PHP, loaded via `php -S -d auto_prepend_file`.
/// Verbatim from the S5 spike (`v0.4.0-spikes/s5/dump-bootstrap.php`),
/// header reworded. Defensive: never throws, never breaks the
/// app. It finds the project's Composer autoloader from the
/// served docroot (the prepend runs BEFORE the app's own
/// autoloader), checks `class_exists` for VarDumper, sets
/// `$_SERVER['VAR_DUMPER_FORMAT']='server'` and
/// `$_SERVER['VAR_DUMPER_SERVER']` from `HERD_DUMP_SERVER`
/// (default `127.0.0.1:9912`), and never calls
/// `VarDumper::register()` (private in Symfony 7.3.0).
pub const DUMP_BOOTSTRAP_PHP: &str = r#"<?php
// Herd dump bootstrap, loaded via `php -S -d auto_prepend_file=...`.
// Defensive: never throws, never breaks the app. If VarDumper is absent or
// the dump server is unreachable, dump() falls back to Symfony's default
// (CliDumper/HtmlDumper) or does nothing useful but the page still renders.
(function () {
    try {
        // Find the project's Composer autoloader (Laravel: vendor/autoload.php
        // next to public/, or one level up from the prepend file).
        // The prepend file runs BEFORE the app's own autoloader, so it
        // must find vendor/autoload.php from the served docroot
        // (Laravel: public/ is the docroot, vendor/ is one level up).
        $docroot = $_SERVER['DOCUMENT_ROOT'] ?? '';
        $candidates = [
            $docroot . '/vendor/autoload.php',
            dirname($docroot) . '/vendor/autoload.php',
            __DIR__ . '/vendor/autoload.php',
            dirname(__DIR__) . '/vendor/autoload.php',
            getcwd() . '/vendor/autoload.php',
        ];
        foreach ($candidates as $autoload) {
            if (is_file($autoload)) {
                require_once $autoload;
                break;
            }
        }
        if (!class_exists('Symfony\\Component\\VarDumper\\VarDumper')) {
            return;
        }
        $_SERVER['VAR_DUMPER_FORMAT'] = 'server';
        $_SERVER['VAR_DUMPER_SERVER'] = getenv('HERD_DUMP_SERVER') ?: '127.0.0.1:9912';
        // Do NOT call VarDumper::register(): it is private in Symfony 7.3
        // (VarDumper.php:63). VarDumper::dump() registers lazily on the
        // first dump() call, reading $_SERVER above. Setting the two vars
        // here is the whole wiring.
    } catch (\Throwable $e) {
        // Never break the app for a debugging aid.
        error_log('[herd-dump-bootstrap] disabled: ' . $e->getMessage());
    }
})();
"#;

/// Path of the bootstrap file in a config dir.
pub fn bootstrap_path(config_dir: &Path) -> PathBuf {
    config_dir.join(DUMP_BOOTSTRAP_FILENAME)
}

/// Write the bootstrap file when it is missing or stale
/// (content differs). The file is daemon-owned, never edited by
/// hand; a rewrite is a plain overwrite of the same content.
pub async fn ensure_bootstrap(config_dir: &Path) -> std::io::Result<PathBuf> {
    let path = bootstrap_path(config_dir);
    let current = tokio::fs::read(&path).await.unwrap_or_default();
    if current != DUMP_BOOTSTRAP_PHP.as_bytes() {
        tokio::fs::write(&path, DUMP_BOOTSTRAP_PHP).await?;
    }
    Ok(path)
}

/// The two argv elements that enable capture for one `php -S`
/// invocation: `-d auto_prepend_file=<bootstrap>`.
pub fn prepend_argv(bootstrap: &Path) -> [String; 2] {
    ["-d".to_string(), format!("auto_prepend_file={}", bootstrap.to_string_lossy())]
}

/// True when the args already carry the capture prepend (a `-d`
/// whose value starts with `auto_prepend_file=`).
pub fn args_have_prepend(args: &[String]) -> bool {
    args.windows(2).any(|pair| pair[0] == "-d" && pair[1].starts_with("auto_prepend_file="))
}

/// Insert the capture prepend before `-S` (PHP `-d` options come
/// before the server flags), or at the front when there is no
/// `-S`. An existing prepend is replaced in place (same
/// position), so toggling capture on twice is a no-op.
pub fn args_with_prepend(args: &[String], bootstrap: &Path) -> Vec<String> {
    let [flag, value] = prepend_argv(bootstrap);
    let mut out: Vec<String> = Vec::with_capacity(args.len() + 2);
    let mut inserted = false;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "-d"
            && args.get(index + 1).is_some_and(|v| v.starts_with("auto_prepend_file="))
        {
            out.push(flag.clone());
            out.push(value.clone());
            index += 2;
            inserted = true;
            continue;
        }
        if !inserted && args[index] == "-S" {
            out.push(flag.clone());
            out.push(value.clone());
            inserted = true;
        }
        out.push(args[index].clone());
        index += 1;
    }
    if !inserted {
        out.insert(0, value);
        out.insert(0, flag);
    }
    out
}

/// Remove the capture prepend pair (`-d` +
/// `auto_prepend_file=...`), leaving any other `-d` flags
/// untouched.
pub fn args_without_prepend(args: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < args.len() {
        if args[index] == "-d"
            && args.get(index + 1).is_some_and(|v| v.starts_with("auto_prepend_file="))
        {
            index += 2;
            continue;
        }
        out.push(args[index].clone());
        index += 1;
    }
    out
}

/// One PHP `serialize()` value.
#[derive(Debug, Clone)]
enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Vec<u8>),
    Array(Vec<(Value, Value)>),
    Object { class: String, props: Vec<(Value, Value)> },
    Ref(usize),
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    refs: Vec<Value>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Parser { b, pos: 0, refs: Vec::new(), depth: 0 }
    }

    fn peek(&self) -> Result<u8, String> {
        self.b.get(self.pos).copied().ok_or_else(|| "unexpected end of payload".to_string())
    }

    fn take(&mut self) -> Result<u8, String> {
        let c = self.peek()?;
        self.pos += 1;
        Ok(c)
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        let got = self.take()?;
        if got != c {
            return Err(format!(
                "expected {:?} at offset {}, found {:?}",
                c as char, self.pos, got as char
            ));
        }
        Ok(())
    }

    fn read_until(&mut self, delim: u8) -> Result<&'a [u8], String> {
        let start = self.pos;
        while self.pos < self.b.len() && self.b[self.pos] != delim {
            self.pos += 1;
        }
        if self.pos >= self.b.len() {
            return Err(format!("unterminated field (missing {:?})", delim as char));
        }
        let s = &self.b[start..self.pos];
        self.pos += 1; // skip delim
        Ok(s)
    }

    fn read_int(&mut self) -> Result<i64, String> {
        let s = self.read_until(b';')?;
        let s = std::str::from_utf8(s).map_err(|_| "non-UTF-8 integer".to_string())?;
        s.parse::<i64>().map_err(|_| format!("bad integer {s:?}"))
    }

    fn read_len(&mut self) -> Result<usize, String> {
        let s = self.read_until(b':')?;
        let s = std::str::from_utf8(s).map_err(|_| "non-UTF-8 length".to_string())?;
        s.parse::<usize>().map_err(|_| format!("bad length {s:?}"))
    }

    // Parse one serialize() value. PHP assigns the 1-based reference
    // index when the value STARTS (before its children are parsed), so
    // reserve the slot first, then fill it in. The depth cap stops a
    // hostile payload from recursing until the stack overflows
    // (two frames per level; a 16 MiB line holds ~1.7M levels).
    fn parse(&mut self) -> Result<Value, String> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err("nesting too deep".to_string());
        }
        self.depth += 1;
        let idx = self.refs.len();
        self.refs.push(Value::Null); // placeholder, filled below
        let v = self.parse_inner();
        self.depth -= 1;
        let v = v?;
        self.refs[idx] = v.clone();
        Ok(v)
    }

    // Array/object KEYS do not consume a reference index: PHP's var_hash
    // counts only values (proven: r:9 in rec.b64 resolves to the Stub
    // value, not the array that would be index 9 if keys counted).
    fn parse_key(&mut self) -> Result<Value, String> {
        match self.take()? {
            b'i' => {
                self.expect(b':')?;
                Ok(Value::Int(self.read_int()?))
            }
            b's' => {
                self.expect(b':')?;
                let len = self.read_len()?;
                self.expect(b'"')?;
                let bytes = self.read_bytes(len)?;
                self.expect(b'"')?;
                self.expect(b';')?;
                Ok(Value::Str(bytes))
            }
            c => Err(format!("unsupported key token {:?} at offset {}", c as char, self.pos)),
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, String> {
        // `len` is attacker-controlled and unbounded (a 20-digit
        // length is a valid usize): `self.pos + len` overflowed
        // on it. Compare against the remainder instead, so no
        // addition can ever overflow.
        if len > self.b.len().saturating_sub(self.pos) {
            return Err(format!("string of length {len} overruns the payload"));
        }
        let bytes = self.b[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(bytes)
    }

    fn parse_inner(&mut self) -> Result<Value, String> {
        match self.take()? {
            b'N' => {
                self.expect(b';')?;
                Ok(Value::Null)
            }
            b'b' => {
                self.expect(b':')?;
                let n = self.read_int()?;
                Ok(Value::Bool(n != 0))
            }
            b'i' => {
                self.expect(b':')?;
                Ok(Value::Int(self.read_int()?))
            }
            b'd' => {
                self.expect(b':')?;
                let s = self.read_until(b';')?;
                let s = std::str::from_utf8(s).map_err(|_| "non-UTF-8 float".to_string())?;
                Ok(Value::Float(match s {
                    "INF" => f64::INFINITY,
                    "-INF" => f64::NEG_INFINITY,
                    "NAN" => f64::NAN,
                    _ => s.parse::<f64>().map_err(|_| format!("bad float {s:?}"))?,
                }))
            }
            b's' => {
                self.expect(b':')?;
                let len = self.read_len()?;
                self.expect(b'"')?;
                let bytes = self.read_bytes(len)?;
                self.expect(b'"')?;
                self.expect(b';')?;
                Ok(Value::Str(bytes))
            }
            b'a' => {
                self.expect(b':')?;
                let n = self.read_len()?;
                self.expect(b'{')?;
                // `n` is attacker-controlled: pre-allocating it
                // outright lets a 12-byte header (`a:100000000:{`)
                // reserve gigabytes. Cap the reservation; the vec
                // grows as real items arrive, and the loop errors
                // on its own when the input runs out.
                let mut items = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let k = self.parse_key()?;
                    let v = self.parse()?;
                    items.push((k, v));
                }
                self.expect(b'}')?;
                Ok(Value::Array(items))
            }
            b'O' => {
                self.expect(b':')?;
                let clen = self.read_len()?;
                self.expect(b'"')?;
                let class = String::from_utf8_lossy(&self.read_bytes(clen)?).into_owned();
                self.expect(b'"')?;
                self.expect(b':')?;
                let n = self.read_len()?;
                self.expect(b'{')?;
                // Same cap as the array branch: `n` is
                // attacker-controlled, never pre-allocate it raw.
                let mut props = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let k = self.parse_key()?;
                    let v = self.parse()?;
                    props.push((k, v));
                }
                self.expect(b'}')?;
                Ok(Value::Object { class, props })
            }
            b'R' | b'r' => {
                self.expect(b':')?;
                let n = self.read_int()?;
                // PHP references are 1-based; 0 is not a valid
                // index and used to underflow `n - 1` in resolve().
                if n < 1 {
                    return Err(format!("invalid reference index {n}"));
                }
                Ok(Value::Ref(n as usize))
            }
            c => Err(format!("unsupported serialize token {:?} at offset {}", c as char, self.pos)),
        }
    }

    fn resolve(&self, v: &Value) -> Value {
        match v {
            // R:/r: indices are 1-based over all parsed values.
            // `checked_sub` keeps a 0 index (rejected at parse,
            // but never trust one layer) from underflowing.
            Value::Ref(n) => {
                n.checked_sub(1).and_then(|i| self.refs.get(i)).cloned().unwrap_or(Value::Null)
            }
            other => other.clone(),
        }
    }
}

/// Escape a binary string the way CliDumper does: control bytes as \xXX,
/// other bytes as-is (latin-1 bytes pass through as single chars, which
/// is the decided UTF-8 divergence: U+00XX in the output, never raw
/// 0xFF 0xFE).
fn escape_binary(b: &[u8]) -> String {
    let mut out = String::new();
    for &c in b {
        match c {
            0x20..=0x7e => out.push(c as char),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                if c < 0x20 || c == 0x7f {
                    out.push_str(&format!("\\x{c:02x}"));
                } else {
                    // high byte: latin-1 char, as CliDumper prints raw bytes
                    out.push(c as char);
                }
            }
        }
    }
    out
}

fn s(v: &Value) -> String {
    match v {
        Value::Str(b) => String::from_utf8_lossy(b).into_owned(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            if f.is_infinite() {
                if *f > 0.0 { "INF".into() } else { "-INF".into() }
            } else if f.is_nan() {
                "NAN".into()
            } else {
                let s = format!("{f}");
                if s.contains('.') || s.contains('e') { s } else { format!("{s}.0") }
            }
        }
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        _ => String::new(),
    }
}

fn prop<'a>(obj: &'a Value, suffix: &str) -> Option<&'a Value> {
    if let Value::Object { props, .. } = obj {
        for (k, v) in props {
            if let Value::Str(kb) = k {
                let ks = String::from_utf8_lossy(kb);
                if ks.ends_with(suffix) && ks.contains('\0') {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn obj_prop<'a>(obj: &'a Value, name: &str) -> Option<&'a Value> {
    if let Value::Object { props, .. } = obj {
        for (k, v) in props {
            if s(k) == name {
                return Some(v);
            }
        }
    }
    None
}

fn as_int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        _ => 0,
    }
}

fn as_array(v: &Value) -> Vec<(Value, Value)> {
    match v {
        Value::Array(items) => items.clone(),
        _ => Vec::new(),
    }
}

struct DataTree {
    // position -> (key -> item)
    data: HashMap<i64, Vec<(Value, Value)>>,
    max_depth: i64,
    max_items: i64,
}

struct Renderer<'a> {
    tree: &'a DataTree,
    out: String,
    depth: usize,
    // hard-ref tracking (mirrors Data::dumpItem $refs): Stub handle -> &N
    ref_seq: HashMap<i64, usize>,
    ref_next: usize,
    // array positions currently being rendered (recursion guard) -> &N
    active_pos: HashMap<i64, usize>,
    // hard-ref handles whose target was already rendered in full
    rendered_refs: HashSet<i64>,
}

const TYPE_REF: i64 = 1;
const TYPE_STRING: i64 = 2;
const TYPE_ARRAY: i64 = 3;
const TYPE_OBJECT: i64 = 4;
const TYPE_RESOURCE: i64 = 5;
const TYPE_SCALAR: i64 = 6;

impl<'a> Renderer<'a> {
    fn indent(&mut self) {
        for _ in 0..self.depth {
            self.out.push_str("  ");
        }
    }

    fn render_item(&mut self, item: &Value, parser: &Parser) {
        let item = parser.resolve(item);
        match &item {
            Value::Object { class, .. } if class.ends_with("Stub") => {
                self.render_stub(&item, parser);
            }
            Value::Str(b) => {
                if std::str::from_utf8(b).is_err() {
                    self.out.push_str("b\"");
                    self.out.push_str(&escape_binary(b));
                    self.out.push('"');
                } else {
                    self.out.push('"');
                    self.out.push_str(&String::from_utf8_lossy(b));
                    self.out.push('"');
                }
            }
            Value::Int(i) => self.out.push_str(&i.to_string()),
            Value::Float(f) => self.out.push_str(&s(&Value::Float(*f))),
            Value::Bool(b) => self.out.push_str(if *b { "true" } else { "false" }),
            Value::Null => self.out.push_str("null"),
            Value::Array(items) => {
                // Plain array inside a Data tree is the getStub() encoding
                // (Data.php getStub): [0 => cut]? + [class => position],
                // where class is 1 (ASSOC) or 2 (INDEXED). An empty array
                // stays a plain empty array and renders as [].
                if items.is_empty() {
                    self.out.push_str("[]");
                    return;
                }
                let mut cut: i64 = 0;
                let mut class: i64 = 1;
                let mut position: i64 = 0;
                for (k, v) in items {
                    if as_int(k) == 0 && items.len() > 1 {
                        // A real Symfony cut is always >= 0; clamp
                        // a hostile negative one, or `cut as usize`
                        // below overflows.
                        cut = as_int(v).max(0);
                    } else {
                        class = as_int(k);
                        position = as_int(v);
                    }
                }
                let _ = class;
                let children = if position != 0 {
                    self.tree.data.get(&position).cloned().unwrap_or_default()
                } else {
                    Vec::new()
                };
                // `cut` is attacker-controlled: saturate, or
                // i64::MAX overflows the addition (debug panic).
                let total = cut.saturating_add(children.len() as i64);
                self.out.push_str(&format!("array:{total} ["));
                let with_children = !children.is_empty()
                    && (self.tree.max_depth < 0 || (self.depth as i64) < self.tree.max_depth);
                if with_children {
                    self.out.push('\n');
                    self.depth += 1;
                    let limit = if self.tree.max_items < 0 {
                        children.len()
                    } else {
                        (self.tree.max_items as usize).min(children.len())
                    };
                    for (k, v) in children.iter().take(limit) {
                        self.indent();
                        self.render_key(k, TYPE_ARRAY);
                        self.render_item(v, parser);
                        self.out.push('\n');
                    }
                    if limit < children.len() {
                        self.indent();
                        self.out.push_str(&format!("…{}", children.len() - limit + cut as usize));
                        self.out.push('\n');
                    } else if cut > 0 {
                        self.indent();
                        self.out.push_str(&format!("…{cut}"));
                        self.out.push('\n');
                    }
                    self.depth -= 1;
                    self.indent();
                } else if !children.is_empty() && cut >= 0 {
                    // Inline cut (maxDepth reached): CliDumper prints a space
                    // before the ellipsis: `array:2 [ …2]`.
                    self.out.push_str(&format!(" …{}", children.len() + cut as usize));
                }
                self.out.push(']');
            }
            Value::Ref(_) => self.out.push_str("null"),
            Value::Object { class, props } => {
                // non-Stub object (should not occur in Data trees, but be safe)
                self.out.push_str(&format!("{class} {{"));
                for (k, v) in props {
                    self.out.push('\n');
                    self.depth += 1;
                    self.indent();
                    self.render_key(k, TYPE_OBJECT);
                    self.render_item(v, parser);
                    self.depth -= 1;
                }
                self.out.push('}');
            }
        }
    }

    fn render_stub(&mut self, stub: &Value, parser: &Parser) {
        // Stub::$type defaults to TYPE_REF when the property is omitted
        // (__sleep drops default-valued properties).
        let typ = obj_prop(stub, "type").map(as_int).unwrap_or(TYPE_REF);
        let class = obj_prop(stub, "class").map(s).unwrap_or_default();
        let cut = obj_prop(stub, "cut").map(as_int).unwrap_or(0);
        let handle = obj_prop(stub, "handle").map(as_int).unwrap_or(0);
        let position = obj_prop(stub, "position").map(as_int).unwrap_or(0);
        match typ {
            TYPE_STRING => {
                // class 1 = STRING_BINARY, 2 = STRING_UTF8 (Stub constants).
                let binary = obj_prop(stub, "class").map(as_int).unwrap_or(2) == 1;
                // Raw bytes, NOT s(): s() lossy-converts first, so
                // a 0xFF byte would become U+FFFD and escape_binary
                // would re-encode that instead of the byte itself
                // (the S1 spike rendered 021 that double-mangled
                // way; the decided render is U+00FF/U+00FE).
                let val_bytes: Vec<u8> = match obj_prop(stub, "value") {
                    Some(Value::Str(b)) => b.clone(),
                    Some(v) => s(v).into_bytes(),
                    None => Vec::new(),
                };
                if binary {
                    self.out.push_str("b\"");
                    self.out.push_str(&escape_binary(&val_bytes));
                    self.out.push('"');
                } else {
                    self.out.push('"');
                    self.out.push_str(&String::from_utf8_lossy(&val_bytes));
                    self.out.push('"');
                }
                if cut > 0 {
                    self.out.push_str(&format!("…{cut}"));
                } else if cut < 0 {
                    self.out.push('…');
                }
            }
            TYPE_SCALAR => {
                let val = obj_prop(stub, "value").map(s).unwrap_or_default();
                self.out.push_str(&val);
            }
            TYPE_ARRAY | TYPE_OBJECT | TYPE_RESOURCE => {
                let is_resource = typ == TYPE_RESOURCE;
                let (header, is_object) = if typ == TYPE_ARRAY {
                    let count = obj_prop(stub, "value").map(as_int).unwrap_or(0);
                    (format!("array:{count} ["), false)
                } else if is_resource {
                    if handle > 0 {
                        (format!("{class} resource {{@{handle}"), false)
                    } else {
                        (format!("{class} resource"), false)
                    }
                } else if class.is_empty() || class == "stdClass" {
                    (format!("{{#{handle}"), true)
                } else {
                    (format!("{class} {{#{handle}"), true)
                };
                self.out.push_str(&header);
                let children = if position != 0 {
                    self.tree.data.get(&position).cloned().unwrap_or_default()
                } else {
                    Vec::new()
                };
                let with_children = !children.is_empty()
                    && (self.tree.max_depth < 0 || (self.depth as i64) < self.tree.max_depth);
                if with_children {
                    self.out.push('\n');
                    self.depth += 1;
                    let total = children.len();
                    let limit = if self.tree.max_items < 0 {
                        total
                    } else {
                        (self.tree.max_items as usize).min(total)
                    };
                    for (k, v) in children.iter().take(limit) {
                        self.indent();
                        self.render_key(k, typ);
                        self.render_item(v, parser);
                        self.out.push('\n');
                    }
                    if limit < total {
                        self.indent();
                        let hidden = total - limit;
                        if cut >= 0 {
                            self.out.push_str(&format!("…{}", hidden + cut as usize));
                        } else {
                            self.out.push('…');
                        }
                        self.out.push('\n');
                    } else if cut > 0 {
                        self.indent();
                        self.out.push_str(&format!("…{cut}"));
                        self.out.push('\n');
                    }
                    self.depth -= 1;
                    self.indent();
                } else if !children.is_empty() && cut >= 0 {
                    let hidden = children.len();
                    self.out.push_str(&format!(" …{}", hidden + cut as usize));
                }
                // CliDumper leaveHash: objects and resources close with '}',
                // arrays with ']'.
                self.out.push(if is_object || is_resource { '}' } else { ']' });
            }
            TYPE_REF => {
                // Stub default type is TYPE_REF. Two shapes (Data::dumpItem):
                // (a) ConstStub (handle == 0): the display string is in
                //     `class`, the tooltip in `value` — render class bare.
                // (b) hard ref (handle != 0): value is the target encoding;
                //     first encounter renders "&N <target>", repeats render
                //     "&N <header> [&N]".
                if handle == 0 {
                    match obj_prop(stub, "value") {
                        Some(Value::Array(_)) => {
                            let v = obj_prop(stub, "value").unwrap().clone();
                            self.render_item(&v, parser);
                        }
                        _ => {
                            if !class.is_empty() {
                                self.out.push_str(&class);
                            } else if let Some(v) = obj_prop(stub, "value") {
                                self.render_item(v, parser);
                            } else {
                                self.out.push_str("null");
                            }
                        }
                    }
                } else {
                    let seq = match self.ref_seq.get(&handle) {
                        Some(&s) => s,
                        None => {
                            self.ref_next += 1;
                            let s = self.ref_next;
                            self.ref_seq.insert(handle, s);
                            s
                        }
                    };
                    // Already rendered in full elsewhere (DAG, not a cycle):
                    // CliDumper shows the short form "&N <header> [&N]".
                    let target = obj_prop(stub, "value").cloned();
                    if self.rendered_refs.contains(&handle) {
                        self.out.push_str(&self.short_ref_header(&target, seq));
                        return;
                    }
                    match target {
                        Some(Value::Array(ref items)) if !items.is_empty() => {
                            // array encoding [class => position]: resolve the
                            // position; if it is already being rendered this
                            // is a repeat -> short form.
                            let mut pos: i64 = 0;
                            for (k, v) in items {
                                if as_int(k) == 0 && items.len() > 1 {
                                    // cut entry, ignore for position
                                } else {
                                    pos = as_int(v);
                                }
                            }
                            if pos != 0 && self.active_pos.contains_key(&pos) {
                                let total = self.tree.data.get(&pos).map(|c| c.len()).unwrap_or(0);
                                self.out.push_str(&format!("&{seq} array:{total} [&{seq}]"));
                            } else {
                                self.out.push_str(&format!("&{seq} "));
                                if pos != 0 {
                                    self.active_pos.insert(pos, seq);
                                }
                                let v = target.unwrap();
                                self.render_item(&v, parser);
                                if pos != 0 {
                                    self.active_pos.remove(&pos);
                                }
                                self.rendered_refs.insert(handle);
                            }
                        }
                        Some(v) => {
                            self.out.push_str(&format!("&{seq} "));
                            self.render_item(&v, parser);
                            self.rendered_refs.insert(handle);
                        }
                        None => self.out.push_str(&format!("&{seq} null")),
                    }
                }
            }
            _ => self.out.push('?'),
        }
    }

    // Short form for an already-rendered hard ref: "&N <header> [&N]".
    fn short_ref_header(&self, target: &Option<Value>, seq: usize) -> String {
        match target {
            Some(Value::Array(items)) if !items.is_empty() => {
                let mut pos: i64 = 0;
                for (k, v) in items {
                    if as_int(k) == 0 && items.len() > 1 {
                        continue;
                    }
                    pos = as_int(v);
                }
                let total = if pos != 0 {
                    self.tree.data.get(&pos).map(|c| c.len()).unwrap_or(0)
                } else {
                    0
                };
                format!("&{seq} array:{total} [&{seq}]")
            }
            Some(Value::Object { class, .. }) => {
                format!("&{seq} {class} [&{seq}]")
            }
            _ => format!("&{seq} [&{seq}]"),
        }
    }

    fn render_key(&mut self, k: &Value, parent_type: i64) {
        match k {
            Value::Int(i) => {
                self.out.push_str(&format!("{i} => "));
            }
            Value::Str(b) => {
                let ks = String::from_utf8_lossy(b);
                // Resource children render as plain `name: ` (dumpKey treats
                // resource keys as virtual/meta, no +/- prefix).
                if parent_type == TYPE_RESOURCE {
                    if let Some(rest) = ks.strip_prefix('\0')
                        && let Some((scope, name)) = rest.split_once('\0')
                        && scope == "~"
                    {
                        self.out.push_str(&format!("{name}: "));
                        return;
                    }
                    self.out.push_str(&format!("{ks}: "));
                } else if parent_type == TYPE_OBJECT {
                    if let Some(rest) = ks.strip_prefix('\0') {
                        // "\0Class\0prop" (private), "\0*\0prop" (protected),
                        // "\0~\0prop" (virtual, e.g. caster-added `date`).
                        if let Some((scope, name)) = rest.split_once('\0') {
                            match scope {
                                "*" => self.out.push_str(&format!("#{name}: ")),
                                "~" => self.out.push_str(&format!("{name}: ")),
                                _ => self.out.push_str(&format!("-{name}: ")),
                            }
                            return;
                        }
                    }
                    self.out.push_str(&format!("+{ks}: "));
                } else {
                    self.out.push_str(&format!("\"{ks}\" => "));
                }
            }
            _ => {}
        }
    }
}

/// One parsed dump line: the rendered text plus the context
/// the daemon needs for attribution and grouping.
#[derive(Debug, Clone)]
pub struct ParsedDump {
    /// CliDumper-style text (label prefix included, if any).
    pub text: String,
    /// Source file from the `source` context (empty when absent).
    pub source_file: String,
    /// Source line from the `source` context (0 when absent).
    pub source_line: u64,
    /// `timestamp` from the context (0.0 when absent; the
    /// ingester fills in the receipt time then).
    pub timestamp: f64,
    /// Request-group id: `request.identifier`, else
    /// `cli.identifier`, else None (no grouping, no clear).
    pub request_id: Option<String>,
    /// `request.uri` when the dump came from an HTTP request.
    pub request_uri: Option<String>,
    /// `cli.command_line` when the dump came from CLI.
    pub cli_command: Option<String>,
}

/// Host part of a request URI (`http://myapp.test/x` ->
/// `myapp.test`), port stripped, lowercased. None when the URI
/// has no usable host.
fn uri_host(uri: &str) -> Option<String> {
    let after_scheme = uri.split("://").nth(1).unwrap_or(uri);
    let host_port = after_scheme.split('/').next().unwrap_or("");
    let host = host_port.split('@').next_back().unwrap_or(host_port);
    let host = host.split(':').next().unwrap_or(host);
    let host = host.trim().to_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

/// Parse one wire line (base64 of `serialize([Data, context])`)
/// into its rendered text + context. Any failure is an `Err`
/// naming the problem; the caller drops the line.
pub fn parse_payload(line: &[u8]) -> Result<ParsedDump, String> {
    let line: Vec<u8> = line.iter().copied().filter(|&c| c != b'\n' && c != b'\r').collect();
    if line.is_empty() {
        return Err("empty payload".to_string());
    }
    let decoded =
        BASE64.decode(&line).map_err(|error| format!("invalid base64 payload: {error}"))?;
    let mut parser = Parser::new(&decoded);
    let top = parser.parse()?;
    let (data_obj, context) = match &top {
        Value::Array(items) if items.len() == 2 => (&items[0].1, &items[1].1),
        _ => return Err("top-level value is not [Data, context]".to_string()),
    };
    // Context: timestamp + cli / request / source providers.
    let mut timestamp = 0.0;
    let mut request_id: Option<String> = None;
    let mut request_uri: Option<String> = None;
    let mut cli_command: Option<String> = None;
    let mut source_file = String::new();
    let mut source_line: u64 = 0;
    if let Value::Array(citems) = context {
        for (k, v) in citems {
            match (s(k).as_str(), v) {
                ("timestamp", Value::Float(f)) => timestamp = *f,
                ("timestamp", Value::Int(i)) => timestamp = *i as f64,
                ("source", Value::Array(sitems)) => {
                    for (sk, sv) in sitems {
                        match s(sk).as_str() {
                            "file" => source_file = s(sv),
                            "line" => source_line = as_int(sv) as u64,
                            _ => {}
                        }
                    }
                }
                ("request", Value::Array(ritems)) => {
                    for (rk, rv) in ritems {
                        match s(rk).as_str() {
                            "uri" => request_uri = Some(s(rv)),
                            "identifier" => request_id = Some(s(rv)),
                            _ => {}
                        }
                    }
                }
                ("cli", Value::Array(citems)) => {
                    for (ck, cv) in citems {
                        match s(ck).as_str() {
                            "command_line" => cli_command = Some(s(cv)),
                            "identifier" if request_id.is_none() => {
                                request_id = Some(s(cv));
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Data tree.
    let data_arr = match prop(data_obj, "\0data") {
        Some(v) => as_array(&parser.resolve(v)),
        None => return Err("no Data->data found".to_string()),
    };
    let mut tree = DataTree {
        data: HashMap::new(),
        max_depth: prop(data_obj, "\0maxDepth").map(as_int).unwrap_or(20),
        max_items: prop(data_obj, "\0maxItemsPerDepth").map(as_int).unwrap_or(-1),
    };
    for (pos, items) in data_arr {
        if let Value::Int(p) = pos {
            tree.data.insert(p, as_array(&items));
        }
    }
    let position = prop(data_obj, "\0position").map(as_int).unwrap_or(0);
    let key = prop(data_obj, "\0key").map(as_int).unwrap_or(0);
    let root_items = tree.data.get(&position).cloned().unwrap_or_default();
    let root = root_items.iter().find(|(k, _)| as_int(k) == key).map(|(_, v)| v.clone());
    let root = root.ok_or_else(|| format!("root item not found (pos={position}, key={key})"))?;
    let mut renderer = Renderer {
        tree: &tree,
        out: String::new(),
        depth: 0,
        ref_seq: HashMap::new(),
        ref_next: 0,
        active_pos: HashMap::new(),
        rendered_refs: HashSet::new(),
    };
    // Data->context['label'] (set by dump() with multiple args):
    // CliDumper renders it as a "<label> " prefix before the value.
    if let Some(Value::Array(ctx)) = prop(data_obj, "\0context").map(|v| parser.resolve(v)) {
        for (k, v) in ctx.iter() {
            if s(k) == "label" {
                renderer.out.push_str(&format!("{} ", s(v)));
            }
        }
    }
    renderer.render_item(&root, &parser);
    Ok(ParsedDump {
        text: renderer.out,
        source_file,
        source_line,
        timestamp,
        request_id,
        request_uri,
        cli_command,
    })
}

/// One stored dump entry, as `dumps.list` returns it.
#[derive(Debug, Clone, Serialize)]
pub struct DumpEntry {
    /// Monotonic id, assigned on ingest.
    pub id: u64,
    /// Attributed site, or `"unknown"` (see `attribute_site`).
    pub site: String,
    /// Source file of the `dump()` call (empty when unknown).
    pub file: String,
    /// Source line of the `dump()` call (0 when unknown).
    pub line: u64,
    /// Always `"dump"` in v0.4.0 (the wire cannot tell `dd` apart).
    pub kind: String,
    /// CliDumper-style rendered text.
    pub text: String,
    /// Seconds since the Unix epoch (context timestamp, or the
    /// receipt time when the context had none).
    pub timestamp: f64,
    /// Request-group id, when the context carried one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Request URI, when the dump came from an HTTP request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

/// The in-memory dump store: ring buffer + capture set + server
/// state. Never persisted (design Q15): a daemon restart empties
/// the viewer, like Herd's per-request window.
pub struct DumpsState {
    entries: VecDeque<DumpEntry>,
    next_id: u64,
    current_request: Option<String>,
    keep_entries: bool,
    capturing: HashSet<String>,
    server_running: bool,
    server_error: Option<String>,
}

impl Default for DumpsState {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            next_id: 1,
            current_request: None,
            keep_entries: false,
            capturing: HashSet::new(),
            server_running: false,
            server_error: None,
        }
    }
}

impl DumpsState {
    /// Push an entry. A new request group clears the older groups
    /// first, unless Keep is on (design Q15). Entries with no
    /// request id never trigger a clear. Past capacity, the
    /// oldest entries are evicted.
    pub fn push(&mut self, mut entry: DumpEntry, request_id: Option<String>) {
        if let Some(request_id) = &request_id
            && self.current_request.as_deref() != Some(request_id.as_str())
        {
            if !self.keep_entries {
                self.entries.clear();
            }
            self.current_request = Some(request_id.clone());
        }
        entry.id = self.next_id;
        self.next_id += 1;
        self.entries.push_back(entry);
        while self.entries.len() > DUMP_RING_CAPACITY {
            self.entries.pop_front();
        }
    }

    /// Entries newest first (like `mail.list`).
    pub fn snapshot(&self) -> Vec<DumpEntry> {
        self.entries.iter().rev().cloned().collect()
    }

    /// Remove entries, all of them or one site's; returns how
    /// many went. Clearing everything also forgets the current
    /// request group, so the next ingest starts a fresh group
    /// without clearing (there is nothing left to clear).
    pub fn clear(&mut self, site: Option<&str>) -> usize {
        match site {
            Some(site) => {
                let before = self.entries.len();
                self.entries.retain(|entry| entry.site != site);
                before - self.entries.len()
            }
            None => {
                let count = self.entries.len();
                self.entries.clear();
                self.current_request = None;
                count
            }
        }
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn keep_entries(&self) -> bool {
        self.keep_entries
    }

    pub fn set_keep(&mut self, keep: bool) {
        self.keep_entries = keep;
    }

    pub fn is_capturing(&self, site: &str) -> bool {
        self.capturing.contains(site)
    }

    pub fn set_capturing(&mut self, site: &str, on: bool) {
        if on {
            self.capturing.insert(site.to_string());
        } else {
            self.capturing.remove(site);
        }
    }

    /// Capturing sites, sorted (stable `dumps.status` output).
    pub fn capturing_sites(&self) -> Vec<String> {
        let mut sites: Vec<String> = self.capturing.iter().cloned().collect();
        sites.sort();
        sites
    }

    pub fn server_running(&self) -> bool {
        self.server_running
    }

    pub fn server_error(&self) -> Option<&str> {
        self.server_error.as_deref()
    }
}

/// Attribute a dump to a site (design Q16). Primary signal: the
/// source file, matched by longest project-path prefix (a nested
/// project wins over its parent). Second signal: the Host of the
/// request URI, matched against known domains. Neither matches:
/// the `"unknown"` bucket.
///
/// `known` is `(project path, domain)` per known project; a
/// project without a domain can never attribute by file. Paths
/// are compared component-wise (`Path::starts_with`); when the
/// raw paths do not match, both sides are canonicalized once
/// (a symlinked parked root, e.g. macOS `/tmp`, would otherwise
/// miss every file).
pub fn attribute_site(
    source_file: &str,
    request_uri: Option<&str>,
    known: &[(PathBuf, Option<String>)],
) -> String {
    if !source_file.is_empty() {
        let file = Path::new(source_file);
        let mut best: Option<(usize, &str)> = None;
        for (project, domain) in known {
            let Some(domain) = domain else { continue };
            let matches = file.starts_with(project) || canonical_starts_with(file, project);
            if matches {
                let depth = project.components().count();
                if best.is_none_or(|(best_depth, _)| depth > best_depth) {
                    best = Some((depth, domain));
                }
            }
        }
        if let Some((_, domain)) = best {
            return domain.to_string();
        }
    }
    if let Some(uri) = request_uri
        && let Some(host) = uri_host(uri)
    {
        for (_, domain) in known {
            if let Some(domain) = domain
                && domain.to_lowercase() == host
            {
                return domain.clone();
            }
        }
    }
    "unknown".to_string()
}

fn canonical_starts_with(file: &Path, project: &Path) -> bool {
    let Ok(file) = std::fs::canonicalize(file) else { return false };
    let Ok(project) = std::fs::canonicalize(project) else { return false };
    file.starts_with(project)
}

/// Ingest one wire line: parse, attribute, push. A bad line is
/// dropped with a warn log, never an error to the caller: the
/// sender is an app, not an RPC client.
pub async fn ingest_line(state: &Arc<DaemonState>, line: &[u8]) {
    let parsed = match parse_payload(line) {
        Ok(parsed) => parsed,
        Err(error) => {
            warn!(%error, "dropping malformed dump payload");
            return;
        }
    };
    let timestamp = if parsed.timestamp > 0.0 {
        parsed.timestamp
    } else {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
    };
    let known = state.known_project_paths().await;
    let site = attribute_site(&parsed.source_file, parsed.request_uri.as_deref(), &known);
    let entry = DumpEntry {
        id: 0, // assigned by push()
        site,
        file: parsed.source_file,
        line: parsed.source_line,
        kind: KIND_DUMP.to_string(),
        text: parsed.text,
        timestamp,
        request_id: parsed.request_id.clone(),
        uri: parsed.request_uri,
    };
    let mut dumps = state.dumps_state().lock().await;
    dumps.push(entry, parsed.request_id);
}

/// Ensure the dump server is listening. Idempotent: a second
/// call while it runs is a no-op. The dumps lock is held across
/// the bind, so two concurrent ensures cannot both bind (one
/// would report `server_running: false` while the other just
/// started). A bind failure (another daemon already holds
/// 9912) is recorded, not fatal: capture still works and dumps
/// fall back to the in-page dumper (spike S5).
pub async fn ensure_dump_server(state: &Arc<DaemonState>) {
    let mut dumps = state.dumps_state().lock().await;
    if dumps.server_running {
        return;
    }
    match tokio::net::TcpListener::bind(("127.0.0.1", DUMP_SERVER_PORT)).await {
        Ok(listener) => {
            let state = Arc::clone(state);
            tokio::spawn(async move {
                run_dump_server(state, listener).await;
            });
            dumps.server_running = true;
            dumps.server_error = None;
        }
        Err(error) => {
            dumps.server_running = false;
            dumps.server_error = Some(format!("cannot bind 127.0.0.1:{DUMP_SERVER_PORT}: {error}"));
        }
    }
}

/// Accept loop for one listener. A connection that ends (or
/// sends an over-long line) just ends; the loop keeps serving
/// the next one. When the listener itself fails, the server is
/// marked not running so `dumps.status` says so and a later
/// handler call retries the bind.
/// Read one dump line from the connection. The read is capped at
/// MAX_DUMP_LINE_BYTES + 1 buffered bytes (`take`): a client
/// streaming without a newline must not grow daemon memory
/// without bound. A plain `read_until` only checks the length
/// after a whole line arrives, so a newline-less stream grew
/// the buffer until the connection closed.
async fn read_dump_line<R>(reader: &mut R, line: &mut Vec<u8>) -> std::io::Result<usize>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    line.clear();
    let mut limited = reader.take(MAX_DUMP_LINE_BYTES as u64 + 1);
    limited.read_until(b'\n', line).await
}

async fn run_dump_server(state: Arc<DaemonState>, listener: tokio::net::TcpListener) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                warn!(%error, "dump server accept failed; stopping the server");
                let mut dumps = state.dumps_state().lock().await;
                dumps.server_running = false;
                dumps.server_error = Some(format!("dump server accept failed: {error}"));
                return;
            }
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut reader = tokio::io::BufReader::new(stream);
            let mut line: Vec<u8> = Vec::new();
            loop {
                match read_dump_line(&mut reader, &mut line).await {
                    Ok(0) => return, // EOF: the PHP process went away
                    Ok(_) => {
                        if line.len() > MAX_DUMP_LINE_BYTES {
                            warn!(
                                size = line.len(),
                                "dump payload over the size cap; dropping the connection"
                            );
                            return;
                        }
                        if line.iter().all(|&c| c == b'\n' || c == b'\r' || c == b' ' || c == b'\t')
                        {
                            continue;
                        }
                        ingest_line(&state, &line).await;
                    }
                    Err(_) => return,
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replay one captured Symfony payload against its recorded
    /// CliDumper render. The fixtures are the 24 real payloads
    /// from the S1 spike (`v0.4.0-spikes/s1/raw/*.b64`) plus the
    /// render the spike recorded (`*.php.txt`, except 021: the
    /// decided UTF-8 divergence, whose expectation is the Rust
    /// render). Expected files end with one newline the
    /// renderer does not emit; trim it before comparing (see
    /// the CRLF normalization at the assert below).
    fn replay(name: &str) {
        let payload = match name {
            "001" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/001.b64"))
            }
            "002" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/002.b64"))
            }
            "003" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/003.b64"))
            }
            "004" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/004.b64"))
            }
            "005" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/005.b64"))
            }
            "006" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/006.b64"))
            }
            "007" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/007.b64"))
            }
            "008" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/008.b64"))
            }
            "009" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/009.b64"))
            }
            "010" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/010.b64"))
            }
            "011" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/011.b64"))
            }
            "012" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/012.b64"))
            }
            "013" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/013.b64"))
            }
            "014" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/014.b64"))
            }
            "015" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/015.b64"))
            }
            "016" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/016.b64"))
            }
            "017" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/017.b64"))
            }
            "018" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/018.b64"))
            }
            "019" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/019.b64"))
            }
            "020" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/020.b64"))
            }
            "021" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/021.b64"))
            }
            "022" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/022.b64"))
            }
            "dt" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/dt.b64"))
            }
            "rec" => {
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/rec.b64"))
            }
            _ => panic!("unknown fixture {name}"),
        };
        let expected = match name {
            "001" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/001.expected.txt"
            )),
            "002" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/002.expected.txt"
            )),
            "003" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/003.expected.txt"
            )),
            "004" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/004.expected.txt"
            )),
            "005" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/005.expected.txt"
            )),
            "006" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/006.expected.txt"
            )),
            "007" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/007.expected.txt"
            )),
            "008" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/008.expected.txt"
            )),
            "009" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/009.expected.txt"
            )),
            "010" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/010.expected.txt"
            )),
            "011" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/011.expected.txt"
            )),
            "012" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/012.expected.txt"
            )),
            "013" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/013.expected.txt"
            )),
            "014" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/014.expected.txt"
            )),
            "015" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/015.expected.txt"
            )),
            "016" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/016.expected.txt"
            )),
            "017" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/017.expected.txt"
            )),
            "018" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/018.expected.txt"
            )),
            "019" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/019.expected.txt"
            )),
            "020" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/020.expected.txt"
            )),
            "021" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/021.expected.txt"
            )),
            "022" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/022.expected.txt"
            )),
            "dt" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/dt.expected.txt"
            )),
            "rec" => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dumps/rec.expected.txt"
            )),
            _ => panic!("unknown fixture {name}"),
        };
        let parsed = parse_payload(payload.as_bytes())
            .unwrap_or_else(|error| panic!("fixture {name} failed to parse: {error}"));
        // A Windows checkout turns every LF in the expected file
        // into CRLF, while the renderer only emits LF: normalize
        // before comparing (round 1 only trimmed the trailing
        // newline, and the first multi-line fixture, 006, proved
        // that insufficient). Only the two-byte sequence is
        // touched, so fixture 021's decided UTF-8 bytes are
        // unaffected; the payload side is already immune
        // (`parse_payload` strips `\r` before base64-decoding).
        let expected = expected.replace("\r\n", "\n");
        assert_eq!(parsed.text, expected.trim_end_matches(['\r', '\n']), "fixture {name}");
    }

    #[test]
    fn replay_24_payloads_match_php_render() {
        for name in [
            "001", "002", "003", "004", "005", "006", "007", "008", "009", "010", "011", "012",
            "013", "014", "015", "016", "017", "018", "019", "020", "021", "022", "dt", "rec",
        ] {
            replay(name);
        }
    }

    #[test]
    fn binary_string_renders_valid_utf8_not_raw_bytes() {
        // Fixture 021: PHP writes raw 0xFF 0xFE; the daemon must
        // render U+00FF U+00FE (valid UTF-8 for JSON-RPC).
        let payload =
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/021.b64"));
        let parsed = parse_payload(payload.as_bytes()).unwrap();
        assert_eq!(parsed.text, "b\"bin\\x00ary\u{ff}\u{fe}\"");
        assert!(parsed.text.is_ascii() || std::str::from_utf8(parsed.text.as_bytes()).is_ok());
    }

    #[test]
    fn parse_rejects_garbage_without_panicking() {
        assert!(parse_payload(b"").is_err(), "empty line");
        assert!(parse_payload(b"!!!not-base64!!!").is_err(), "bad base64");
        let garbage = BASE64.encode(b"this is not serialize()");
        assert!(parse_payload(garbage.as_bytes()).is_err(), "valid base64, bad payload");
        // Truncated serialize: a string that claims 100 bytes.
        let cut = BASE64.encode(b"s:100:\"short\";");
        assert!(parse_payload(cut.as_bytes()).is_err(), "overrun string");
        // Top-level value that is not [Data, context].
        let top = BASE64.encode(b"i:42;");
        assert!(parse_payload(top.as_bytes()).is_err(), "not a pair");
        // A Data object without its data prop.
        let nodata = BASE64.encode(
            b"a:2:{i:0;O:39:\"Symfony\\Component\\VarDumper\\Cloner\\Data\":0:{}i:1;a:0:{}}",
        );
        assert!(parse_payload(nodata.as_bytes()).is_err(), "no Data->data");
    }

    #[test]
    fn parse_rejects_zero_reference_and_huge_counts() {
        // R:0: PHP references are 1-based; the old resolve()
        // underflowed `n - 1` on it (debug panic).
        let zero_ref = BASE64.encode(b"a:2:{i:0;R:0;i:1;a:0:{}}");
        assert!(parse_payload(zero_ref.as_bytes()).is_err(), "R:0 must be rejected");
        // A header claiming 100M items must fail on the short
        // input, not pre-allocate gigabytes first.
        let huge_count = BASE64.encode(b"a:100000000:{i:0;i:1;}");
        assert!(parse_payload(huge_count.as_bytes()).is_err(), "huge count must fail");
        let huge_props = BASE64.encode(b"O:3:\"Foo\":100000000:{}");
        assert!(parse_payload(huge_props.as_bytes()).is_err(), "huge prop count must fail");
    }

    #[test]
    fn resolve_zero_reference_is_null_not_panic() {
        // Defense in depth: parse() rejects R:0, but resolve()
        // itself must never underflow on a 0 index either.
        let parser = Parser::new(b"");
        assert!(matches!(parser.resolve(&Value::Ref(0)), Value::Null));
        assert!(matches!(parser.resolve(&Value::Ref(99)), Value::Null));
    }

    #[test]
    fn parse_rejects_deep_nesting_and_accepts_shallow() {
        fn nested(levels: usize) -> String {
            let mut s = String::new();
            for _ in 0..levels {
                s.push_str("a:1:{i:0;");
            }
            s.push_str("i:42;");
            for _ in 0..levels {
                s.push('}');
            }
            s
        }
        // 100.000 levels would overflow the stack without the
        // depth cap (two frames per level; the cap fires at 128,
        // long before the stack runs out).
        let deep = nested(100_000);
        let mut parser = Parser::new(deep.as_bytes());
        assert!(parser.parse().is_err(), "100k levels must exceed the depth cap");
        // 25 levels (deeper than any real VarDumper tree, whose
        // cloner cuts at maxDepth 20) must still parse.
        let shallow = nested(25);
        let mut parser = Parser::new(shallow.as_bytes());
        assert!(parser.parse().is_ok(), "25 levels must parse");
    }

    #[test]
    fn parse_rejects_huge_string_length_without_panicking() {
        // `read_len` is attacker-controlled and unbounded: a
        // 20-digit length is a valid usize, and the old
        // `self.pos + len` check overflowed on it (debug panic;
        // release wrapped and the slice panicked instead).
        let mut parser = Parser::new(b"s:18446744073709551615:\"x\";");
        assert!(parser.parse().is_err(), "huge string length must fail, not panic");
        // Same hole through the object class-name length.
        let mut parser = Parser::new(b"O:18446744073709551615:\"Foo\":0:{}");
        assert!(parser.parse().is_err(), "huge class length must fail, not panic");
        // And through an array key length.
        let mut parser = Parser::new(b"a:1:{s:18446744073709551615:\"k\";i:1;}");
        assert!(parser.parse().is_err(), "huge key length must fail, not panic");
    }

    #[test]
    fn render_array_cut_extremes_do_not_panic() {
        // `cut` is attacker-controlled (a Data-tree int): i64::MAX
        // used to overflow `cut + children.len()` and a negative
        // cut used to overflow `len + cut as usize` (both debug
        // panics; release wrapped to a wrong count instead). A
        // real Symfony cut is always >= 0, so clamping it and
        // saturating the total changes no legitimate render.
        // max_items 0 forces the truncated branch (`limit <
        // children.len()`), where the second overflow lived.
        let parser = Parser::new(b"");
        for cut in [i64::MAX, -1] {
            let items = vec![(Value::Int(0), Value::Int(cut)), (Value::Int(1), Value::Int(1))];
            let mut data = HashMap::new();
            data.insert(1, vec![(Value::Int(0), Value::Str(b"x".to_vec()))]);
            let tree = DataTree { data, max_depth: 20, max_items: 0 };
            let mut renderer = Renderer {
                tree: &tree,
                out: String::new(),
                depth: 0,
                ref_seq: HashMap::new(),
                ref_next: 0,
                active_pos: HashMap::new(),
                rendered_refs: HashSet::new(),
            };
            renderer.render_item(&Value::Array(items), &parser);
            assert!(renderer.out.starts_with("array:"), "{}", renderer.out);
        }
    }

    #[test]
    fn dump_line_read_stops_at_size_cap_without_newline() {
        // A client streaming past the cap with no newline: the
        // read must return at the cap, not buffer until a
        // newline that never comes (the old plain `read_until`
        // only checked the length after a whole line arrived).
        // The sender stops just past the cap, so a failing read
        // holds ~16 MiB, never an unbounded buffer.
        use tokio::io::AsyncWriteExt;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // The channel capacity is the transfer unit: with the
            // old 64 bytes, ~16 MiB crossed in ~262,000 handoffs
            // and took ~2 s in the sandbox, so a slower macOS
            // runner missed the 10 s timeout (CI job
            // 147383472188). 8192 matches BufReader's default
            // capacity, so each fill moves a full buffer; the
            // cap logic under test is unchanged (the read still
            // stops at MAX+1 with no newline in sight).
            let (mut client, server) = tokio::io::duplex(8192);
            let mut reader = tokio::io::BufReader::new(server);
            let mut line = Vec::new();
            let chunk = vec![b'x'; 8192];
            let send = tokio::spawn(async move {
                let mut remaining = MAX_DUMP_LINE_BYTES + 8192;
                while remaining > 0 {
                    let n = chunk.len().min(remaining);
                    if client.write_all(&chunk[..n]).await.is_err() {
                        return;
                    }
                    remaining -= n;
                }
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                read_dump_line(&mut reader, &mut line),
            )
            .await;
            send.abort();
            let n = result.expect("read must return at the cap, not wait for a newline").unwrap();
            assert_eq!(n, MAX_DUMP_LINE_BYTES + 1);
            assert_eq!(line.len(), MAX_DUMP_LINE_BYTES + 1);
            assert!(!line.ends_with(b"\n"));
        });
    }

    #[test]
    fn context_parse_reads_source_request_and_cli() {
        let payload =
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dumps/001.b64"));
        let parsed = parse_payload(payload.as_bytes()).unwrap();
        assert_eq!(
            parsed.source_file,
            "/home/hatch/workspace/universal-herd/v0.4.0-spikes/s1/client.php"
        );
        assert_eq!(parsed.source_line, 18);
        assert_eq!(parsed.request_id.as_deref(), Some("8bd02af4"));
        assert_eq!(parsed.cli_command.as_deref(), Some("s1/client.php"));
        assert!(parsed.request_uri.is_none(), "001 came from CLI, not HTTP");
        assert!(parsed.timestamp > 0.0);
        assert_eq!(parsed.text, "\"hello world\"");
    }

    fn entry(site: &str, text: &str) -> DumpEntry {
        DumpEntry {
            id: 0,
            site: site.to_string(),
            file: String::new(),
            line: 0,
            kind: KIND_DUMP.to_string(),
            text: text.to_string(),
            timestamp: 0.0,
            request_id: None,
            uri: None,
        }
    }

    #[test]
    fn ring_buffer_caps_at_500_and_evicts_oldest() {
        let mut state = DumpsState::default();
        for n in 0..501 {
            state.push(entry("myapp.test", &format!("dump {n}")), None);
        }
        assert_eq!(state.entry_count(), 500);
        let snapshot = state.snapshot();
        assert_eq!(snapshot.len(), 500);
        assert_eq!(snapshot[0].text, "dump 500", "newest first");
        assert_eq!(snapshot[499].text, "dump 1", "oldest evicted");
        assert_eq!(snapshot[499].id, 2, "ids are monotonic from 1");
    }

    #[test]
    fn ring_buffer_clears_per_request_unless_keep() {
        let mut state = DumpsState::default();
        state.push(entry("myapp.test", "first"), Some("req-1".to_string()));
        state.push(entry("myapp.test", "second"), Some("req-1".to_string()));
        assert_eq!(state.entry_count(), 2, "same group accumulates");
        state.push(entry("myapp.test", "third"), Some("req-2".to_string()));
        assert_eq!(state.entry_count(), 1, "new group clears the old one by default");
        assert_eq!(state.snapshot()[0].text, "third");
        state.set_keep(true);
        state.push(entry("myapp.test", "fourth"), Some("req-3".to_string()));
        assert_eq!(state.entry_count(), 2, "Keep holds the old group");
        state.set_keep(false);
        state.push(entry("myapp.test", "fifth"), Some("req-4".to_string()));
        assert_eq!(state.entry_count(), 1, "Keep off again clears");
        // No request id never triggers a clear.
        state.push(entry("myapp.test", "sixth"), None);
        assert_eq!(state.entry_count(), 2);
    }

    #[test]
    fn ring_buffer_clear_counts_per_site() {
        let mut state = DumpsState::default();
        state.push(entry("a.test", "one"), None);
        state.push(entry("b.test", "two"), None);
        state.push(entry("a.test", "three"), None);
        assert_eq!(state.clear(Some("a.test")), 2);
        assert_eq!(state.entry_count(), 1);
        assert_eq!(state.snapshot()[0].site, "b.test");
        assert_eq!(state.clear(None), 1);
        assert_eq!(state.entry_count(), 0);
    }

    #[test]
    fn attribute_prefers_deepest_project_then_host_then_unknown() {
        let known = vec![
            (PathBuf::from("/srv/sites"), Some("sites.test".to_string())),
            (PathBuf::from("/srv/sites/myapp"), Some("myapp.test".to_string())),
            (PathBuf::from("/srv/other"), None),
        ];
        assert_eq!(
            attribute_site("/srv/sites/myapp/app/Controller.php", None, &known),
            "myapp.test",
            "nested project wins over its parent"
        );
        assert_eq!(
            attribute_site("/srv/sites/shop/index.php", None, &known),
            "sites.test",
            "parent project matches its own files"
        );
        assert_eq!(
            attribute_site("/srv/other/x.php", None, &known),
            "unknown",
            "a project without a domain cannot attribute by file"
        );
        assert_eq!(
            attribute_site("/nowhere/x.php", Some("http://myapp.test/page"), &known),
            "myapp.test",
            "Host is the second signal"
        );
        assert_eq!(
            attribute_site("/nowhere/x.php", Some("http://ghost.test/page"), &known),
            "unknown",
            "unknown Host stays unknown"
        );
        assert_eq!(attribute_site("", None, &known), "unknown", "no signals at all");
    }

    #[test]
    fn uri_host_parses() {
        assert_eq!(uri_host("http://myapp.test/page"), Some("myapp.test".to_string()));
        assert_eq!(uri_host("https://myapp.test:443/page"), Some("myapp.test".to_string()));
        assert_eq!(uri_host("http://user@shop.test/"), Some("shop.test".to_string()));
        assert_eq!(uri_host("http://MYAPP.TEST/"), Some("myapp.test".to_string()));
        assert_eq!(uri_host(""), None);
        assert_eq!(uri_host("http:///"), None);
    }

    #[test]
    fn prepend_args_insert_replace_remove() {
        let bootstrap = Path::new("/cfg/dump-bootstrap.php");
        let base = vec![
            "-S".to_string(),
            "127.0.0.1:8123".to_string(),
            "-t".to_string(),
            "/srv/myapp/public".to_string(),
        ];
        let with = args_with_prepend(&base, bootstrap);
        assert_eq!(
            with,
            vec![
                "-d".to_string(),
                "auto_prepend_file=/cfg/dump-bootstrap.php".to_string(),
                "-S".to_string(),
                "127.0.0.1:8123".to_string(),
                "-t".to_string(),
                "/srv/myapp/public".to_string(),
            ]
        );
        assert!(args_have_prepend(&with));
        // Toggling on twice is a no-op (replace in place).
        assert_eq!(args_with_prepend(&with, bootstrap), with);
        // Removal drops only the prepend pair.
        assert_eq!(args_without_prepend(&with), base);
        assert!(!args_have_prepend(&args_without_prepend(&with)));
        // Other -d flags survive removal.
        let mixed = vec![
            "-d".to_string(),
            "display_errors=1".to_string(),
            "-d".to_string(),
            "auto_prepend_file=/cfg/dump-bootstrap.php".to_string(),
            "-S".to_string(),
        ];
        assert_eq!(
            args_without_prepend(&mixed),
            vec!["-d".to_string(), "display_errors=1".to_string(), "-S".to_string()]
        );
        // No -S: prepend goes at the front.
        let no_server = vec!["-t".to_string(), "/srv/x".to_string()];
        assert_eq!(
            args_with_prepend(&no_server, bootstrap)[..2],
            ["-d".to_string(), "auto_prepend_file=/cfg/dump-bootstrap.php".to_string()]
        );
    }

    #[test]
    fn bootstrap_sets_server_vars_and_never_registers() {
        assert!(DUMP_BOOTSTRAP_PHP.contains("$_SERVER['VAR_DUMPER_FORMAT'] = 'server'"));
        assert!(DUMP_BOOTSTRAP_PHP.contains("$_SERVER['VAR_DUMPER_SERVER']"));
        assert!(DUMP_BOOTSTRAP_PHP.contains("HERD_DUMP_SERVER"));
        assert!(DUMP_BOOTSTRAP_PHP.contains("127.0.0.1:9912"));
        assert!(DUMP_BOOTSTRAP_PHP.contains("class_exists"));
        assert!(
            !DUMP_BOOTSTRAP_PHP.contains("register();"),
            "register() is private in Symfony 7.3.0; the bootstrap must never call it"
        );
    }
}
