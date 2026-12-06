//! End-to-end tests for managed database services v1
//! (`db.list/install/uninstall/create/drop/connection/backup/restore`)
//! against a real daemon served on a port 0 listener, with the
//! state file pointed at a temp dir. Follows the
//! `runtime_install.rs` pattern: one test function runs the whole
//! flow sequentially.
//!
//! PostgreSQL is faked with shell-script shims (`initdb`,
//! `postgres`, `pg_isready`, `psql`, `pg_dump`) on PATH, the same
//! pattern as the `php` shims in PR-C: `postgres` is a real TCP
//! listener (python3) on the requested port, so the readiness
//! probe and the port-collision retry are real; `psql`/`pg_dump`
//! persist one marker file per database in the data dir (via
//! `HERD_FAKE_PG_DATA`), so create/drop/backup/restore and
//! stop/start persistence are real file effects. No test here
//! touches the network: the archive download path is covered by
//! the `db.rs` unit tests (fixture bytes), and the real MySQL
//! archive install is covered by the env-gated live test below.
//!
//! Unix only: the shims are shell scripts, and the daemon's
//! `PATH` is the test process's `PATH`.

#![cfg(unix)]

use herd_daemon::{DaemonState, serve};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

struct Client {
    stream: tokio::net::tcp::OwnedWriteHalf,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    next_id: u64,
}

impl Client {
    async fn connect(port: u16) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (read, write) = stream.into_split();
        Self { stream: write, reader: BufReader::new(read), next_id: 1 }
    }

    async fn call(&mut self, method: &str, params: Value) -> Response {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            jsonrpc: "2.0".into(),
            id: json!(id),
            method: method.into(),
            params,
            token: Some("test-token".to_string()),
        };
        let mut bytes = serde_json::to_vec(&request).unwrap();
        bytes.push(b'\n');
        self.stream.write_all(&bytes).await.unwrap();
        let mut line = String::new();
        self.reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn ok(&mut self, method: &str, params: Value) -> Value {
        let response = self.call(method, params).await;
        assert!(response.error.is_none(), "{method} failed: {:?}", response.error);
        response.result.unwrap()
    }

    async fn err_code(&mut self, method: &str, params: Value) -> i32 {
        let response = self.call(method, params).await;
        response.error.expect("expected an error").code
    }

    async fn err_message(&mut self, method: &str, params: Value) -> String {
        let response = self.call(method, params).await;
        let error = response.error.expect("expected an error");
        assert_ne!(error.code, 0);
        error.message
    }
}

/// A temp dir that is removed on drop. Same exclusive-name pattern
/// as `runtime_install.rs` (each integration test is its own crate,
/// so the guard is duplicated per file).
struct TempDirGuard {
    path: std::path::PathBuf,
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
            let path =
                std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
            }
        }
        panic!("cannot create an exclusive temp dir for {prefix}");
    }

    fn path(&self) -> &std::path::PathBuf {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn start_daemon(config_dir: &std::path::Path) -> (Client, u16) {
    let state = DaemonState::load(config_dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_state = Arc::clone(&state);
    tokio::spawn(async move {
        serve(listener, serve_state, "test-token".to_string()).await.unwrap();
    });
    (Client::connect(port).await, port)
}

fn write_shim(dir: &std::path::Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Fake PostgreSQL tools on PATH. `postgres` answers `--version`
/// with 17.12 and otherwise listens on the `-c port=N` port
/// (python3); `pg_isready` really connects to that port;
/// `initdb` creates the data dir; `psql`/`pg_dump` persist one
/// marker file per database under `$HERD_FAKE_PG_DATA` (the data
/// dir the test knows in advance).
fn install_postgres_shims(shim_dir: &std::path::Path) {
    fs::create_dir_all(shim_dir).unwrap();
    write_shim(
        shim_dir,
        "postgres",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "postgres (PostgreSQL) 17.12"
  exit 0
fi
PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -c) case "$2" in port=*) PORT="${2#port=}";; esac; shift 2;;
    *) shift;;
  esac
done
exec python3 -c 'import socket,sys,time
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(16)
while True:
    conn, _ = s.accept()
    conn.close()' "$PORT"
"#,
    );
    write_shim(
        shim_dir,
        "pg_isready",
        r#"#!/bin/sh
PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -p) PORT="$2"; shift 2;;
    *) shift;;
  esac
done
python3 -c 'import socket,sys
s=socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except OSError:
    sys.exit(1)' "$PORT"
"#,
    );
    write_shim(
        shim_dir,
        "initdb",
        r#"#!/bin/sh
DATA=""
while [ $# -gt 0 ]; do
  case "$1" in
    -D) DATA="$2"; shift 2;;
    *) shift;;
  esac
done
mkdir -p "$DATA"
echo "17" > "$DATA/PG_VERSION"
echo "fake initdb done"
"#,
    );
    write_shim(
        shim_dir,
        "psql",
        r#"#!/bin/sh
DATA_DIR="${HERD_FAKE_PG_DATA:-.}"
DB=""
SQL=""
FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -d) DB="$2"; shift 2;;
    -c) SQL="$2"; shift 2;;
    -f) FILE="$2"; shift 2;;
    *) shift;;
  esac
done
if [ -n "$FILE" ]; then
  if [ "$DB" != "postgres" ] && [ ! -f "$DATA_DIR/db-$DB" ]; then
    echo "psql: error: database \"$DB\" does not exist" >&2
    exit 1
  fi
  echo "RESTORE" >> "$DATA_DIR/restored.log"
  exit 0
fi
case "$SQL" in
  'CREATE DATABASE "'*'"')
    NAME=$(echo "$SQL" | sed 's/CREATE DATABASE "\(.*\)"/\1/')
    if [ -f "$DATA_DIR/db-$NAME" ]; then echo "psql: error: database \"$NAME\" already exists" >&2; exit 1; fi
    touch "$DATA_DIR/db-$NAME"
    echo "CREATE DATABASE"
    ;;
  'DROP DATABASE "'*'"')
    NAME=$(echo "$SQL" | sed 's/DROP DATABASE "\(.*\)"/\1/')
    if [ ! -f "$DATA_DIR/db-$NAME" ]; then echo "psql: error: database \"$NAME\" does not exist" >&2; exit 1; fi
    rm -f "$DATA_DIR/db-$NAME"
    echo "DROP DATABASE"
    ;;
  *) echo "psql: unsupported statement in test shim: $SQL" >&2; exit 1;;
esac
"#,
    );
    write_shim(
        shim_dir,
        "pg_dump",
        r#"#!/bin/sh
DATA_DIR="${HERD_FAKE_PG_DATA:-.}"
DB=""
FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -d) DB="$2"; shift 2;;
    -f) FILE="$2"; shift 2;;
    *) shift;;
  esac
done
if [ ! -f "$DATA_DIR/db-$DB" ]; then
  echo "pg_dump: error: database \"$DB\" does not exist" >&2
  exit 1
fi
{
  echo "-- fake pg_dump of $DB"
  echo "INSERT INTO herd_restore_probe VALUES ('$DB');"
} > "$FILE"
"#,
    );
}

/// Restores `PATH` and drops `HERD_FAKE_PG_DATA` and
/// `HERD_TEST_POSTGRES_BIN_DIR` on drop, so a panic mid-test
/// does not leak the shims into the next test.
struct EnvGuard {
    old_path: String,
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        unsafe {
            std::env::set_var("PATH", &self.old_path);
            std::env::remove_var("HERD_FAKE_PG_DATA");
            std::env::remove_var("HERD_TEST_POSTGRES_BIN_DIR");
        }
    }
}

#[tokio::test]
async fn db_v1_full_flow_with_fake_postgres() {
    let config = TempDirGuard::new("herd-db-v1");
    let shim_dir = config.path().join("shims");
    install_postgres_shims(&shim_dir);
    // The daemon is this process, so its PATH is ours: prepend
    // the shims, and point the shims at the data dir this install
    // will use (known in advance from the layout).
    let old_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{}", shim_dir.display(), old_path);
    unsafe { std::env::set_var("PATH", &new_path) };
    let data_dir = config.path().join("databases").join("data").join("postgres");
    unsafe { std::env::set_var("HERD_FAKE_PG_DATA", &data_dir) };
    // Point system detection at the shims even on a host with a
    // real PostgreSQL 17 installed (C13).
    unsafe { std::env::set_var("HERD_TEST_POSTGRES_BIN_DIR", &shim_dir) };
    // Restore the process environment on drop, even if the test
    // panics mid-flow: the next test in this binary must not see
    // the shims on PATH.
    let _env_guard = EnvGuard { old_path };
    let (mut client, _port) = start_daemon(config.path()).await;

    // Empty list, unknown types, wrong versions, and client calls
    // before install are all caller errors (-32602).
    let listed = client.ok("db.list", json!({})).await;
    assert_eq!(listed["databases"].as_array().unwrap().len(), 0);
    assert_eq!(client.err_code("db.install", json!({"type": "mariadb"})).await, -32602);
    assert_eq!(
        client.err_code("db.install", json!({"type": "postgres", "version": "16.0"})).await,
        -32602
    );
    assert_eq!(
        client.err_code("db.create", json!({"name": "postgres", "database": "appdb"})).await,
        -32602
    );
    assert_eq!(
        client.err_code("db.drop", json!({"name": "postgres", "database": "postgres"})).await,
        -32602
    );

    // Install with autostart on: system detection finds the shim,
    // initdb makes the data dir, the server starts, readiness
    // (a real TCP connect via the pg_isready shim) passes.
    let installed = client.ok("db.install", json!({"type": "postgres", "autostart": true})).await;
    assert_eq!(installed["name"], "postgres");
    assert_eq!(installed["type"], "postgres");
    assert_eq!(installed["version"], "17.12");
    assert_eq!(installed["status"], "running");
    assert_eq!(installed["autostart"], true);
    let port = installed["port"].as_u64().expect("install reports a port");
    assert!(port > 0);
    assert!(data_dir.join("PG_VERSION").exists(), "initdb ran");

    // Reinstall is refused while the row exists.
    let message = client.err_message("db.install", json!({"type": "postgres"})).await;
    assert!(message.contains("already installed"), "{message}");

    // List shows the running service with its readiness.
    let listed = client.ok("db.list", json!({})).await;
    let databases = listed["databases"].as_array().unwrap();
    assert_eq!(databases.len(), 1);
    assert_eq!(databases[0]["name"], "postgres");
    assert_eq!(databases[0]["status"], "running");
    assert_eq!(databases[0]["healthy"], true);
    assert_eq!(databases[0]["autostart"], true);
    assert_eq!(databases[0]["source"], "system-manager");

    // Connection info: loopback URL, pgsql env, dev-only note.
    let connection = client.ok("db.connection", json!({"name": "postgres"})).await;
    assert_eq!(connection["url"], format!("postgresql://root@127.0.0.1:{port}/postgres"));
    assert_eq!(connection["env"]["DB_CONNECTION"], "pgsql");
    assert_eq!(connection["env"]["DB_HOST"], "127.0.0.1");
    assert_eq!(connection["env"]["DB_USERNAME"], "root");
    assert_eq!(connection["env"]["DB_PASSWORD"], "");
    assert!(connection["note"].as_str().unwrap().contains("loopback only"));
    let with_db =
        client.ok("db.connection", json!({"name": "postgres", "database": "appdb"})).await;
    assert_eq!(with_db["url"], format!("postgresql://root@127.0.0.1:{port}/appdb"));

    // Create / backup / drop / restore round-trip through the
    // client shims, with real file effects in the data dir.
    let created = client.ok("db.create", json!({"name": "postgres", "database": "appdb"})).await;
    assert_eq!(created["created"], true);
    assert!(data_dir.join("db-appdb").exists());
    let message =
        client.err_message("db.create", json!({"name": "postgres", "database": "appdb"})).await;
    assert!(message.contains("already exists"), "{message}");
    let dump = config.path().join("appdb.sql");
    let backed = client
        .ok("db.backup", json!({"name": "postgres", "database": "appdb", "file": dump}))
        .await;
    assert_eq!(backed["backed_up"], true);
    let dump_text = fs::read_to_string(&dump).unwrap();
    assert!(dump_text.contains("INSERT INTO herd_restore_probe VALUES ('appdb');"), "{dump_text}");
    // Backup refuses an existing target.
    let message = client
        .err_message("db.backup", json!({"name": "postgres", "database": "appdb", "file": dump}))
        .await;
    assert!(message.contains("already exists"), "{message}");
    // System databases are refused, and dropping a missing
    // database fails.
    let message =
        client.err_message("db.drop", json!({"name": "postgres", "database": "postgres"})).await;
    assert!(message.contains("system database"), "{message}");
    let dropped = client.ok("db.drop", json!({"name": "postgres", "database": "appdb"})).await;
    assert_eq!(dropped["dropped"], true);
    assert!(!data_dir.join("db-appdb").exists());
    let message =
        client.err_message("db.drop", json!({"name": "postgres", "database": "appdb"})).await;
    assert!(message.contains("does not exist"), "{message}");
    // Restore replays the dump into an existing database (a
    // plain pg_dump carries no CREATE DATABASE, so the target must
    // exist first); the replay proof is restored.log.
    let recreated = client.ok("db.create", json!({"name": "postgres", "database": "appdb"})).await;
    assert_eq!(recreated["created"], true);
    let restored = client
        .ok("db.restore", json!({"name": "postgres", "database": "appdb", "file": dump}))
        .await;
    assert_eq!(restored["restored"], true);
    assert!(data_dir.join("db-appdb").exists());
    assert!(data_dir.join("restored.log").exists());
    // Restore into a database that was never created fails.
    let message = client
        .err_message("db.restore", json!({"name": "postgres", "database": "ghost", "file": dump}))
        .await;
    assert!(message.contains("does not exist"), "{message}");

    // Stop/start persistence: the marker file survives a stop
    // and a fresh start, and client calls refuse while stopped.
    let stopped = client.ok("services.stop", json!({"name": "postgres"})).await;
    assert_eq!(stopped["status"], "stopped");
    let message =
        client.err_message("db.create", json!({"name": "postgres", "database": "other"})).await;
    assert!(message.contains("not running"), "{message}");
    let started = client.ok("services.start", json!({"name": "postgres"})).await;
    assert_eq!(started["status"], "running");
    assert!(data_dir.join("db-appdb").exists(), "data survives stop/start");
    let listed = client.ok("db.list", json!({})).await;
    assert_eq!(listed["databases"][0]["healthy"], true);

    // `db.wire_env`: a fake Laravel project parked under the
    // config dir, wired to the running PostgreSQL service.
    let parked = config.path().join("parked");
    let project = parked.join("myapp");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("artisan"), "#!/usr/bin/env php\n").unwrap();
    fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    let original_env = "# My app\nAPP_NAME=MyApp\n\nDB_CONNECTION=mysql\nDB_HOST=oldhost # keep me\nDB_PORT=3306\n";
    fs::write(project.join(".env"), original_env).unwrap();
    assert_eq!(client.ok("projects.park", json!({"path": parked})).await["parked"], true);

    // Database category with a database: auto-creates it (the
    // service runs), writes the pgsql keys, backs the .env up.
    let wired = client
        .ok(
            "db.wire_env",
            json!({"path": project, "name": "postgres", "category": "database", "database": "myapp"}),
        )
        .await;
    assert_eq!(wired["category"], "database");
    assert_eq!(wired["running"], true);
    assert!(
        wired["backup"].as_str().unwrap().ends_with(".env.universal-herd.bak"),
        "first wire takes a backup"
    );
    assert!(wired["note"].as_str().unwrap().contains("config:clear"));
    let keys: Vec<&str> =
        wired["keys"].as_array().unwrap().iter().map(|key| key.as_str().unwrap()).collect();
    assert!(keys.contains(&"DB_CONNECTION"));
    assert!(keys.contains(&"DB_DATABASE"));
    assert!(data_dir.join("db-myapp").exists(), "wire auto-created the database");
    let env_text = fs::read_to_string(project.join(".env")).unwrap();
    assert!(env_text.contains("DB_CONNECTION=pgsql\n"), "{env_text}");
    assert!(env_text.contains("DB_HOST=127.0.0.1 # keep me\n"), "{env_text}");
    assert!(env_text.contains(&format!("DB_PORT={port}\n")), "{env_text}");
    assert!(env_text.contains("DB_USERNAME=root\n"), "{env_text}");
    assert!(env_text.contains("DB_PASSWORD=\n"), "{env_text}");
    assert!(env_text.contains("DB_DATABASE=myapp\n"), "{env_text}");
    assert!(env_text.contains("APP_NAME=MyApp\n"), "{env_text}");
    assert_eq!(fs::read_to_string(project.join(".env.universal-herd.bak")).unwrap(), original_env);

    // Wiring again with the same values changes nothing and
    // takes no new backup; the auto-create tolerates the
    // database already existing (the psql shim errors).
    let wired = client
        .ok(
            "db.wire_env",
            json!({"path": project, "name": "postgres", "category": "database", "database": "myapp"}),
        )
        .await;
    assert_eq!(wired["keys"].as_array().unwrap().len(), 0);
    assert!(wired["backup"].is_null());

    // Without a database the wire leaves DB_DATABASE alone,
    // and the backup from the first wire is kept, not
    // overwritten.
    fs::write(project.join(".env"), "DB_DATABASE=keepme\n").unwrap();
    let wired = client
        .ok("db.wire_env", json!({"path": project, "name": "postgres", "category": "database"}))
        .await;
    assert!(
        !wired["keys"].as_array().unwrap().iter().any(|key| key == "DB_DATABASE"),
        "DB_DATABASE is untouched without a database parameter"
    );
    assert!(
        fs::read_to_string(project.join(".env")).unwrap().contains("DB_DATABASE=keepme\n"),
        "DB_DATABASE keeps the user's value"
    );
    assert_eq!(fs::read_to_string(project.join(".env.universal-herd.bak")).unwrap(), original_env);

    // Rejections: a Redis category for a SQL service, a project
    // the daemon does not know, a known project that is not
    // Laravel, a Laravel project with no .env, and an unknown
    // category.
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": project, "name": "postgres", "category": "cache"}),
        )
        .await;
    assert!(message.contains("does not apply"), "{message}");
    let unparked = config.path().join("unparked");
    fs::create_dir_all(&unparked).unwrap();
    fs::write(unparked.join("artisan"), "#!/usr/bin/env php\n").unwrap();
    fs::write(unparked.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    fs::write(unparked.join(".env"), "DB_HOST=x\n").unwrap();
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": unparked, "name": "postgres", "category": "database", "database": "ghostdb"}),
        )
        .await;
    assert!(message.contains("is not known to the daemon"), "{message}");
    assert!(
        !data_dir.join("db-ghostdb").exists(),
        "a failed wire on an unknown project must not create the database first"
    );
    let plain = parked.join("plain-php");
    fs::create_dir_all(&plain).unwrap();
    fs::write(plain.join("composer.json"), r#"{"require": {"php": "^8.2"}}"#).unwrap();
    fs::write(plain.join(".env"), "DB_HOST=x\n").unwrap();
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": plain, "name": "postgres", "category": "database"}),
        )
        .await;
    assert!(message.contains("does not look like Laravel"), "{message}");
    let noenv = parked.join("noenv");
    fs::create_dir_all(&noenv).unwrap();
    fs::write(noenv.join("artisan"), "#!/usr/bin/env php\n").unwrap();
    fs::write(noenv.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": noenv, "name": "postgres", "category": "database"}),
        )
        .await;
    assert!(message.contains("no .env file"), "{message}");
    // A known Laravel project with a broken .env (a duplicate
    // target key) must fail the wire BEFORE the database is
    // created: the wire validates the file first, so a failed
    // wire never leaves an orphan database behind.
    let broken = parked.join("brokenenv");
    fs::create_dir_all(&broken).unwrap();
    fs::write(broken.join("artisan"), "#!/usr/bin/env php\n").unwrap();
    fs::write(broken.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    fs::write(broken.join(".env"), "DB_HOST=x\nDB_HOST=y\n").unwrap();
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": broken, "name": "postgres", "category": "database", "database": "brokendb"}),
        )
        .await;
    assert!(message.contains("appears 2 times"), "{message}");
    assert!(
        !data_dir.join("db-brokendb").exists(),
        "a failed wire on a broken .env must not create the database first"
    );
    // A known Laravel project with a non-empty DB_URL must fail
    // the wire BEFORE the database is created: Laravel lets the
    // URL override the host and port this wire writes, so a
    // successful wire would be a lie.
    let urlproj = parked.join("urlenv");
    fs::create_dir_all(&urlproj).unwrap();
    fs::write(urlproj.join("artisan"), "#!/usr/bin/env php\n").unwrap();
    fs::write(urlproj.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    fs::write(urlproj.join(".env"), "DB_HOST=x\nDB_URL=postgres://root@db:5432/app\n").unwrap();
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": urlproj, "name": "postgres", "category": "database", "database": "urldb"}),
        )
        .await;
    assert!(message.contains("DB_URL"), "{message}");
    assert!(
        !data_dir.join("db-urldb").exists(),
        "a refused wire on a DB_URL project must not create the database first"
    );
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": project, "name": "postgres", "category": "bogus"}),
        )
        .await;
    assert!(message.contains("must be one of"), "{message}");

    // Uninstall keeps the data dir by default, and never removes
    // a system install's binaries (the shim dir must survive).
    let uninstalled = client.ok("db.uninstall", json!({"name": "postgres"})).await;
    assert_eq!(uninstalled["uninstalled"], true);
    assert_eq!(uninstalled["data_removed"], false);
    assert!(data_dir.exists(), "data dir kept without --delete-data");
    assert!(shim_dir.join("postgres").exists(), "system binaries kept");
    assert_eq!(client.ok("db.list", json!({})).await["databases"].as_array().unwrap().len(), 0);
    assert_eq!(client.err_code("db.uninstall", json!({"name": "postgres"})).await, -32602);

    // Port collision: hold 5432, reinstall, and the install must
    // take a different port (the retry in `db.install`). The
    // uninstall above kept the data dir, and the reinstall reuses
    // it (an initialized PostgreSQL 17 cluster): the marker file
    // from the first install must survive. Skipped when 5432 is
    // already held by something else in this sandbox.
    if let Ok(held) = std::net::TcpListener::bind("127.0.0.1:5432") {
        let reinstalled = client.ok("db.install", json!({"type": "postgres"})).await;
        let port2 = reinstalled["port"].as_u64().expect("reinstall reports a port");
        assert_ne!(port2, 5432, "install retried past the held port");
        assert!(port2 > 0);
        assert!(data_dir.join("db-appdb").exists(), "reinstall reuses the kept data dir");
        drop(held);
        // Uninstall with --delete-data removes the data dir.
        let uninstalled =
            client.ok("db.uninstall", json!({"name": "postgres", "delete_data": true})).await;
        assert_eq!(uninstalled["data_removed"], true);
        assert!(!data_dir.exists(), "data dir removed with --delete-data");
    } else {
        // 5432 was already held: the reinstall above still proves
        // the cycle, and the port assertion is skipped instead of
        // failing on environment state.
        let reinstalled = client.ok("db.install", json!({"type": "postgres"})).await;
        assert!(reinstalled["port"].as_u64().unwrap() > 0);
        assert!(data_dir.join("db-appdb").exists(), "reinstall reuses the kept data dir");
        let uninstalled =
            client.ok("db.uninstall", json!({"name": "postgres", "delete_data": true})).await;
        assert_eq!(uninstalled["data_removed"], true);
        assert!(!data_dir.exists());
    }
}

/// Fake Redis tools. `redis-server` answers `--version` with the
/// given line and otherwise listens on the `--port` port
/// (python3); `redis-cli` answers `ping` with a real TCP
/// connect, and `LASTSAVE`/`BGSAVE` against a counter file in
/// the data dir (`$HERD_FAKE_REDIS_DATA`), writing a fake
/// `dump.rdb` on BGSAVE.
fn install_redis_shims(shim_dir: &std::path::Path, version_line: &str) {
    fs::create_dir_all(shim_dir).unwrap();
    write_shim(
        shim_dir,
        "redis-server",
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "{version_line}"
  exit 0
fi
PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2;;
    *) shift;;
  esac
done
exec python3 -c 'import socket,sys,time
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(16)
while True:
    conn, _ = s.accept()
    conn.close()' "$PORT"
"#,
        ),
    );
    write_shim(
        shim_dir,
        "redis-cli",
        r#"#!/bin/sh
DATA_DIR="${HERD_FAKE_REDIS_DATA:-.}"
PORT=""
CMD=""
while [ $# -gt 0 ]; do
  case "$1" in
    -p) PORT="$2"; shift 2;;
    -h) shift 2;;
    *) CMD="$1"; shift;;
  esac
done
case "$CMD" in
  ping)
    python3 -c 'import socket,sys
s=socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except OSError:
    sys.exit(1)' "$PORT"
    if [ $? -eq 0 ]; then echo PONG; else exit 1; fi
    ;;
  LASTSAVE)
    if [ -f "$DATA_DIR/.fake-lastsave" ]; then cat "$DATA_DIR/.fake-lastsave"; else echo 0; fi
    ;;
  BGSAVE)
    N=$(($(cat "$DATA_DIR/.fake-lastsave" 2>/dev/null || echo 0) + 1))
    echo "$N" > "$DATA_DIR/.fake-lastsave"
    printf 'REDIS0012herd-fake-rdb' > "$DATA_DIR/dump.rdb"
    echo "Background saving started"
    ;;
  *) echo "redis-cli: unsupported command in test shim: $CMD" >&2; exit 1;;
esac
"#,
    );
}

/// Restores `HERD_TEST_REDIS_BIN_DIR` and
/// `HERD_FAKE_REDIS_DATA` on drop, so a panic mid-test does
/// not leak the shims into the next test. The daemon is this
/// process, so the vars are read live at each install, not at
/// daemon start: a second guard in the same test can point
/// detection at different shims.
struct RedisEnvGuard {
    old_bin_dir: Option<String>,
    old_data: Option<String>,
}

impl RedisEnvGuard {
    fn set(bin_dir: &std::path::Path, data_dir: &std::path::Path) -> Self {
        let old_bin_dir = std::env::var("HERD_TEST_REDIS_BIN_DIR").ok();
        let old_data = std::env::var("HERD_FAKE_REDIS_DATA").ok();
        unsafe {
            std::env::set_var("HERD_TEST_REDIS_BIN_DIR", bin_dir);
            std::env::set_var("HERD_FAKE_REDIS_DATA", data_dir);
        }
        Self { old_bin_dir, old_data }
    }
}

impl Drop for RedisEnvGuard {
    fn drop(&mut self) {
        unsafe {
            match &self.old_bin_dir {
                Some(value) => std::env::set_var("HERD_TEST_REDIS_BIN_DIR", value),
                None => std::env::remove_var("HERD_TEST_REDIS_BIN_DIR"),
            }
            match &self.old_data {
                Some(value) => std::env::set_var("HERD_FAKE_REDIS_DATA", value),
                None => std::env::remove_var("HERD_FAKE_REDIS_DATA"),
            }
        }
    }
}

/// Poll `db.list` until the named service reports healthy, or
/// panic after ~5 s. A `services.start` followed by an immediate
/// `db.list` can race the readiness probe (the known
/// fake-Postgres flake at the `db.list` line in the v1 test),
/// so this test waits instead of asserting at once.
async fn wait_healthy(client: &mut Client, name: &str) {
    for _ in 0..50 {
        let listed = client.ok("db.list", json!({})).await;
        let databases = listed["databases"].as_array().unwrap();
        if databases.iter().any(|d| d["name"] == name && d["healthy"] == true) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("{name} never became healthy");
}

#[tokio::test]
async fn db_v2_full_flow_with_fake_redis() {
    let config = TempDirGuard::new("herd-db-v2-redis");
    let shim_dir = config.path().join("shims");
    install_redis_shims(&shim_dir, "Redis server v=8.12.1 sha=00000000:0 malloc=libc bits=64");
    let data_dir = config.path().join("databases").join("data").join("redis");
    let _env_guard = RedisEnvGuard::set(&shim_dir, &data_dir);
    let (mut client, _port) = start_daemon(config.path()).await;

    // Empty list, wrong versions, and client calls before install.
    let listed = client.ok("db.list", json!({})).await;
    assert_eq!(listed["databases"].as_array().unwrap().len(), 0);
    assert_eq!(
        client.err_code("db.install", json!({"type": "redis", "version": "7.0.0"})).await,
        -32602
    );
    assert_eq!(
        client.err_code("db.create", json!({"name": "redis", "database": "appdb"})).await,
        -32602
    );

    // Install: system detection finds the shim, redis.conf is
    // written, the server starts, readiness (a real TCP connect
    // via the redis-cli shim) passes.
    let installed = client.ok("db.install", json!({"type": "redis"})).await;
    assert_eq!(installed["name"], "redis");
    assert_eq!(installed["type"], "redis");
    assert_eq!(installed["version"], "8.12.1");
    assert_eq!(installed["status"], "running");
    let port = installed["port"].as_u64().expect("install reports a port");
    assert!(port > 0);
    let conf = data_dir.join("redis.conf");
    assert!(conf.exists(), "install writes redis.conf");
    assert_eq!(
        fs::read_to_string(&conf).unwrap().lines().next(),
        Some("# Generated by Universal Herd; edit with care, restart the service to apply")
    );

    // Reinstall is refused while the row exists.
    let message = client.err_message("db.install", json!({"type": "redis"})).await;
    assert!(message.contains("already installed"), "{message}");

    // List shows the running service with its readiness and source.
    let listed = client.ok("db.list", json!({})).await;
    let databases = listed["databases"].as_array().unwrap();
    assert_eq!(databases.len(), 1);
    assert_eq!(databases[0]["name"], "redis");
    assert_eq!(databases[0]["status"], "running");
    assert_eq!(databases[0]["healthy"], true);
    assert_eq!(databases[0]["source"], "system-manager");

    // Connection info: redis URL, REDIS_* env, dev-only note.
    let connection = client.ok("db.connection", json!({"name": "redis"})).await;
    assert_eq!(connection["url"], format!("redis://127.0.0.1:{port}"));
    assert_eq!(connection["env"]["REDIS_HOST"], "127.0.0.1");
    assert_eq!(connection["env"]["REDIS_PORT"], port.to_string());
    assert_eq!(connection["env"]["REDIS_PASSWORD"], "");
    assert!(connection["note"].as_str().unwrap().contains("loopback only"));

    // Create/drop have no meaning for Redis.
    let message =
        client.err_message("db.create", json!({"name": "redis", "database": "appdb"})).await;
    assert!(message.contains("no named databases"), "{message}");
    let message =
        client.err_message("db.drop", json!({"name": "redis", "database": "appdb"})).await;
    assert!(message.contains("no named databases"), "{message}");

    // `db.wire_env`: cache, queue, and session categories all
    // write the Redis keys plus one driver key each.
    let parked = config.path().join("parked");
    let project = parked.join("myapp");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("artisan"), "#!/usr/bin/env php\n").unwrap();
    fs::write(project.join("composer.json"), r#"{"require": {"laravel/framework": "^12.0"}}"#)
        .unwrap();
    fs::write(
        project.join(".env"),
        "# My app\nAPP_NAME=MyApp\nCACHE_STORE=file\nQUEUE_CONNECTION=sync\nSESSION_DRIVER=file\n",
    )
    .unwrap();
    assert_eq!(client.ok("projects.park", json!({"path": parked})).await["parked"], true);
    let wired = client
        .ok("db.wire_env", json!({"path": project, "name": "redis", "category": "cache"}))
        .await;
    assert_eq!(wired["running"], true);
    let keys: Vec<&str> =
        wired["keys"].as_array().unwrap().iter().map(|key| key.as_str().unwrap()).collect();
    assert!(keys.contains(&"CACHE_STORE"));
    assert!(keys.contains(&"CACHE_DRIVER"));
    assert!(keys.contains(&"REDIS_HOST"));
    assert!(keys.contains(&"REDIS_PORT"));
    assert!(keys.contains(&"REDIS_PASSWORD"));
    let env_text = fs::read_to_string(project.join(".env")).unwrap();
    assert!(env_text.contains("CACHE_STORE=redis\n"), "{env_text}");
    assert!(env_text.contains("CACHE_DRIVER=redis\n"), "{env_text}");
    assert!(env_text.contains(&format!("REDIS_PORT={port}\n")), "{env_text}");
    assert!(env_text.contains("REDIS_PASSWORD=\n"), "{env_text}");
    assert!(env_text.contains("APP_NAME=MyApp\n"), "{env_text}");
    let wired = client
        .ok("db.wire_env", json!({"path": project, "name": "redis", "category": "queue"}))
        .await;
    assert!(
        wired["keys"].as_array().unwrap().iter().any(|key| key == "QUEUE_CONNECTION"),
        "queue writes QUEUE_CONNECTION=redis"
    );
    let wired = client
        .ok("db.wire_env", json!({"path": project, "name": "redis", "category": "session"}))
        .await;
    assert!(
        wired["keys"].as_array().unwrap().iter().any(|key| key == "SESSION_DRIVER"),
        "session writes SESSION_DRIVER=redis"
    );
    // Rejections: the database category and a database
    // parameter do not apply to Redis.
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": project, "name": "redis", "category": "database"}),
        )
        .await;
    assert!(message.contains("does not apply"), "{message}");
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": project, "name": "redis", "category": "cache", "database": "appdb"}),
        )
        .await;
    assert!(message.contains("only applies to the database category"), "{message}");

    // Backup without a database: BGSAVE writes dump.rdb, the
    // backup copies it. A database parameter is refused, and so
    // is an existing target.
    let dump = config.path().join("dump.rdb");
    let backed = client.ok("db.backup", json!({"name": "redis", "file": dump})).await;
    assert_eq!(backed["backed_up"], true);
    assert!(
        !backed.as_object().unwrap().contains_key("database"),
        "redis backup has no database field"
    );
    assert_eq!(fs::read_to_string(&dump).unwrap(), "REDIS0012herd-fake-rdb");
    assert!(data_dir.join("dump.rdb").exists());
    let message = client
        .err_message("db.backup", json!({"name": "redis", "database": "appdb", "file": dump}))
        .await;
    assert!(message.contains("do not pass params.database"), "{message}");
    let message = client.err_message("db.backup", json!({"name": "redis", "file": dump})).await;
    assert!(message.contains("already exists"), "{message}");

    // Restore with a database parameter is refused; a file
    // without the RDB magic is refused while the service is
    // still running.
    let message = client
        .err_message("db.restore", json!({"name": "redis", "database": "appdb", "file": dump}))
        .await;
    assert!(message.contains("do not pass params.database"), "{message}");
    let junk = config.path().join("junk.bin");
    fs::write(&junk, "not an rdb file").unwrap();
    let message = client.err_message("db.restore", json!({"name": "redis", "file": junk})).await;
    assert!(message.contains("REDIS"), "{message}");
    let listed = client.ok("db.list", json!({})).await;
    assert_eq!(
        listed["databases"][0]["status"], "running",
        "a refused restore leaves the service up"
    );

    // Restore round-trip: a different dump replaces the live
    // one (stop, replace, start), and the service answers
    // again afterwards.
    let restore_file = config.path().join("restore.rdb");
    fs::write(&restore_file, "REDIS0012restored-data").unwrap();
    let restored = client.ok("db.restore", json!({"name": "redis", "file": restore_file})).await;
    assert_eq!(restored["restored"], true);
    assert_eq!(fs::read_to_string(data_dir.join("dump.rdb")).unwrap(), "REDIS0012restored-data");
    assert!(!data_dir.join(".herd-restore-prev.rdb").exists(), "safety copy removed on success");
    wait_healthy(&mut client, "redis").await;

    // Stop/start persistence: dump.rdb and redis.conf survive,
    // and client calls refuse while stopped.
    let stopped = client.ok("services.stop", json!({"name": "redis"})).await;
    assert_eq!(stopped["status"], "stopped");
    let message = client.err_message("db.backup", json!({"name": "redis", "file": dump})).await;
    assert!(message.contains("not running"), "{message}");
    // Wiring while stopped still writes, but the result says
    // the service is not running.
    fs::write(project.join(".env"), "CACHE_STORE=file\n").unwrap();
    let wired = client
        .ok("db.wire_env", json!({"path": project, "name": "redis", "category": "cache"}))
        .await;
    assert_eq!(wired["running"], false);
    assert!(wired["note"].as_str().unwrap().contains("services.start"));
    assert!(
        fs::read_to_string(project.join(".env")).unwrap().contains("CACHE_STORE=redis\n"),
        "stopped wire still writes"
    );
    let started = client.ok("services.start", json!({"name": "redis"})).await;
    assert_eq!(started["status"], "running");
    assert!(data_dir.join("dump.rdb").exists(), "data survives stop/start");
    assert!(conf.exists(), "redis.conf survives stop/start");
    wait_healthy(&mut client, "redis").await;

    // Uninstall keeps the data dir by default, and never removes
    // a system install's binaries (the shim dir must survive).
    let uninstalled = client.ok("db.uninstall", json!({"name": "redis"})).await;
    assert_eq!(uninstalled["uninstalled"], true);
    assert_eq!(uninstalled["data_removed"], false);
    assert!(data_dir.exists(), "data dir kept without --delete-data");
    assert!(shim_dir.join("redis-server").exists(), "system binaries kept");
    assert_eq!(client.ok("db.list", json!({})).await["databases"].as_array().unwrap().len(), 0);

    // Port collision: hold 6379, reinstall, and the install must
    // take a different port. The uninstall above kept the data
    // dir, and the reinstall reuses it (the Herd redis.conf
    // marker is still there): the dump from the restore must
    // survive. Skipped when 6379 is already held by something
    // else in this sandbox.
    if let Ok(held) = std::net::TcpListener::bind("127.0.0.1:6379") {
        let reinstalled = client.ok("db.install", json!({"type": "redis"})).await;
        let port2 = reinstalled["port"].as_u64().expect("reinstall reports a port");
        assert_ne!(port2, 6379, "install retried past the held port");
        assert!(port2 > 0);
        assert_eq!(
            fs::read_to_string(data_dir.join("dump.rdb")).unwrap(),
            "REDIS0012restored-data",
            "reinstall reuses the kept data dir"
        );
        drop(held);
        let uninstalled =
            client.ok("db.uninstall", json!({"name": "redis", "delete_data": true})).await;
        assert_eq!(uninstalled["data_removed"], true);
        assert!(!data_dir.exists(), "data dir removed with --delete-data");
    } else {
        let reinstalled = client.ok("db.install", json!({"type": "redis"})).await;
        assert!(reinstalled["port"].as_u64().unwrap() > 0);
        assert_eq!(
            fs::read_to_string(data_dir.join("dump.rdb")).unwrap(),
            "REDIS0012restored-data",
            "reinstall reuses the kept data dir"
        );
        let uninstalled =
            client.ok("db.uninstall", json!({"name": "redis", "delete_data": true})).await;
        assert_eq!(uninstalled["data_removed"], true);
        assert!(!data_dir.exists());
    }

    // Valkey compat: swap the shims for a Valkey `--version`
    // line and install again; the source records the fallback.
    let valkey_shims = config.path().join("valkey-shims");
    install_redis_shims(&valkey_shims, "Valkey server v=8.0.2 sha=00000000:0 malloc=libc bits=64");
    let _valkey_guard = RedisEnvGuard::set(&valkey_shims, &data_dir);
    let installed = client.ok("db.install", json!({"type": "redis"})).await;
    assert_eq!(installed["version"], "8.0.2");
    let listed = client.ok("db.list", json!({})).await;
    assert_eq!(listed["databases"][0]["source"], "system-manager-valkey");
    let uninstalled =
        client.ok("db.uninstall", json!({"name": "redis", "delete_data": true})).await;
    assert_eq!(uninstalled["uninstalled"], true);
    assert!(!data_dir.exists());
}

/// The MySQL Linux archive is ~851 MB; downloading and installing
/// it end to end only runs when `HERD_LIVE_DOWNLOAD=1` is set,
/// same pattern as `live_node_install_and_uninstall` in
/// `runtime_install.rs`. It downloads the real 8.0.46 archive
/// from cdn.mysql.com, verifies it with the GPG verifier in
/// `gpg.rs` (commit 2), initializes a real data dir, starts the
/// real server, and uninstalls it again. Run manually, once, in
/// the sandbox: the archive lands in a temp dir, never /tmp.
#[tokio::test]
#[ignore]
async fn live_mysql_install_and_uninstall() {
    if std::env::var("HERD_LIVE_DOWNLOAD").as_deref() != Ok("1") {
        return;
    }
    let config = TempDirGuard::new("herd-db-live-mysql");
    let (mut client, _port) = start_daemon(config.path()).await;
    let installed = client.ok("db.install", json!({"type": "mysql"})).await;
    assert_eq!(installed["name"], "mysql");
    assert_eq!(installed["version"], "8.0.46");
    assert_eq!(installed["status"], "running");
    let created = client.ok("db.create", json!({"name": "mysql", "database": "appdb"})).await;
    assert_eq!(created["created"], true);
    let connection = client.ok("db.connection", json!({"name": "mysql"})).await;
    assert!(connection["url"].as_str().unwrap().starts_with("mysql://root@127.0.0.1:"));
    // Backup/restore round-trip with real data. The backup path
    // has a space in it on purpose: `mysqldump --result-file`
    // and `mysql -e "source ..."` must both handle it.
    let port = installed["port"].as_u64().unwrap();
    let bin_dir = config.path().join("databases/bin/mysql/8.0.46/bin");
    let mysql = |args: &[&str]| {
        let output = std::process::Command::new(bin_dir.join("mysql"))
            .args(["-h", "127.0.0.1", "-P", &port.to_string(), "-u", "root", "--protocol=TCP"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mysql {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    mysql(&[
        "-D",
        "appdb",
        "-e",
        "CREATE TABLE t (v VARCHAR(32)); INSERT INTO t VALUES ('herd-live');",
    ]);
    let backup_dir = config.path().join("my backup");
    fs::create_dir_all(&backup_dir).unwrap();
    let backup_file = backup_dir.join("appdb.sql");
    let backed_up = client
        .ok(
            "db.backup",
            json!({"name": "mysql", "database": "appdb", "file": backup_file.to_string_lossy()}),
        )
        .await;
    assert_eq!(backed_up["backed_up"], true);
    assert!(backup_file.exists(), "backup file was not written");
    let dropped = client.ok("db.drop", json!({"name": "mysql", "database": "appdb"})).await;
    assert_eq!(dropped["dropped"], true);
    let recreated = client.ok("db.create", json!({"name": "mysql", "database": "appdb"})).await;
    assert_eq!(recreated["created"], true);
    let restored = client
        .ok(
            "db.restore",
            json!({"name": "mysql", "database": "appdb", "file": backup_file.to_string_lossy()}),
        )
        .await;
    assert_eq!(restored["restored"], true);
    let rows = mysql(&["-D", "appdb", "-N", "-e", "SELECT v FROM t;"]);
    assert_eq!(rows.trim(), "herd-live", "restored data must round-trip");
    let uninstalled =
        client.ok("db.uninstall", json!({"name": "mysql", "delete_data": true})).await;
    assert_eq!(uninstalled["uninstalled"], true);
}
