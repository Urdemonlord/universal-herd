//! End-to-end tests for managed database services v1
//! (`db.list/install/uninstall/create/drop/connection/backup/restore`)
//! against a real daemon served on a port 0 listener, with the
//! state file pointed at a temp dir. Follows the
//! `runtime_install.rs` pattern: one test function runs the whole
//! flow sequentially.
//!
//! PostgreSQL is faked with shell-script shims (`initdb`,
//! `postgres`, `pg_isready`, `psql`, `pg_dump`) on the test-only
//! `PATH` prepend, the same pattern as the `php` shims in PR-C:
//! `postgres` is a real TCP listener (python3) on the requested
//! port, so the readiness probe and the port-collision retry are
//! real; `psql`/`pg_dump` persist one marker file per database
//! in the data dir (derived from the shim's own path, `$0`), so
//! create/drop/backup/restore and stop/start persistence are
//! real file effects. No test here touches the network: the
//! archive download path is covered by the `db.rs` unit tests
//! (fixture bytes), and the real MySQL archive install is
//! covered by the env-gated live test below. No test here
//! mutates the process environment: the bin dirs are
//! mutex-guarded overrides in `db`, the `PATH` prepend is
//! `TEST_PATH_PREPEND`, and the shims derive their data dir
//! from `$0`.
//!
//! Unix only: the shims are shell scripts.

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

/// Fake PostgreSQL tools on the test-only `PATH` prepend.
/// `postgres` answers `--version` with 17.12 and otherwise
/// listens on the `-c port=N` port (python3); `pg_isready`
/// really connects to that port; `initdb` creates the data dir;
/// `psql`/`pg_dump` persist one marker file per database under
/// the data dir (derived from the shim's own path:
/// `$(dirname "$0")/../databases/data/postgres`).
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
DATA_DIR="$(dirname "$0")/../databases/data/postgres"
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
DATA_DIR="$(dirname "$0")/../databases/data/postgres"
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

/// Holds `TEST_PATH_LOCK` for the whole test body and clears
/// the test-only overrides on drop, so a panic mid-test does
/// not leak the shims into the next test. Replaces the old
/// `EnvGuard`/`RedisEnvGuard`, which restored the process
/// environment with `set_var`: no environment is mutated now —
/// the bin dirs are mutex-guarded overrides in `db`, the `PATH`
/// prepend is `TEST_PATH_PREPEND`, and the shims derive their
/// data dir from `$0`. Both integration tests hold this lock
/// for their whole body, so their fixture setup is serialized.
struct TestOverridesGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl TestOverridesGuard {
    fn new() -> Self {
        Self {
            _lock: herd_daemon::runtimes::TEST_PATH_LOCK
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        }
    }
}

impl Drop for TestOverridesGuard {
    fn drop(&mut self) {
        herd_daemon::runtimes::clear_test_path_prepend();
        herd_daemon::db::clear_test_redis_bin_dir();
        herd_daemon::db::clear_test_postgres_bin_dir();
    }
}

#[tokio::test]
async fn db_v1_full_flow_with_fake_postgres() {
    let config = TempDirGuard::new("herd-db-v1");
    let shim_dir = config.path().join("shims");
    install_postgres_shims(&shim_dir);
    let _overrides = TestOverridesGuard::new();
    // The daemon is this process, so the test-only `PATH`
    // prepend is its `PATH`: point it at the shims, and point
    // system detection at them too (even on a host with a real
    // PostgreSQL 17 installed). The shims derive the data dir
    // from their own path, so no data-dir variable is needed.
    herd_daemon::runtimes::set_test_path_prepend(vec![shim_dir.clone()]);
    herd_daemon::db::set_test_postgres_bin_dir(&shim_dir);
    let data_dir = config.path().join("databases").join("data").join("postgres");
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

    // R6-R4 (sequential end state): once the project is unparked,
    // a wire of it fails and creates nothing. The concurrent
    // version of this race (unlink landing mid-wire) is covered
    // by the dispatch-level test
    // `wire_env_refuses_a_project_unlinked_mid_wire` in lib.rs,
    // which pins the revalidation deterministically with a test
    // hook; the race closure itself is proven by the lock audit
    // in pr39-triage-round6.md.
    assert_eq!(client.ok("projects.unpark", json!({"path": parked})).await["parked"], false);
    let message = client
        .err_message(
            "db.wire_env",
            json!({"path": project, "name": "postgres", "category": "database", "database": "unparkdb"}),
        )
        .await;
    assert!(message.contains("is not known to the daemon"), "{message}");
    assert!(
        !data_dir.join("db-unparkdb").exists(),
        "a wire on an unparked project must not create the database"
    );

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
/// the data dir (derived from the shim's own path:
/// `$(dirname "$0")/../databases/data/redis`). The save is not
/// written by `BGSAVE` — a real server saves in the background,
/// after the call returns — so `BGSAVE` arms a pending save and
/// the first `LASTSAVE` probe after it writes the fake
/// `dump.rdb` (same shape as the `write_fake_redis_cli` unit-test
/// fake in `db.rs`).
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
DATA_DIR="$(dirname "$0")/../databases/data/redis"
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
    P=$(cat "$DATA_DIR/.fake-pending" 2>/dev/null || echo 0)
    if [ "$P" -gt 0 ]; then
      P=$((P - 1))
      echo "$P" > "$DATA_DIR/.fake-pending"
      if [ "$P" -eq 0 ]; then
        N=$(($(cat "$DATA_DIR/.fake-lastsave" 2>/dev/null || echo 0) + 1))
        echo "$N" > "$DATA_DIR/.fake-lastsave"
        printf 'REDIS0012herd-fake-rdb' > "$DATA_DIR/dump.rdb"
      fi
    fi
    if [ -f "$DATA_DIR/.fake-lastsave" ]; then cat "$DATA_DIR/.fake-lastsave"; else echo 0; fi
    ;;
  persistence)
    P=$(cat "$DATA_DIR/.fake-pending" 2>/dev/null || echo 0)
    if [ "$P" -gt 0 ]; then
      P=$((P - 1))
      echo "$P" > "$DATA_DIR/.fake-pending"
      if [ "$P" -eq 0 ]; then
        N=$(($(cat "$DATA_DIR/.fake-lastsave" 2>/dev/null || echo 0) + 1))
        echo "$N" > "$DATA_DIR/.fake-lastsave"
        printf 'REDIS0012herd-fake-rdb' > "$DATA_DIR/dump.rdb"
      fi
    fi
    if [ "$P" -gt 0 ]; then IP=1; else IP=0; fi
    LS=$(cat "$DATA_DIR/.fake-lastsave" 2>/dev/null || echo 0)
    printf '# Persistence\nrdb_bgsave_in_progress:%s\nrdb_last_bgsave_status:ok\nrdb_last_save_time:%s\n' "$IP" "$LS"
    ;;
  BGSAVE)
    echo 1 > "$DATA_DIR/.fake-pending"
    echo "Background saving started"
    ;;
  *) echo "redis-cli: unsupported command in test shim: $CMD" >&2; exit 1;;
esac
"#,
    );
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
    let _overrides = TestOverridesGuard::new();
    // The daemon is this process, so the override is read live
    // at each install, not at daemon start: the Valkey section
    // below can point detection at different shims.
    herd_daemon::db::set_test_redis_bin_dir(&shim_dir);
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

    // R2-R12: AOF on refuses the restore before anything is
    // stopped; the service stays up and the dump is untouched.
    // The backup file from above is a valid restore file (RDB
    // magic), so the refusal must come from the AOF check.
    let conf_text = fs::read_to_string(&conf).unwrap();
    fs::write(&conf, format!("{conf_text}appendonly yes\n")).unwrap();
    let message = client.err_message("db.restore", json!({"name": "redis", "file": dump})).await;
    assert!(message.contains("AOF"), "{message}");
    assert!(message.contains("redis.conf"), "{message}");
    let listed = client.ok("db.list", json!({})).await;
    assert_eq!(
        listed["databases"][0]["status"], "running",
        "an AOF-refused restore leaves the service up"
    );
    assert_eq!(
        fs::read_to_string(data_dir.join("dump.rdb")).unwrap(),
        "REDIS0012herd-fake-rdb",
        "an AOF-refused restore leaves the dump alone"
    );
    fs::write(&conf, conf_text).unwrap();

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
    herd_daemon::db::set_test_redis_bin_dir(&valkey_shims);
    let installed = client.ok("db.install", json!({"type": "redis"})).await;
    assert_eq!(installed["version"], "8.0.2");
    let listed = client.ok("db.list", json!({})).await;
    assert_eq!(listed["databases"][0]["source"], "system-manager-valkey");
    let uninstalled =
        client.ok("db.uninstall", json!({"name": "redis", "delete_data": true})).await;
    assert_eq!(uninstalled["uninstalled"], true);
    assert!(!data_dir.exists());
}

#[tokio::test]
async fn services_stop_refuses_an_unregistered_name() {
    // R5-C2: a stop for a name that is not registered must be
    // refused at classification with "does not exist". The old
    // code classified a ghost name as plain and let
    // `supervisor.stop` report it as "not running", skipping
    // `state.db` entirely — a stop issued in that window could
    // race `db.install` and kill the child during readiness.
    let config = TempDirGuard::new("herd-db-v2-ghost-stop");
    let (mut client, _port) = start_daemon(config.path()).await;
    let message = client.err_message("services.stop", json!({"name": "ghost"})).await;
    assert!(message.contains("does not exist"), "{message}");
    // The same holds for start (classified since R4-R7, kept
    // here as the pair assertion).
    let message = client.err_message("services.start", json!({"name": "ghost"})).await;
    assert!(message.contains("does not exist"), "{message}");
}

#[tokio::test]
async fn db_v2_restore_serialized_with_services_start() {
    // R2-R11: a `services.start` issued while a restore is in
    // flight must not restart Redis mid-restore. The restore
    // holds the database lock for the whole handler and the
    // start takes it first, so the start waits; the restore
    // succeeds and the service ends healthy. The lock-order
    // audit (round-3 triage) is the proof; this test is a smoke —
    // the race window is small, so the start is issued in a loop
    // for the whole restore, and its RED is probabilistic.
    let config = TempDirGuard::new("herd-db-v2-restore-race");
    let shim_dir = config.path().join("shims");
    install_redis_shims(&shim_dir, "Redis server v=8.12.1 sha=00000000:0 malloc=libc bits=64");
    let _overrides = TestOverridesGuard::new();
    herd_daemon::db::set_test_redis_bin_dir(&shim_dir);
    let (mut client, port) = start_daemon(config.path()).await;
    let installed = client.ok("db.install", json!({"type": "redis"})).await;
    assert_eq!(installed["status"], "running");
    // R4-R7: a plain service must not wait behind the restore's
    // database lock. `sleeper` is not a managed database
    // service, so its start takes the classify-first path and
    // never touches `state.db`; it must succeed while the
    // restore is in flight. This is a smoke test for the new
    // branch (the non-waiting itself is proven by the
    // lock-order audit in the round-4 triage, not by timing
    // here), and the sleeper is stopped at the end so no
    // process is left behind.
    let sleeper = client
        .ok("services.create", json!({"name": "sleeper", "command": "sleep", "args": ["300"]}))
        .await;
    assert_eq!(sleeper["name"], "sleeper");
    // Seed a dump with a backup, then restore a different one
    // while hammering `services.start` from a second client.
    let dump = config.path().join("dump.rdb");
    client.ok("db.backup", json!({"name": "redis", "file": dump})).await;
    let restore_file = config.path().join("restore.rdb");
    fs::write(&restore_file, "REDIS0012race-restored").unwrap();
    let restoring = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let restoring_for_start = Arc::clone(&restoring);
    let start_task = tokio::spawn(async move {
        let mut start_client = Client::connect(port).await;
        let mut attempts = 0;
        while restoring_for_start.load(std::sync::atomic::Ordering::Relaxed) && attempts < 500 {
            attempts += 1;
            let response = start_client.call("services.start", json!({"name": "redis"})).await;
            match response.error {
                None => assert_eq!(response.result.unwrap()["status"], "running"),
                Some(error) => assert!(
                    error.message.contains("already running"),
                    "concurrent start must only fail as already running: {error:?}"
                ),
            }
        }
        attempts
    });
    let plain_task = tokio::spawn(async move {
        let mut plain_client = Client::connect(port).await;
        // Give the restore a head start so this start lands
        // while the restore holds the database lock.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let started = plain_client.call("services.start", json!({"name": "sleeper"})).await;
        assert!(started.error.is_none(), "plain service start failed: {started:?}");
        assert_eq!(started.result.unwrap()["status"], "running");
        // R5-R7: the plain stop path holds the classification
        // guard through the supervisor call too; stop the
        // sleeper mid-restore, then start it again so the
        // cleanup stop at the end of the test still has a
        // running service to stop.
        let stopped = plain_client.call("services.stop", json!({"name": "sleeper"})).await;
        assert!(stopped.error.is_none(), "plain service stop failed: {stopped:?}");
        assert_eq!(stopped.result.unwrap()["status"], "stopped");
        let restarted = plain_client.call("services.start", json!({"name": "sleeper"})).await;
        assert!(restarted.error.is_none(), "plain service restart failed: {restarted:?}");
        assert_eq!(restarted.result.unwrap()["status"], "running");
    });
    let restored = client.ok("db.restore", json!({"name": "redis", "file": restore_file})).await;
    restoring.store(false, std::sync::atomic::Ordering::Relaxed);
    let attempts = start_task.await.unwrap();
    assert!(attempts > 0, "the start loop never ran during the restore");
    plain_task.await.unwrap();
    assert_eq!(restored["restored"], true);
    let data_dir = config.path().join("databases").join("data").join("redis");
    assert_eq!(
        fs::read_to_string(data_dir.join("dump.rdb")).unwrap(),
        "REDIS0012race-restored",
        "a concurrent start must not corrupt the restored dump"
    );
    wait_healthy(&mut client, "redis").await;
    let stopped = client.ok("services.stop", json!({"name": "sleeper"})).await;
    assert_eq!(stopped["status"], "stopped");
    let uninstalled =
        client.ok("db.uninstall", json!({"name": "redis", "delete_data": true})).await;
    assert_eq!(uninstalled["uninstalled"], true);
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
