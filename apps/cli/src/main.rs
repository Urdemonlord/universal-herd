use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use herd_protocol::{Request, Response};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

#[derive(Parser)]
#[command(name = "herd", version, about = "Universal Herd developer environment manager")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the background daemon in the foreground.
    Daemon,
    /// Show daemon status.
    Status,
    /// Discover projects under a directory.
    Projects {
        #[command(subcommand)]
        command: ProjectCommand,
    },
    /// Manage services supervised by the daemon.
    Services {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Manage database services: PostgreSQL 17 and MySQL 8.0
    /// (protocol 1.10). One instance per type; start/stop/logs
    /// go through `herd services`.
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// Manage the Mailpit SMTP sink (protocol 1.13): install,
    /// start/stop, list and read captured mail, and wire the
    /// SMTP settings into a Laravel project's `.env`.
    Mail {
        #[command(subcommand)]
        command: MailCommand,
    },
    /// Manage the Meilisearch search service (protocol 1.19):
    /// install, start/stop, and wire the Scout settings into
    /// a Laravel project's `.env`.
    Search {
        #[command(subcommand)]
        command: SearchCommand,
    },
    /// Manage the MinIO-compatible object storage service
    /// (protocol 1.19): install, start/stop, and wire the
    /// S3 disk settings into a Laravel project's `.env`.
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
    /// Manage the MongoDB service (protocol 1.22):
    /// install, start/stop, and wire `MONGODB_URI` into a
    /// Laravel project's `.env`.
    Mongo {
        #[command(subcommand)]
        command: MongoCommand,
    },
    /// Manage Laravel Reverb for one project (protocol
    /// 1.21): start/stop the websocket server on loopback
    /// and wire the host, port, and scheme into the
    /// project's `.env`. Herd never installs the package.
    Reverb {
        #[command(subcommand)]
        command: ReverbCommand,
    },
    /// Share a local site on the public internet (protocol
    /// 1.16): `herd share <site>` starts a Cloudflare Quick
    /// Tunnel, `--provider expose` an Expose tunnel (set the
    /// token first with `herd share token <TOKEN>`), `herd
    /// share stop <site>` stops it, `herd share list` lists
    /// running shares. With no site, the site of the current
    /// directory is used.
    Share {
        /// Site to share (a known domain, e.g. `myapp.test`).
        /// Defaults to the site of the current directory.
        site: Option<String>,
        #[command(subcommand)]
        command: Option<ShareCommand>,
        /// Tunnel provider: `cloudflared` (default, no account)
        /// or `expose` (needs a stored token).
        #[arg(long)]
        provider: Option<String>,
        /// Expose server key, e.g. `free` or a Pro region
        /// (expose only; refused for cloudflared).
        #[arg(long)]
        server: Option<String>,
        /// Expose subdomain (expose only; a fixed subdomain
        /// needs Expose Pro).
        #[arg(long)]
        subdomain: Option<String>,
        /// Expose basic auth `user:pass` (expose only).
        #[arg(long = "basic-auth")]
        basic_auth: Option<String>,
        /// Email addresses or wildcard domains allowed to access
        /// the tunnel (repeatable, or comma-separated).
        #[arg(long = "allowed-mail")]
        allowed_mail: Vec<String>,
    },
    /// Print the public URL of a running share.
    FetchShareUrl {
        /// Site being shared.
        site: String,
    },
    /// View captured `dump()`/`dd()` output (protocol 1.15):
    /// `herd dumps capture <site> on|off` toggles capture for a
    /// site, `herd dumps list` shows the captured dumps, `herd
    /// dumps clear` empties the ring, `herd dumps status` shows
    /// whether the dump server is running.
    Dumps {
        #[command(subcommand)]
        command: DumpsCommand,
    },
    /// Detect runtimes installed on this machine and install new ones.
    Runtimes {
        #[command(subcommand)]
        command: RuntimeCommand,
    },
    /// Manage local domains and their HTTPS certificates.
    Domains {
        #[command(subcommand)]
        command: DomainCommand,
    },
    /// Serve known domains over HTTP on port 80 and HTTPS on port
    /// 443 (protocol 1.3; TLS termination added in 1.6).
    Proxy {
        #[command(subcommand)]
        command: ProxyCommand,
    },
    /// Install or remove the Herd local CA in the system trust
    /// store, so browsers accept https://name.test without a
    /// warning (protocol 1.6).
    Trust {
        #[command(subcommand)]
        command: TrustCommand,
    },
    /// Serve known domains over DNS on port 53 (protocol 1.4).
    Dns {
        #[command(subcommand)]
        command: DnsCommand,
    },
    /// Check the DNS, proxy, and CA layers and report each one.
    Doctor,
    /// Run the PHP binary this project resolves to (pin, then
    /// global default, then system), passing all arguments
    /// through verbatim: `herd php artisan migrate`.
    #[command(disable_help_flag = true)]
    Php {
        /// Arguments passed verbatim to the resolved php binary;
        /// values starting with `-` are accepted, not parsed as
        /// flags.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run Composer with the PHP binary this project resolves to:
    /// `herd composer install`. The phar is provisioned by
    /// `herd runtimes install php`.
    #[command(disable_help_flag = true)]
    Composer {
        /// Arguments passed verbatim to Composer; values starting
        /// with `-` are accepted, not parsed as flags.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ProjectCommand {
    /// Scan a directory for common project manifests.
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = 3)]
        depth: usize,
    },
    /// Park a directory: every project directly inside it is served as `<name>.test`.
    Park { path: PathBuf },
    /// Stop serving a parked directory.
    Unpark { path: PathBuf },
    /// Link a project directory to a local domain.
    Link { path: PathBuf, domain: String },
    /// Remove the domain link of a project directory.
    Unlink { path: PathBuf },
    /// List projects from parked paths and links, with domain and source.
    List {
        #[arg(long, default_value_t = 3)]
        depth: usize,
    },
    /// Pin a project to one installed runtime version.
    SetRuntime {
        path: PathBuf,
        runtime: String,
        #[arg(long)]
        version: Option<String>,
    },
    /// Remove a project's runtime pin.
    ClearRuntime { path: PathBuf },
    /// Serve a project with `php -S` on its `.test` domain, using
    /// the PHP binary the project resolves to (pin, then global
    /// default, then system).
    Serve { path: PathBuf },
    /// Stop serving a project started with `projects serve` and
    /// remove its synthesized service.
    Unserve { path: PathBuf },
}

#[derive(Subcommand)]
enum DbCommand {
    /// List installed database services with their status.
    List,
    /// Install a database service: `herd db install postgres`.
    /// The version is pinned in v1 (PostgreSQL 17.12, MySQL
    /// 8.0.46); passing anything else is an error. Redis has no
    /// pinned version (the detected system version is recorded)
    /// and refuses `--version`; on Windows `redis` is refused
    /// outright (no official Windows build).
    Install {
        /// Database type: `postgres`, `mysql`, or `redis`.
        db_type: String,
        /// Version to install; defaults to the pinned version.
        #[arg(long)]
        version: Option<String>,
        /// Start this service automatically when the daemon boots.
        /// Default off.
        #[arg(long)]
        autostart: bool,
    },
    /// Uninstall a database service. The data directory is kept
    /// unless `--delete-data` is given.
    Uninstall {
        /// Service name: `postgres`, `mysql`, or `redis`.
        name: String,
        /// Also remove the data directory.
        #[arg(long)]
        delete_data: bool,
    },
    /// Create a database in an installed service. Redis has no
    /// named databases, so this is refused for `redis`.
    Create {
        /// Service name: `postgres` or `mysql`.
        name: String,
        /// Database name (a SQL identifier, at most 63 characters).
        database: String,
    },
    /// Drop a database. System databases are refused. Redis has
    /// no named databases, so this is refused for `redis`.
    Drop {
        /// Service name: `postgres` or `mysql`.
        name: String,
        /// Database name.
        database: String,
    },
    /// Show the connection URL and environment for a service,
    /// optionally for one database.
    Connection {
        /// Service name: `postgres`, `mysql`, or `redis`.
        name: String,
        /// Database name; defaults to `postgres` for PostgreSQL.
        /// Ignored for Redis (numbered databases, not named ones).
        database: Option<String>,
    },
    /// Dump one database to a file. The target must not exist yet.
    /// For Redis the whole instance is backed up (`dump.rdb`
    /// after `BGSAVE`); omit the database.
    Backup {
        /// Service name: `postgres`, `mysql`, or `redis`.
        name: String,
        /// Database name. Omit for Redis.
        #[arg(long)]
        database: Option<String>,
        /// Output file (resolved to an absolute path).
        file: PathBuf,
    },
    /// Restore one database from a dump file. The database must
    /// already exist (`herd db create` first). For Redis the
    /// whole instance is restored (stop, replace `dump.rdb`,
    /// start); omit the database.
    Restore {
        /// Service name: `postgres`, `mysql`, or `redis`.
        name: String,
        /// Database name. Omit for Redis.
        #[arg(long)]
        database: Option<String>,
        /// Dump file to replay.
        file: PathBuf,
    },
    /// Write a service's connection settings into a Laravel
    /// project's `.env`: `herd db wire-env <path> postgres
    /// --category database [--database myapp]`,
    /// `herd db wire-env <path> redis --category cache`.
    /// Only the category's keys are touched; a backup is taken
    /// before the first change. No auto-install, no auto-start.
    /// Manage the DB admin UI (Adminer, protocol 1.20):
    /// `herd db admin install|start|stop|status|config`.
    /// Login user `herd_admin` with a generated password;
    /// root stays empty for wired projects.
    Admin {
        #[command(subcommand)]
        command: DbAdminCommand,
    },
    WireEnv {
        /// Project path (must be known to the daemon and look
        /// like Laravel).
        path: PathBuf,
        /// Service name: `postgres`, `mysql`, or `redis`.
        name: String,
        /// Category: `database`, `queue`, `cache`, or `session`.
        #[arg(long)]
        category: String,
        /// Database name (database category only); auto-created
        /// when the service runs.
        #[arg(long)]
        database: Option<String>,
    },
}

#[derive(Subcommand)]
enum DbAdminCommand {
    /// Install Adminer (download the pinned file, verified
    /// against the SHA-256 pinned in the daemon source) and
    /// create the `herd_admin` login user in running
    /// MySQL and PostgreSQL services.
    Install,
    /// Uninstall Adminer. The generated password is kept
    /// unless `--delete-data` is given.
    Uninstall {
        /// Also remove the stored password.
        #[arg(long)]
        delete_data: bool,
    },
    /// Start Adminer on 127.0.0.1:8081 and ensure the
    /// `herd_admin` user in running databases.
    Start,
    /// Stop Adminer.
    Stop,
    /// Show whether Adminer is installed and running, and
    /// which databases have the login user ready.
    Status,
    /// Show the login URL, user, and generated password.
    /// This prints the password.
    Config,
}

#[derive(Subcommand)]
enum MailCommand {
    /// Install Mailpit (download the pinned release, verified
    /// against the SHA-256 pinned in the daemon source, or use
    /// the system binary when one is already installed).
    Install,
    /// Uninstall Mailpit. The stored mail is kept unless
    /// `--delete-data` is given.
    Uninstall {
        /// Also remove the stored mail database.
        #[arg(long)]
        delete_data: bool,
    },
    /// Start the Mailpit service (SMTP 2525, web UI 8025).
    Start,
    /// Stop the Mailpit service.
    Stop,
    /// Show whether Mailpit is installed and running, on which
    /// ports, and how many messages it holds.
    Status,
    /// List captured messages, newest first. `--query` is passed
    /// to Mailpit search (plain text, or `tag:<name>` to filter
    /// by the SMTP username tag).
    List {
        /// Maximum messages to return.
        #[arg(long)]
        limit: Option<u32>,
        /// Search text, passed to Mailpit search.
        #[arg(long)]
        query: Option<String>,
    },
    /// Show one captured message, with headers, body, and
    /// attachment names.
    Get {
        /// Message id, as shown by `herd mail list`.
        id: String,
    },
    /// Delete one captured message.
    Delete {
        /// Message id, as shown by `herd mail list`.
        id: String,
    },
    /// Delete all captured messages.
    DeleteAll,
    /// Show the SMTP host and ports plus the `.env` values a
    /// Laravel app needs to send mail into Mailpit.
    Config,
    /// Write the Mailpit SMTP settings into a Laravel project's
    /// `.env`: `herd mail wire-env <path> [--username NAME]`.
    /// Only the mail keys are touched; a backup is taken before
    /// the first change. The username defaults to the project's
    /// `APP_NAME`.
    WireEnv {
        /// Project path (must be known to the daemon and look
        /// like Laravel).
        path: PathBuf,
        /// SMTP username (the Mailpit inbox tag); defaults to the
        /// project's `APP_NAME`.
        #[arg(long)]
        username: Option<String>,
    },
}

#[derive(Subcommand)]
enum SearchCommand {
    /// Install Meilisearch (download the pinned release,
    /// verified against the SHA-256 pinned in the daemon
    /// source, or use the system binary when present).
    Install,
    /// Uninstall Meilisearch. Indexes and the master key are
    /// kept unless `--delete-data` is given.
    Uninstall {
        /// Also remove the stored indexes and master key.
        #[arg(long)]
        delete_data: bool,
    },
    /// Start the Meilisearch service (127.0.0.1:7700).
    Start,
    /// Stop the Meilisearch service.
    Stop,
    /// Show whether Meilisearch is installed and running.
    Status,
    /// Show the host plus the `.env` values Scout needs.
    /// This prints the master key.
    Config,
    /// Write the Scout settings into a Laravel project's
    /// `.env`: `herd search wire-env <path>`. Only the
    /// Meilisearch keys are touched; a backup is taken
    /// before the first change.
    WireEnv {
        /// Project path (must be known to the daemon and
        /// look like Laravel).
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum StorageCommand {
    /// Install MinIO-compatible storage (Silo fork of the
    /// open-source MinIO server; download the pinned
    /// release, verified against the SHA-256 pinned in the
    /// daemon source, or use a system silo/minio binary).
    Install,
    /// Uninstall storage. Objects and root credentials are
    /// kept unless `--delete-data` is given.
    Uninstall {
        /// Also remove the stored objects and credentials.
        #[arg(long)]
        delete_data: bool,
    },
    /// Start the storage service (API 9000, console 9001).
    Start,
    /// Stop the storage service.
    Stop,
    /// Show whether storage is installed and running.
    Status,
    /// Show the endpoint plus the `.env` values the Laravel
    /// S3 disk needs. This prints the root credentials.
    Config,
    /// Write the S3 disk settings into a Laravel project's
    /// `.env`: `herd storage wire-env <path>`. Only the AWS
    /// keys are touched; a backup is taken before the
    /// first change.
    WireEnv {
        /// Project path (must be known to the daemon and
        /// look like Laravel).
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum MongoCommand {
    /// Install MongoDB Community (download the pinned
    /// 8.3.18 archive from fastdl.mongodb.org, verified
    /// against the SHA-256 pinned in the daemon source, or
    /// use the system mongod when present). The download
    /// is about 92 MB on Linux and macOS, about 925 MB on
    /// Windows. MongoDB Community is SSPL licensed, not
    /// OSI open source; it runs locally on loopback.
    Install,
    /// Uninstall MongoDB. Data is kept unless
    /// `--delete-data` is given.
    Uninstall {
        /// Also remove the stored data.
        #[arg(long)]
        delete_data: bool,
    },
    /// Start the MongoDB service (127.0.0.1:27017, no
    /// auth, loopback only).
    Start,
    /// Stop the MongoDB service.
    Stop,
    /// Show whether MongoDB is installed and running.
    Status,
    /// Show the URI plus the `.env` value Laravel needs.
    /// No secret: the service runs without auth.
    Config,
    /// Write `MONGODB_URI` into a Laravel project's
    /// `.env`: `herd mongo wire-env <path>`. Only that key
    /// is touched; `DB_CONNECTION` stays your choice and
    /// a backup is taken before the first change. The
    /// project still needs the laravel/mongodb package.
    WireEnv {
        /// Project path (must be known to the daemon and
        /// look like Laravel).
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum ReverbCommand {
    /// Show whether Reverb is detected and running for a
    /// project, and on which port.
    Status {
        /// Project path (must be known to the daemon).
        path: PathBuf,
    },
    /// Start Reverb for a project: `php artisan
    /// reverb:start` on 127.0.0.1, port 8080 or the next
    /// free port.
    Start {
        /// Project path (must be known to the daemon, look
        /// like Laravel, and carry laravel/reverb).
        path: PathBuf,
    },
    /// Stop Reverb for a project. The stored port is kept.
    Stop {
        /// Project path (must be known to the daemon).
        path: PathBuf,
    },
    /// Write REVERB_HOST, REVERB_PORT, and REVERB_SCHEME
    /// into a Laravel project's `.env`: `herd reverb
    /// wire-env <path>`. Credentials are never touched; a
    /// backup is taken before the first change.
    WireEnv {
        /// Project path (must be known to the daemon and
        /// look like Laravel).
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum DumpsCommand {
    /// Toggle dump capture for a site. Capture re-serves the
    /// site with the dump bootstrap prepended (`on`) or plain
    /// (`off`).
    Capture {
        /// Site to capture (a known domain, e.g. `myapp.test`).
        site: String,
        /// `on` or `off`.
        state: CaptureState,
    },
    /// List captured dumps, newest first.
    List {
        /// Only entries from this site.
        #[arg(long)]
        site: Option<String>,
        /// Only entries of this type.
        #[arg(long = "type", value_enum)]
        kind: Option<DumpKind>,
        /// Only entries whose text, file, or site contains this.
        #[arg(long)]
        search: Option<String>,
        /// Keep entries when the next request dumps, instead of
        /// clearing them (the "Keep entries" toggle).
        #[arg(long, conflicts_with = "no_keep")]
        keep: bool,
        /// Clear entries when the next request dumps (the
        /// default; use after `--keep` to turn it off again).
        #[arg(long = "no-keep")]
        no_keep: bool,
    },
    /// Clear captured dumps.
    Clear {
        /// Only entries from this site (all sites when omitted).
        #[arg(long)]
        site: Option<String>,
    },
    /// Show whether the dump server is running and which sites
    /// are capturing.
    Status,
}

/// `on` or `off` for `herd dumps capture`.
#[derive(Clone, Copy, ValueEnum)]
enum CaptureState {
    On,
    Off,
}

/// The `type` filter for `herd dumps list`. `dd` matches
/// nothing in v0.4.0: the wire carries no dd marker (`dd()` is
/// `dump()` plus `exit(1)`), so every entry has kind `dump`.
#[derive(Clone, Copy, ValueEnum)]
enum DumpKind {
    Dump,
    Dd,
}

#[derive(Subcommand)]
enum ShareCommand {
    /// Stop sharing a site.
    Stop {
        /// Site being shared.
        site: String,
    },
    /// List running shares.
    List,
    /// Show both providers: installed, version, token stored.
    Status,
    /// Store the Expose auth token from expose.dev, or clear
    /// it with `--clear`. The token is stored mode 0600 in
    /// the config dir and never printed back.
    Token {
        /// The token to store.
        token: Option<String>,
        /// Remove the stored token instead.
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Subcommand)]
enum RuntimeCommand {
    /// List runtimes detected on this machine.
    List,
    /// Install a runtime version: Rust (via rustup), Node (official
    /// archive from nodejs.org), or PHP (official Windows zip, or
    /// Homebrew/apt/dnf on macOS/Linux). The version is positional
    /// (`herd runtimes install php 8.3`); `--version` still works.
    Install {
        runtime: String,
        /// Version to install: a Node major ("22") or full version
        /// ("22.23.5"), a PHP minor ("8.3") or full version
        /// ("8.3.37"), a Rust toolchain ("stable", "1.85.0").
        /// Defaults: Node 22, PHP 8.4, Rust stable.
        version: Option<String>,
        #[arg(long = "version", value_name = "VERSION")]
        version_flag: Option<String>,
    },
    /// Uninstall a runtime version the daemon installed. Refuses
    /// versions a project pins, the global default, and versions
    /// installed through the OS package manager (those stay the
    /// manager's to remove).
    Uninstall {
        runtime: String,
        /// Full version ("22.23.5", "8.3.37"); a minor/major
        /// ("8.3", "22") works when it names exactly one install.
        version: String,
    },
    /// Set the global default version of a runtime (`herd runtimes
    /// use php 8.4`). No version clears the default; projects
    /// without a pin then fall back to the system version.
    Use {
        runtime: String,
        /// Version to make the default: full ("22.23.5",
        /// "8.3.37") or a major/minor ("22", "8.3") naming
        /// exactly one installed version.
        version: Option<String>,
    },
    /// Resolve the binary a project would use (`herd runtimes
    /// which <path> node`): project pin, then the global
    /// default, then the system version.
    Which { path: PathBuf, runtime: String },
}

#[derive(Subcommand)]
enum DomainCommand {
    /// List known domains with their certificate status.
    List,
    /// Create a local CA (once) and a certificate for a known domain.
    Secure { domain: String },
    /// Delete a domain's certificate.
    Unsecure { domain: String },
}

#[derive(Subcommand)]
enum ProxyCommand {
    /// Start the HTTP proxy on 127.0.0.1 (default port 80) and the
    /// TLS proxy on 127.0.0.1 (default port 443).
    Start {
        /// Listen port. Defaults to 80; a different port is only a
        /// test/dev escape hatch, since browsers reach `.test`
        /// domains on port 80.
        #[arg(long)]
        port: Option<u16>,
        /// TLS listen port. Defaults to 443; a different port is
        /// only a test/dev escape hatch, since browsers reach
        /// `https://name.test` on port 443.
        #[arg(long, conflicts_with = "no_tls")]
        tls_port: Option<u16>,
        /// Do not start the TLS listener; serve HTTP only.
        #[arg(long)]
        no_tls: bool,
    },
    /// Stop the running HTTP proxy.
    Stop,
    /// Show whether the HTTP proxy is running and on which port.
    Status,
    /// List the routes computed from links, services, and docroots.
    Routes,
}

#[derive(Subcommand)]
enum TrustCommand {
    /// Install the Herd local CA into the system trust store, so
    /// browsers accept https://name.test without a warning. Asks
    /// for confirmation first; --yes skips the prompt. This only
    /// sends an RPC to the running daemon: it is the daemon that
    /// needs privilege (root/sudo, or an elevated shell on
    /// Windows), and running this command with sudo does not
    /// elevate it. If the daemon lacks privilege it fails with
    /// the exact privileged command to run instead.
    Install {
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Remove the Herd local CA from the system trust store. Asks
    /// for confirmation first; --yes skips the prompt.
    Uninstall {
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum DnsCommand {
    /// Start the DNS server on 127.0.0.1 (default port 53).
    /// Answers known `.test` names with 127.0.0.1 and forwards
    /// everything else to the system resolver.
    Start {
        /// Listen port. Defaults to 53; a different port is only a
        /// test/dev escape hatch, since resolvers query port 53.
        #[arg(long)]
        port: Option<u16>,
        /// Upstream resolver IP for non-`.test` queries. Defaults
        /// to the first nameserver in /etc/resolv.conf.
        #[arg(long)]
        upstream: Option<String>,
        /// Upstream resolver port. Defaults to 53; a different port
        /// is only a test escape hatch for a fake upstream.
        #[arg(long)]
        upstream_port: Option<u16>,
    },
    /// Stop the running DNS server.
    Stop,
    /// Show whether the DNS server is running, on which port, and
    /// how many known domains it answers.
    Status,
    /// Register the OS resolver so `*.test` reaches this daemon.
    /// Needs privilege (root/sudo on Linux and macOS, elevated
    /// PowerShell on Windows); as a normal user it fails with the
    /// exact privileged command to run instead.
    Install,
    /// Remove the OS resolver registration.
    Uninstall,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// List registered services with status and health.
    List,
    /// Register a service. Known names (postgres, mysql, redis, mailpit)
    /// fill in the default binary and port when --command is omitted.
    Create {
        name: String,
        #[arg(long)]
        command: Option<String>,
        /// Args are passed through verbatim; values starting with `-`
        /// (e.g. `-m`, `--port`) are accepted, not parsed as flags.
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        workdir: Option<PathBuf>,
    },
    /// Start a registered service.
    Start { name: String },
    /// Stop a running service.
    Stop { name: String },
    /// Remove a registered (stopped) service.
    Remove { name: String },
    /// Show the last log lines of a service.
    Logs {
        name: String,
        #[arg(long, default_value_t = 100)]
        lines: usize,
        /// Keep printing new lines as they arrive (Ctrl-C stops).
        #[arg(long)]
        follow: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Daemon => herd_daemon::run().await,
        Command::Status => {
            let response = call("system.status", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            Ok(())
        }
        Command::Projects { command: ProjectCommand::Scan { path, depth } } => {
            let absolute = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot access {}", path.display()))?;
            let response =
                call("projects.scan", json!({"path": absolute, "max_depth": depth})).await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            Ok(())
        }
        Command::Projects { command: ProjectCommand::Park { path } } => {
            let absolute = canonical_dir(&path)?;
            print_call("projects.park", json!({"path": absolute})).await
        }
        Command::Projects { command: ProjectCommand::Unpark { path } } => {
            // Unpark must also work after the directory was deleted, so
            // resolve the stored path without requiring it to exist.
            let absolute = herd_daemon::stored_dir(&path);
            print_call("projects.unpark", json!({"path": absolute})).await
        }
        Command::Projects { command: ProjectCommand::Link { path, domain } } => {
            let absolute = canonical_dir(&path)?;
            print_call("projects.link", json!({"path": absolute, "domain": domain})).await
        }
        Command::Projects { command: ProjectCommand::Unlink { path } } => {
            let absolute = herd_daemon::stored_dir(&path);
            print_call("projects.unlink", json!({"path": absolute})).await
        }
        Command::Projects { command: ProjectCommand::List { depth } } => {
            print_call("projects.list", json!({"max_depth": depth})).await
        }
        Command::Projects { command: ProjectCommand::SetRuntime { path, runtime, version } } => {
            let absolute = canonical_dir(&path)?;
            let mut params = json!({"path": absolute, "runtime": runtime});
            if let Some(version) = version {
                params["version"] = json!(version);
            }
            print_call("projects.set_runtime", params).await
        }
        Command::Projects { command: ProjectCommand::ClearRuntime { path } } => {
            // Clearing must also work after the directory was deleted,
            // so resolve the stored path without requiring it to exist.
            let absolute = herd_daemon::stored_dir(&path);
            print_call("projects.clear_runtime", json!({"path": absolute})).await
        }
        Command::Projects { command: ProjectCommand::Serve { path } } => {
            let absolute = canonical_dir(&path)?;
            print_call("projects.serve", json!({"path": absolute})).await
        }
        Command::Projects { command: ProjectCommand::Unserve { path } } => {
            // Unserve must also work after the directory was deleted,
            // so resolve the stored path without requiring it to exist.
            let absolute = herd_daemon::stored_dir(&path);
            print_call("projects.unserve", json!({"path": absolute})).await
        }
        Command::Db { command: DbCommand::List } => print_call("db.list", json!({})).await,
        Command::Db { command: DbCommand::Install { db_type, version, autostart } } => {
            let mut params = json!({"type": db_type, "autostart": autostart});
            if let Some(version) = version {
                params["version"] = json!(version);
            }
            print_call("db.install", params).await
        }
        Command::Db { command: DbCommand::Uninstall { name, delete_data } } => {
            print_call("db.uninstall", json!({"name": name, "delete_data": delete_data})).await
        }
        Command::Db { command: DbCommand::Create { name, database } } => {
            print_call("db.create", json!({"name": name, "database": database})).await
        }
        Command::Db { command: DbCommand::Drop { name, database } } => {
            print_call("db.drop", json!({"name": name, "database": database})).await
        }
        Command::Db { command: DbCommand::Connection { name, database } } => {
            let mut params = json!({"name": name});
            if let Some(database) = database {
                params["database"] = json!(database);
            }
            print_call("db.connection", params).await
        }
        Command::Db { command: DbCommand::Backup { name, database, file } } => {
            let absolute = std::path::absolute(&file)
                .with_context(|| format!("cannot resolve {}", file.display()))?;
            let mut params = json!({"name": name, "file": absolute});
            if let Some(database) = database {
                params["database"] = json!(database);
            }
            print_call("db.backup", params).await
        }
        Command::Db { command: DbCommand::Restore { name, database, file } } => {
            let absolute = std::fs::canonicalize(&file)
                .with_context(|| format!("cannot access {}", file.display()))?;
            let mut params = json!({"name": name, "file": absolute});
            if let Some(database) = database {
                params["database"] = json!(database);
            }
            print_call("db.restore", params).await
        }
        Command::Db { command: DbCommand::WireEnv { path, name, category, database } } => {
            let absolute = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot access {}", path.display()))?;
            let mut params = json!({"path": absolute, "name": name, "category": category});
            if let Some(database) = database {
                params["database"] = json!(database);
            }
            print_call("db.wire_env", params).await
        }
        Command::Db { command: DbCommand::Admin { command } } => match command {
            DbAdminCommand::Install => print_call("db.admin_install", json!({})).await,
            DbAdminCommand::Uninstall { delete_data } => {
                print_call("db.admin_uninstall", json!({"delete_data": delete_data})).await
            }
            DbAdminCommand::Start => print_call("db.admin_start", json!({})).await,
            DbAdminCommand::Stop => print_call("db.admin_stop", json!({})).await,
            DbAdminCommand::Status => print_call("db.admin_status", json!({})).await,
            DbAdminCommand::Config => print_call("db.admin_config", json!({})).await,
        },
        Command::Mail { command: MailCommand::Install } => {
            print_call("mail.install", json!({})).await
        }
        Command::Mail { command: MailCommand::Uninstall { delete_data } } => {
            print_call("mail.uninstall", json!({"delete_data": delete_data})).await
        }
        Command::Mail { command: MailCommand::Start } => print_call("mail.start", json!({})).await,
        Command::Mail { command: MailCommand::Stop } => print_call("mail.stop", json!({})).await,
        Command::Mail { command: MailCommand::Status } => {
            print_call("mail.status", json!({})).await
        }
        Command::Mail { command: MailCommand::List { limit, query } } => {
            let mut params = json!({});
            if let Some(limit) = limit {
                params["limit"] = json!(limit);
            }
            if let Some(query) = query {
                params["query"] = json!(query);
            }
            print_call("mail.list", params).await
        }
        Command::Mail { command: MailCommand::Get { id } } => {
            print_call("mail.get", json!({"id": id})).await
        }
        Command::Mail { command: MailCommand::Delete { id } } => {
            print_call("mail.delete", json!({"id": id})).await
        }
        Command::Mail { command: MailCommand::DeleteAll } => {
            print_call("mail.delete_all", json!({})).await
        }
        Command::Mail { command: MailCommand::Config } => {
            print_call("mail.config", json!({})).await
        }
        Command::Mail { command: MailCommand::WireEnv { path, username } } => {
            let absolute = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot access {}", path.display()))?;
            let mut params = json!({"path": absolute});
            if let Some(username) = username {
                params["username"] = json!(username);
            }
            print_call("mail.wire_env", params).await
        }
        Command::Search { command: SearchCommand::Install } => {
            print_call("search.install", json!({})).await
        }
        Command::Search { command: SearchCommand::Uninstall { delete_data } } => {
            print_call("search.uninstall", json!({"delete_data": delete_data})).await
        }
        Command::Search { command: SearchCommand::Start } => {
            print_call("search.start", json!({})).await
        }
        Command::Search { command: SearchCommand::Stop } => {
            print_call("search.stop", json!({})).await
        }
        Command::Search { command: SearchCommand::Status } => {
            print_call("search.status", json!({})).await
        }
        Command::Search { command: SearchCommand::Config } => {
            print_call("search.config", json!({})).await
        }
        Command::Search { command: SearchCommand::WireEnv { path } } => {
            let absolute = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot access {}", path.display()))?;
            print_call("search.wire_env", json!({"path": absolute})).await
        }
        Command::Storage { command: StorageCommand::Install } => {
            print_call("storage.install", json!({})).await
        }
        Command::Storage { command: StorageCommand::Uninstall { delete_data } } => {
            print_call("storage.uninstall", json!({"delete_data": delete_data})).await
        }
        Command::Storage { command: StorageCommand::Start } => {
            print_call("storage.start", json!({})).await
        }
        Command::Storage { command: StorageCommand::Stop } => {
            print_call("storage.stop", json!({})).await
        }
        Command::Storage { command: StorageCommand::Status } => {
            print_call("storage.status", json!({})).await
        }
        Command::Storage { command: StorageCommand::Config } => {
            print_call("storage.config", json!({})).await
        }
        Command::Storage { command: StorageCommand::WireEnv { path } } => {
            let absolute = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot access {}", path.display()))?;
            print_call("storage.wire_env", json!({"path": absolute})).await
        }
        Command::Mongo { command: MongoCommand::Install } => {
            print_call("mongo.install", json!({})).await
        }
        Command::Mongo { command: MongoCommand::Uninstall { delete_data } } => {
            print_call("mongo.uninstall", json!({"delete_data": delete_data})).await
        }
        Command::Mongo { command: MongoCommand::Start } => {
            print_call("mongo.start", json!({})).await
        }
        Command::Mongo { command: MongoCommand::Stop } => print_call("mongo.stop", json!({})).await,
        Command::Mongo { command: MongoCommand::Status } => {
            print_call("mongo.status", json!({})).await
        }
        Command::Mongo { command: MongoCommand::Config } => {
            print_call("mongo.config", json!({})).await
        }
        Command::Mongo { command: MongoCommand::WireEnv { path } } => {
            let absolute = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot access {}", path.display()))?;
            print_call("mongo.wire_env", json!({"path": absolute})).await
        }
        Command::Reverb { command } => {
            let (method, path) = match command {
                ReverbCommand::Status { path } => ("reverb.status", path),
                ReverbCommand::Start { path } => ("reverb.start", path),
                ReverbCommand::Stop { path } => ("reverb.stop", path),
                ReverbCommand::WireEnv { path } => ("reverb.wire_env", path),
            };
            let absolute = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot access {}", path.display()))?;
            print_call(method, json!({"path": absolute})).await
        }
        Command::Share { site, command, provider, server, subdomain, basic_auth, allowed_mail } => {
            match command {
                Some(ShareCommand::Stop { site }) => {
                    print_call("share.stop", json!({"site": site})).await
                }
                Some(ShareCommand::List) => print_call("share.list", json!({})).await,
                Some(ShareCommand::Status) => print_call("share.status", json!({})).await,
                Some(ShareCommand::Token { token, clear }) => {
                    if clear {
                        print_call("share.set_token", json!({"token": ""})).await
                    } else if let Some(token) = token {
                        print_call("share.set_token", json!({"token": token})).await
                    } else {
                        anyhow::bail!(
                            "pass a token (`herd share token <TOKEN>`) or --clear to remove it"
                        )
                    }
                }
                None => {
                    let site = match site {
                        Some(site) => site,
                        None => resolve_share_site().await?,
                    };
                    let mut params = json!({"site": site});
                    if let Some(provider) = provider {
                        params["provider"] = json!(provider);
                    }
                    if let Some(server) = server {
                        params["server"] = json!(server);
                    }
                    if let Some(subdomain) = subdomain {
                        params["subdomain"] = json!(subdomain);
                    }
                    if let Some(basic_auth) = basic_auth {
                        params["basic_auth"] = json!(basic_auth);
                    }
                    if !allowed_mail.is_empty() {
                        params["allowed_mail"] = json!(allowed_mail);
                    }
                    print_call("share.start", params).await
                }
            }
        }
        Command::FetchShareUrl { site } => print_call("share.url", json!({"site": site})).await,
        Command::Dumps { command } => match command {
            DumpsCommand::Capture { site, state } => {
                let on = matches!(state, CaptureState::On);
                print_call("dumps.capture", json!({"site": site, "on": on})).await
            }
            DumpsCommand::List { site, kind, search, keep, no_keep } => {
                let mut params = json!({});
                if let Some(site) = site {
                    params["site"] = json!(site);
                }
                if let Some(kind) = kind {
                    let kind = match kind {
                        DumpKind::Dump => "dump",
                        DumpKind::Dd => "dd",
                    };
                    params["type"] = json!(kind);
                }
                if let Some(search) = search {
                    params["search"] = json!(search);
                }
                if keep {
                    params["keep"] = json!(true);
                } else if no_keep {
                    params["keep"] = json!(false);
                }
                print_call("dumps.list", params).await
            }
            DumpsCommand::Clear { site } => {
                let mut params = json!({});
                if let Some(site) = site {
                    params["site"] = json!(site);
                }
                print_call("dumps.clear", params).await
            }
            DumpsCommand::Status => print_call("dumps.status", json!({})).await,
        },
        Command::Runtimes { command: RuntimeCommand::List } => {
            print_call("runtimes.list", json!({})).await
        }
        Command::Runtimes {
            command: RuntimeCommand::Install { runtime, version, version_flag },
        } => {
            // `--version 8.3` and a bare `8.3` mean the same thing;
            // giving both with different values is a caller error,
            // not a coin toss.
            let version = match (version, version_flag) {
                (Some(positional), Some(flag)) if positional != flag => {
                    eprintln!(
                        "error: two different versions given: {positional:?} and --version {flag:?}"
                    );
                    std::process::exit(2);
                }
                (Some(positional), _) => Some(positional),
                (None, flag) => flag,
            };
            let mut params = json!({"runtime": runtime});
            if let Some(version) = version {
                params["version"] = json!(version);
            }
            print_call("runtimes.install", params).await
        }
        Command::Runtimes { command: RuntimeCommand::Uninstall { runtime, version } } => {
            print_call("runtimes.uninstall", json!({"runtime": runtime, "version": version})).await
        }
        Command::Runtimes { command: RuntimeCommand::Use { runtime, version } } => {
            let mut params = json!({"runtime": runtime});
            if let Some(version) = version {
                params["version"] = json!(version);
            }
            print_call("runtimes.use", params).await
        }
        Command::Runtimes { command: RuntimeCommand::Which { path, runtime } } => {
            let absolute = canonical_dir(&path)?;
            print_call("runtimes.which", json!({"path": absolute, "runtime": runtime})).await
        }
        Command::Domains { command: DomainCommand::List } => {
            print_call("domains.list", json!({})).await
        }
        Command::Domains { command: DomainCommand::Secure { domain } } => {
            print_call("domains.secure", json!({"domain": domain})).await
        }
        Command::Domains { command: DomainCommand::Unsecure { domain } } => {
            print_call("domains.unsecure", json!({"domain": domain})).await
        }
        Command::Proxy { command: ProxyCommand::Start { port, tls_port, no_tls } } => {
            let mut params = json!({});
            if let Some(port) = port {
                params["port"] = json!(port);
            }
            if no_tls {
                params["tls_port"] = Value::Null;
            } else if let Some(tls_port) = tls_port {
                params["tls_port"] = json!(tls_port);
            }
            print_call("proxy.start", params).await
        }
        Command::Proxy { command: ProxyCommand::Stop } => print_call("proxy.stop", json!({})).await,
        Command::Proxy { command: ProxyCommand::Status } => {
            print_call("proxy.status", json!({})).await
        }
        Command::Proxy { command: ProxyCommand::Routes } => {
            print_call("proxy.routes", json!({})).await
        }
        Command::Dns { command: DnsCommand::Start { port, upstream, upstream_port } } => {
            let mut params = json!({});
            if let Some(port) = port {
                params["port"] = json!(port);
            }
            if let Some(upstream) = upstream {
                params["upstream"] = json!(upstream);
            }
            if let Some(upstream_port) = upstream_port {
                params["upstream_port"] = json!(upstream_port);
            }
            print_call("dns.start", params).await
        }
        Command::Dns { command: DnsCommand::Stop } => print_call("dns.stop", json!({})).await,
        Command::Dns { command: DnsCommand::Status } => print_call("dns.status", json!({})).await,
        Command::Dns { command: DnsCommand::Install } => print_call("dns.install", json!({})).await,
        Command::Dns { command: DnsCommand::Uninstall } => {
            print_call("dns.uninstall", json!({})).await
        }
        Command::Trust { command: TrustCommand::Install { yes } } => {
            if confirm_trust("install", yes)? {
                print_call("trust.install", json!({})).await
            } else {
                println!("Aborted: the trust store was not changed.");
                Ok(())
            }
        }
        Command::Trust { command: TrustCommand::Uninstall { yes } } => {
            if confirm_trust("uninstall", yes)? {
                print_call("trust.uninstall", json!({})).await
            } else {
                println!("Aborted: the trust store was not changed.");
                Ok(())
            }
        }
        Command::Doctor => print_call("system.doctor", json!({})).await,
        Command::Php { args } => run_php(&args).await,
        Command::Composer { args } => run_composer(&args).await,
        Command::Services { command: ServiceCommand::List } => {
            print_call("services.list", json!({})).await
        }
        Command::Services {
            command: ServiceCommand::Create { name, command, args, port, workdir },
        } => {
            let mut params = json!({"name": name, "args": args});
            if let Some(command) = command {
                params["command"] = json!(command);
            }
            if let Some(port) = port {
                params["port"] = json!(port);
            }
            if let Some(workdir) = workdir {
                // Canonicalize so the daemon receives the absolute
                // directory the user meant, not a path relative to
                // wherever the daemon was launched.
                let absolute = canonical_dir(&workdir)?;
                params["workdir"] = json!(absolute);
            }
            print_call("services.create", params).await
        }
        Command::Services { command: ServiceCommand::Start { name } } => {
            print_call("services.start", json!({"name": name})).await
        }
        Command::Services { command: ServiceCommand::Stop { name } } => {
            print_call("services.stop", json!({"name": name})).await
        }
        Command::Services { command: ServiceCommand::Remove { name } } => {
            print_call("services.remove", json!({"name": name})).await
        }
        Command::Services { command: ServiceCommand::Logs { name, lines, follow } } => {
            if follow {
                follow_logs(&name, lines).await
            } else {
                print_call("services.logs", json!({"name": name, "lines": lines})).await
            }
        }
    }
}

fn canonical_dir(path: &PathBuf) -> Result<PathBuf> {
    let absolute =
        std::fs::canonicalize(path).with_context(|| format!("cannot access {}", path.display()))?;
    if !absolute.is_dir() {
        anyhow::bail!("{} is not a directory", absolute.display());
    }
    Ok(absolute)
}

/// Resolve the site for `herd share` with no argument: the
/// domain of the project in the current directory (or the
/// project an ancestor directory belongs to), via
/// `projects.list`. A directory outside any known project is a
/// caller error naming it. The deepest matching project wins,
/// so a nested project beats its parent.
async fn resolve_share_site() -> Result<String> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    let absolute =
        std::fs::canonicalize(&cwd).with_context(|| format!("cannot access {}", cwd.display()))?;
    let listed = call("projects.list", json!({"max_depth": 3})).await?;
    let projects = listed["projects"].as_array().cloned().unwrap_or_default();
    let mut best: Option<(usize, String)> = None;
    for project in projects {
        let Some(path) = project["path"].as_str() else { continue };
        let Some(domain) = project["domain"].as_str() else { continue };
        let path_buf = PathBuf::from(path);
        if absolute == path_buf || absolute.starts_with(&path_buf) {
            let depth = path_buf.components().count();
            if best.as_ref().is_none_or(|(best_depth, _)| depth > *best_depth) {
                best = Some((depth, domain.to_string()));
            }
        }
    }
    match best {
        Some((_, domain)) => Ok(domain),
        None => anyhow::bail!(
            "no site given and the current directory ({}) is not a known project site; pass a site or run herd share inside a parked or linked project",
            absolute.display()
        ),
    }
}

/// Ask for explicit confirmation before changing the system trust
/// store, unless `--yes` was passed. The daemon performs the
/// install/uninstall without prompting (it has no TTY), so the CLI
/// is the place that asks. Anything other than `y`/`yes` aborts.
fn confirm_trust(action: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    let config_dir = herd_daemon::config_dir()?;
    let store = if cfg!(target_os = "linux") {
        "/usr/local/share/ca-certificates/herd-ca.crt (Debian/Ubuntu CA store)"
    } else if cfg!(target_os = "macos") {
        "the System keychain as a trusted root"
    } else if cfg!(target_os = "windows") {
        "the Local Machine Root certificate store"
    } else {
        "the system trust store"
    };
    let (verb, direction) =
        if action == "install" { ("Install", "into") } else { ("Remove", "from") };
    if action == "install" {
        let ca = herd_daemon::certs::ca_crt_path(&herd_daemon::certs::certs_dir(&config_dir));
        println!("{verb} the Herd local CA ({}) {direction} {store}?", ca.display());
    } else {
        // No CA path here: uninstall removes whatever Herd CA the
        // store holds, selected by the store itself (by subject on
        // Windows, which ignores the config dir entirely). The CA
        // file in the current config dir may be a newer one, so
        // naming it would promise the wrong certificate.
        println!("{verb} the Herd local CA {direction} {store}?");
        println!(
            "The entry removed is the Herd CA the store holds, not necessarily the CA file in the current config dir."
        );
    }
    println!(
        "This changes what your system and browsers trust. Type y to continue, anything else aborts."
    );
    print!("[y/N] ");
    use std::io::Write;
    std::io::stdout().flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    Ok(matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// `herd logs --follow`: print the tail, then poll the byte
/// offset every second and print only new lines. A truncated
/// log (rotation or restart) restarts from the beginning.
/// Runs until Ctrl-C, like `tail -f`.
async fn follow_logs(name: &str, lines: usize) -> Result<()> {
    let first = call("services.logs", json!({"name": name, "lines": lines})).await?;
    if let Some(lines) = first["lines"].as_array() {
        for line in lines {
            if let Some(line) = line.as_str() {
                println!("{line}");
            }
        }
    }
    let mut offset = first["next_offset"].as_u64().unwrap_or(0);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let next = call("services.logs", json!({"name": name, "offset": offset})).await?;
        if next["truncated"].as_bool() == Some(true) {
            offset = 0;
            continue;
        }
        if let Some(lines) = next["lines"].as_array() {
            for line in lines {
                if let Some(line) = line.as_str() {
                    println!("{line}");
                }
            }
        }
        offset = next["next_offset"].as_u64().unwrap_or(offset);
    }
}

async fn print_call(method: &str, params: Value) -> Result<()> {
    let response = call(method, params).await?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

async fn call(method: &str, params: Value) -> Result<Value> {
    let token = herd_daemon::read_token()
        .context("daemon token not found; start the daemon with `herd daemon`")?;
    let mut stream = timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", herd_daemon::DEFAULT_PORT)),
    )
    .await
    .context("timed out connecting to Herd daemon")??;
    let request = Request {
        jsonrpc: "2.0".into(),
        id: json!(1),
        method: method.into(),
        params,
        token: Some(token),
    };
    let mut bytes = serde_json::to_vec(&request)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).await?;
    let response: Response = serde_json::from_str(&line)?;
    if let Some(error) = response.error {
        anyhow::bail!("daemon error {}: {}", error.code, error.message);
    }
    Ok(response.result.unwrap_or(Value::Null))
}

/// Resolve the php binary for the current directory via
/// `runtimes.which` (project pin, then global default, then the
/// system version), then run it with the user's arguments,
/// inheriting stdio, and exit with the child's exit code. This
/// is `herd php`; `herd composer` shares the resolution.
async fn resolve_php_binary() -> Result<String> {
    let cwd = std::env::current_dir()?;
    let which = call("runtimes.which", json!({"path": cwd, "runtime": "php"})).await?;
    which["binary"]
        .as_str()
        .map(str::to_string)
        .context("`runtimes.which` returned no binary for php")
}

/// Run the resolved php binary with the user's arguments
/// (`herd php`), inheriting stdio, and exit with the child's
/// exit code.
async fn run_php(args: &[String]) -> Result<()> {
    let binary = resolve_php_binary().await?;
    let env = child_dump_env().await;
    let code = spawn_inherit(&binary, args, &env).await?;
    std::process::exit(code);
}

/// Run Composer with the resolved php binary (`herd composer`):
/// `php <composer.phar> <args>`. The phar is provisioned by
/// `runtimes.install php` (design section 4.2).
async fn run_composer(args: &[String]) -> Result<()> {
    let config_dir = herd_daemon::config_dir()?;
    let phar = herd_daemon::install::composer_phar_path(&config_dir);
    if !phar.exists() {
        anyhow::bail!("composer.phar is not installed; run `herd runtimes install php` first");
    }
    let binary = resolve_php_binary().await?;
    let mut full_args = vec![phar.to_string_lossy().into_owned()];
    full_args.extend(args.iter().cloned());
    let env = child_dump_env().await;
    let code = spawn_inherit(&binary, &full_args, &env).await?;
    std::process::exit(code);
}

/// The dump capture env for a php child (`herd php`,
/// `herd composer`), or no env at all.
///
/// Env alone is enough for CLI capture. Symfony VarDumper
/// reads `$_SERVER['VAR_DUMPER_FORMAT']` in its private
/// `register()`, called lazily on the first `dump()`. The
/// value `server` selects a ServerDumper to
/// `$_SERVER['VAR_DUMPER_SERVER']`. In the CLI SAPI the env
/// vars land in `$_SERVER`, so no prepend bootstrap is
/// needed. `setHandler()` also refuses to replace the
/// handler once `VAR_DUMPER_FORMAT` is set, so Laravel
/// cannot override it.
///
/// Capture is per site and opt-in (design Q17). The env is
/// set only when capture is ON for the project that owns the
/// current directory. A `VAR_DUMPER_FORMAT` the user set
/// themselves is an explicit choice and is never touched.
/// Every failure in these extra queries means no env: dump
/// plumbing must never break `herd php`.
async fn child_dump_env() -> Vec<(String, String)> {
    if std::env::var_os("VAR_DUMPER_FORMAT").is_some() {
        return Vec::new();
    }
    let Ok(status) = call("dumps.status", json!({})).await else {
        return Vec::new();
    };
    let Some(capturing) = status["sites_capturing"].as_array() else {
        return Vec::new();
    };
    let capturing: Vec<String> =
        capturing.iter().filter_map(|site| site.as_str().map(str::to_string)).collect();
    if capturing.is_empty() {
        return Vec::new();
    }
    let Some(port) = status["port"].as_u64() else {
        return Vec::new();
    };
    let Ok(cwd) = std::env::current_dir() else {
        return Vec::new();
    };
    let Ok(cwd) = std::fs::canonicalize(&cwd) else {
        return Vec::new();
    };
    let Ok(listed) = call("projects.list", json!({"max_depth": 3})).await else {
        return Vec::new();
    };
    dump_env(&cwd, &listed["projects"], &capturing, port).unwrap_or_default()
}

/// Decide the dump capture env from plain data, with no
/// daemon involved. `projects` is the `projects` array from
/// `projects.list`. The project whose path is the longest
/// prefix of `cwd` owns the directory. The prefix match is
/// per path component, so `/a/app` never matches cwd
/// `/a/app2/x`. The env is returned only when that project
/// has a domain and the domain is in `sites_capturing`.
fn dump_env(
    cwd: &Path,
    projects: &Value,
    sites_capturing: &[String],
    port: u64,
) -> Option<Vec<(String, String)>> {
    let projects = projects.as_array()?;
    let mut best: Option<(usize, Option<&str>)> = None;
    for project in projects {
        let Some(path) = project["path"].as_str() else { continue };
        let path = Path::new(path);
        if cwd.starts_with(path) {
            let depth = path.components().count();
            if best.as_ref().is_none_or(|(best_depth, _)| depth > *best_depth) {
                best = Some((depth, project["domain"].as_str()));
            }
        }
    }
    let domain = best?.1?;
    if !sites_capturing.iter().any(|site| site == domain) {
        return None;
    }
    Some(vec![
        ("VAR_DUMPER_FORMAT".to_string(), "server".to_string()),
        ("VAR_DUMPER_SERVER".to_string(), format!("127.0.0.1:{port}")),
    ])
}

/// Spawn a binary with inherited stdio and wait for it,
/// returning its exit code. `env` holds extra env vars for
/// the child, on top of the inherited environment. On Unix a
/// child killed by a signal reports 128 + the signal number,
/// so callers can tell a signal death from a normal failure;
/// elsewhere it is 1.
async fn spawn_inherit(binary: &str, args: &[String], env: &[(String, String)]) -> Result<i32> {
    let mut child = tokio::process::Command::new(binary)
        .args(args)
        .envs(env.iter().map(|(key, value)| (key, value)))
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .with_context(|| format!("cannot run {binary}"))?;
    let status = child.wait().await?;
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return Ok(128 + signal);
    }
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_list_parses_limit_and_query() {
        let cli =
            Cli::try_parse_from(["herd", "mail", "list", "--limit", "10", "--query", "tag:shop"])
                .expect("parse must succeed");
        let Command::Mail { command: MailCommand::List { limit, query } } = cli.command else {
            panic!("expected Mail List")
        };
        assert_eq!(limit, Some(10));
        assert_eq!(query.as_deref(), Some("tag:shop"));
    }

    #[test]
    fn mail_wire_env_parses_path_and_username() {
        let cli =
            Cli::try_parse_from(["herd", "mail", "wire-env", "/tmp/shop", "--username", "shop"])
                .expect("parse must succeed");
        let Command::Mail { command: MailCommand::WireEnv { path, username } } = cli.command else {
            panic!("expected Mail WireEnv")
        };
        assert_eq!(path, PathBuf::from("/tmp/shop"));
        assert_eq!(username.as_deref(), Some("shop"));
    }

    #[test]
    fn mail_delete_all_and_get_parse() {
        let cli = Cli::try_parse_from(["herd", "mail", "delete-all"]).expect("parse must succeed");
        assert!(matches!(cli.command, Command::Mail { command: MailCommand::DeleteAll }));
        let cli =
            Cli::try_parse_from(["herd", "mail", "get", "abc123"]).expect("parse must succeed");
        let Command::Mail { command: MailCommand::Get { id } } = cli.command else {
            panic!("expected Mail Get")
        };
        assert_eq!(id, "abc123");
    }

    #[test]
    fn mail_uninstall_delete_data_defaults_off() {
        let cli = Cli::try_parse_from(["herd", "mail", "uninstall"]).expect("parse must succeed");
        let Command::Mail { command: MailCommand::Uninstall { delete_data } } = cli.command else {
            panic!("expected Mail Uninstall")
        };
        assert!(!delete_data);
    }

    #[test]
    fn share_start_parses_site_and_flags() {
        let cli = Cli::try_parse_from([
            "herd",
            "share",
            "myapp.test",
            "--provider",
            "cloudflared",
            "--allowed-mail",
            "arya@example.test",
            "--allowed-mail",
            "*@example.com",
        ])
        .expect("parse must succeed");
        let Command::Share { site, command, provider, server, subdomain, basic_auth, allowed_mail } =
            cli.command
        else {
            panic!("expected Share")
        };
        assert_eq!(site.as_deref(), Some("myapp.test"));
        assert!(command.is_none());
        assert_eq!(provider.as_deref(), Some("cloudflared"));
        assert!(server.is_none());
        assert!(subdomain.is_none());
        assert!(basic_auth.is_none());
        assert_eq!(allowed_mail, vec!["arya@example.test", "*@example.com"]);
    }

    #[test]
    fn share_no_args_parses_for_cwd_site() {
        let cli = Cli::try_parse_from(["herd", "share"]).expect("parse must succeed");
        let Command::Share { site, command, .. } = cli.command else { panic!("expected Share") };
        assert!(site.is_none(), "no site means the current directory's site");
        assert!(command.is_none());
    }

    #[test]
    fn share_subcommands_and_fetch_share_url_parse() {
        let cli = Cli::try_parse_from(["herd", "share", "stop", "myapp.test"])
            .expect("parse must succeed");
        let Command::Share { command: Some(ShareCommand::Stop { site }), .. } = cli.command else {
            panic!("expected Share Stop")
        };
        assert_eq!(site, "myapp.test");
        let cli = Cli::try_parse_from(["herd", "share", "list"]).expect("parse must succeed");
        assert!(matches!(cli.command, Command::Share { command: Some(ShareCommand::List), .. }));
        let cli = Cli::try_parse_from(["herd", "share", "status"]).expect("parse must succeed");
        assert!(matches!(cli.command, Command::Share { command: Some(ShareCommand::Status), .. }));
        let cli =
            Cli::try_parse_from(["herd", "share", "token", "abc123"]).expect("parse must succeed");
        assert!(matches!(
            cli.command,
            Command::Share {
                command: Some(ShareCommand::Token { token: Some(_), clear: false }),
                ..
            }
        ));
        let cli =
            Cli::try_parse_from(["herd", "share", "token", "--clear"]).expect("parse must succeed");
        assert!(matches!(
            cli.command,
            Command::Share { command: Some(ShareCommand::Token { token: None, clear: true }), .. }
        ));
        let cli = Cli::try_parse_from(["herd", "fetch-share-url", "myapp.test"])
            .expect("parse must succeed");
        let Command::FetchShareUrl { site } = cli.command else { panic!("expected FetchShareUrl") };
        assert_eq!(site, "myapp.test");
    }

    #[test]
    fn dumps_capture_list_clear_status_parse() {
        let cli = Cli::try_parse_from(["herd", "dumps", "capture", "myapp.test", "on"])
            .expect("parse must succeed");
        let Command::Dumps { command: DumpsCommand::Capture { site, state } } = cli.command else {
            panic!("expected Dumps Capture")
        };
        assert_eq!(site, "myapp.test");
        assert!(matches!(state, CaptureState::On));
        let cli = Cli::try_parse_from(["herd", "dumps", "capture", "myapp.test", "off"])
            .expect("parse must succeed");
        let Command::Dumps { command: DumpsCommand::Capture { state, .. } } = cli.command else {
            panic!("expected Dumps Capture")
        };
        assert!(matches!(state, CaptureState::Off));
        let cli = Cli::try_parse_from([
            "herd",
            "dumps",
            "list",
            "--site",
            "myapp.test",
            "--type",
            "dump",
            "--search",
            "hello",
            "--keep",
        ])
        .expect("parse must succeed");
        let Command::Dumps { command: DumpsCommand::List { site, kind, search, keep, no_keep } } =
            cli.command
        else {
            panic!("expected Dumps List")
        };
        assert_eq!(site.as_deref(), Some("myapp.test"));
        assert!(matches!(kind, Some(DumpKind::Dump)));
        assert_eq!(search.as_deref(), Some("hello"));
        assert!(keep);
        assert!(!no_keep);
        let cli = Cli::try_parse_from(["herd", "dumps", "list", "--type", "dd", "--no-keep"])
            .expect("parse must succeed");
        let Command::Dumps { command: DumpsCommand::List { kind, no_keep, .. } } = cli.command
        else {
            panic!("expected Dumps List")
        };
        assert!(matches!(kind, Some(DumpKind::Dd)));
        assert!(no_keep);
    }

    #[test]
    fn dumps_clear_and_status_parse() {
        let cli = Cli::try_parse_from(["herd", "dumps", "clear", "--site", "myapp.test"])
            .expect("parse must succeed");
        let Command::Dumps { command: DumpsCommand::Clear { site } } = cli.command else {
            panic!("expected Dumps Clear")
        };
        assert_eq!(site.as_deref(), Some("myapp.test"));
        let cli = Cli::try_parse_from(["herd", "dumps", "clear"]).expect("parse must succeed");
        let Command::Dumps { command: DumpsCommand::Clear { site } } = cli.command else {
            panic!("expected Dumps Clear")
        };
        assert!(site.is_none());
        let cli = Cli::try_parse_from(["herd", "dumps", "status"]).expect("parse must succeed");
        assert!(matches!(cli.command, Command::Dumps { command: DumpsCommand::Status }));
    }

    #[test]
    fn dumps_capture_rejects_bad_state() {
        assert!(Cli::try_parse_from(["herd", "dumps", "capture", "myapp.test", "maybe"]).is_err());
        assert!(Cli::try_parse_from(["herd", "dumps", "list", "--keep", "--no-keep"]).is_err());
    }

    #[test]
    fn php_help_flag_is_forwarded_to_the_child() {
        let cli = Cli::try_parse_from(["herd", "php", "--help"]).expect("parse must succeed");
        let Command::Php { args } = cli.command else { panic!("expected Php") };
        assert_eq!(args, vec!["--help".to_string()]);
    }

    #[test]
    fn composer_help_flag_is_forwarded_to_the_child() {
        let cli = Cli::try_parse_from(["herd", "composer", "--help"]).expect("parse must succeed");
        let Command::Composer { args } = cli.command else { panic!("expected Composer") };
        assert_eq!(args, vec!["--help".to_string()]);
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn spawn_inherit_maps_signal_death_to_128_plus_signal() {
        let code = spawn_inherit("sh", &["-c".to_string(), "kill -TERM $$".to_string()], &[])
            .await
            .unwrap();
        assert_eq!(code, 128 + 15);
    }

    fn dump_projects() -> Value {
        json!([
            {"name": "app", "path": "/a/app", "domain": "app.test"},
            {"name": "blog", "path": "/a/app/blog", "domain": "blog.test"},
            {"name": "plain", "path": "/a/plain", "domain": null},
        ])
    }

    fn capturing(sites: &[&str]) -> Vec<String> {
        sites.iter().map(|site| site.to_string()).collect()
    }

    #[test]
    fn dump_env_set_when_project_is_capturing() {
        let env = dump_env(Path::new("/a/app"), &dump_projects(), &capturing(&["app.test"]), 9912);
        assert_eq!(
            env,
            Some(vec![
                ("VAR_DUMPER_FORMAT".to_string(), "server".to_string()),
                ("VAR_DUMPER_SERVER".to_string(), "127.0.0.1:9912".to_string()),
            ])
        );
    }

    #[test]
    fn dump_env_none_when_project_is_not_capturing() {
        let env =
            dump_env(Path::new("/a/app"), &dump_projects(), &capturing(&["other.test"]), 9912);
        assert_eq!(env, None);
    }

    #[test]
    fn dump_env_set_from_project_subdirectory() {
        let env = dump_env(
            Path::new("/a/app/app/Http/Controllers"),
            &dump_projects(),
            &capturing(&["app.test"]),
            9912,
        );
        assert!(env.is_some());
    }

    #[test]
    fn dump_env_longest_prefix_project_wins() {
        // The nested blog project owns the directory. Capture
        // on the parent alone does not set the env.
        let env =
            dump_env(Path::new("/a/app/blog"), &dump_projects(), &capturing(&["app.test"]), 9912);
        assert_eq!(env, None);
        let env = dump_env(
            Path::new("/a/app/blog/posts"),
            &dump_projects(),
            &capturing(&["blog.test"]),
            9912,
        );
        assert!(env.is_some());
    }

    #[test]
    fn dump_env_sibling_prefix_does_not_match() {
        let env =
            dump_env(Path::new("/a/app2/x"), &dump_projects(), &capturing(&["app.test"]), 9912);
        assert_eq!(env, None);
    }

    #[test]
    fn dump_env_none_for_project_without_domain() {
        let env =
            dump_env(Path::new("/a/plain"), &dump_projects(), &capturing(&["app.test"]), 9912);
        assert_eq!(env, None);
    }

    #[test]
    fn dump_env_none_outside_all_projects() {
        let env =
            dump_env(Path::new("/elsewhere"), &dump_projects(), &capturing(&["app.test"]), 9912);
        assert_eq!(env, None);
    }

    #[test]
    fn dump_env_none_for_unexpected_projects_json() {
        let env =
            dump_env(Path::new("/a/app"), &json!({"nope": true}), &capturing(&["app.test"]), 9912);
        assert_eq!(env, None);
    }
}
