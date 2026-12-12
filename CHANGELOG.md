# Changelog

All notable changes to Universal Herd. The format follows Keep a Changelog
in spirit: one section per release, grouped by area.

## [Unreleased]

### Database: managed MongoDB

- `mongo.install/uninstall/start/stop/status/config/wire_env`
  (protocol 1.21 to 1.22) run a pinned MongoDB Community
  8.3.18 on loopback 27017 without auth, the same shape
  as the other managed databases. The archive comes from
  fastdl.mongodb.org, verified against the SHA-256 pinned
  in the daemon source from the official `.sha256` files.
  Download size is stated before install: about 92 MB on
  Linux and macOS, about 925 MB on Windows. MongoDB
  Community is SSPL licensed, not OSI open source; it
  runs locally and the license files are kept next to the
  binary. The WiredTiger cache is capped at 0.25 GB, the
  documented minimum, instead of the default half of RAM.
  Installed MongoDB autostarts with the daemon. Data
  survives uninstall unless `delete_data` is given.
- `mongo.wire_env` writes `MONGODB_URI` only.
  `DB_CONNECTION` is never touched and the
  `laravel/mongodb` package is never installed silently;
  status, config, and wire results carry the hint.
- CLI `herd mongo`, and a MongoDB card in the desktop
  Services tab with install, start/stop, uninstall, and
  wire controls.

## [0.7.0] - 2026-12-13

### Services: managed MongoDB

- `mongo.install/uninstall/start/stop/status/config/wire_env`
  (protocol 1.21 to 1.22) run a pinned MongoDB 8.3.18 on
  loopback 27017, no auth, WiredTiger cache capped at
  0.25 GB, autostart with the daemon. Wire writes
  `MONGODB_URI` only. The SSPL license and download sizes
  are stated in the docs.

### Desktop: install deadline

- Install methods get a 15 minute response deadline in
  the desktop client. The old 3 second bound made every
  install click time out while the daemon downloaded the
  binary.

## [0.6.0] - 2026-12-12

### Database: Adminer admin UI

- `db.admin_install/start/stop/status/config` (protocol
  1.19 to 1.20) serve a pinned Adminer 6.3.2 on loopback
  8081. A generated `herd_admin` user holds MySQL GRANT
  ALL and PostgreSQL SUPERUSER, its password in a secret
  file. Root keeps its empty password, wired projects keep
  working. Open prefills server and user, the password is
  pasted from Reveal, never in a URL.

### Security: owner-only secret files on Windows

- `write_secret_file` now restricts the Windows ACL to
  the file owner before any secret byte is written, next
  to mode 0600 on Unix. Every secret benefits: database
  admin password, Expose token, Meilisearch master key,
  MinIO credentials.

### Laravel: per-project Reverb

- `reverb.status/start/stop/wire_env` (protocol 1.20 to
  1.21) run `artisan reverb:start` per Laravel project
  with the project PHP pin, loopback bind forced, port
  8080 shifting up when busy. Detection reads
  `composer.json` or `config/reverb.php`, Herd never
  installs the package silently. Wire writes
  `REVERB_HOST`, `REVERB_PORT`, `REVERB_SCHEME` only,
  credentials untouched.

### CI: desktop click test

- A separate xvfb workflow builds the desktop, clicks
  Start daemon and Services, asserts the daemon port
  opens, and uploads screenshots as artifacts.

## [0.5.0] - 2026-12-12

### Serve: Node.js and Python projects

- `projects.serve` now serves Node.js and Python projects
  next to PHP (protocol 1.16 to 1.17 for Node, schema 3 to
  4; Python under the same shape). Node runs `npm run dev`
  or `npm run start` from `package.json`, never a guessed
  entry file. Python runs Django `manage.py runserver`,
  uvicorn for FastAPI, or `main.py` / `app.py`, detected
  from project markers, with `.venv` preferred over PATH.
  Both get a free loopback port, `PORT` and `HOST` env, a
  readiness wait, and a warning when the process lives but
  never accepts connections. The desktop shows the exact
  command before you click Serve.

### Services: log viewer live tail

- `services.logs` takes an optional byte offset (protocol
  1.17 to 1.18). The desktop Logs panel gains Follow,
  Pause, a text filter, and 100/500/1000 initial lines.
  `herd services logs <name> --follow` tails until Ctrl-C.

### Services: managed Meilisearch and MinIO

- `search.*` runs Meilisearch v1.60.1 on loopback 7700
  (protocol 1.18 to 1.19). First install downloads about
  356 MB.
- `storage.*` runs S3-compatible object storage on 9000
  with the console on 9001. Upstream MinIO ended community
  builds, so the engine is Silo, the maintained community
  fork with the same API and data format; status names the
  engine honestly.
- Both follow the Mail pattern: pinned version and SHA-256,
  managed then system then verified download, secrets
  generated locally in 0600 files, never in argv, logs, or
  `state.db`. `wire_env` writes `MEILISEARCH_*` and the
  Laravel `AWS_*` keys into known Laravel projects. The
  `herd` bucket is not created automatically; create it in
  the console first.

## [0.4.0] - 2026-12-12

### Share: Expose as second tunnel provider

- `share.start` takes `provider: "cloudflared"` (default) or
  `"expose"` (protocol 1.15 to 1.16, schema stays 3). Expose
  options: `server`, `subdomain` (reserved subdomains need a
  Pro plan or a self-hosted server), `basic_auth` as
  `user:pass`. Cross-provider options are refused, as is an
  unknown provider. New `share.set_token` plus `herd share
  token <TOKEN>` / `--clear` and a token field in the desktop
  Share tab; the token is stored mode 0600 in the config dir,
  never in `state.db`, never logged, never returned. The
  client runs with an isolated config under `<config>/expose/`,
  so the operator's own `~/.expose` is untouched. Without a
  stored token, an Expose start is refused before spawning
  (the client would otherwise open a browser login flow and
  poll). The Expose PHAR 3.2.4 is pinned by SHA-256 and needs
  PHP 8.2 or newer; a system `expose` on PATH is used when
  present and executable. `share.status` now reports both
  providers. `share.list` / `share.url` / `share.stop` shapes
  are unchanged, and each tunnel log is parsed with its own
  provider's parser.
- `share.start` (idempotent), `share.url`, and `share.list`
  now cross-check the tunnel log, so a manual tunnel restart
  returns the new URL instead of the cached dead one.
- Live-only: a real Expose tunnel end-to-end needs an
  expose.dev token; Hobby-plan subdomain rejection and
  basic-auth plan gating are unverified.

### Desktop: dark theme and runtime pin UI

- Light / Dark / System theme control in Settings, default
  System, persisted across launches, applied before first
  paint. Dark tokens are AA-measured.
- Projects rows show the pinned runtime with Change / Unpin;
  the Runtimes tab badges the default and counts projects
  pinned to each runtime. A pin applies on next serve.

### Dumps: CLI capture

- `herd php` and `herd composer` set `VAR_DUMPER_FORMAT=server`
  when dump capture is on for the project containing the
  working directory, so CLI `dump()` / `dd()` land in the
  Dumps viewer. A user-set `VAR_DUMPER_FORMAT` is never
  overridden, and every lookup failure runs PHP plain.

### Dumps (G8): dump viewer

- New `dumps.*` (protocol 1.14 to 1.15, schema stays 3): view
  captured `dump()`/`dd()` output (`dumps.capture/list/clear/
  status`) plus `herd dumps ...` CLI and a Dumps tab in the
  desktop. A Rust dump server inside the daemon listens on
  `127.0.0.1:9912` (base64(serialize([data, context])) per
  line, PHP serialize() parser + Data tree walker +
  CliDumper-style text renderer, ported from spike S1 and
  replay-verified against 24 real Symfony payloads); capture
  injects `-d auto_prepend_file=<config>/dump-bootstrap.php`
  into the site's `php -S` invocation (defensive bootstrap:
  silent return without var-dumper, never calls
  `VarDumper::register()`, which is private in Symfony 7.3.0).
  Entries live in a daemon-memory ring buffer (cap 500, clear
  per request plus a sticky Keep toggle, attributed by source
  file path, then request Host, else the "unknown" bucket; never
  in `state.db`). Binary strings render as valid UTF-8 (high
  bytes as U+00XX), not PHP raw bytes, because JSON-RPC must be
  valid UTF-8; `kind` is always `"dump"` in v0.4.0 (`dd()` is
  `dump()` plus `exit(1)`, the wire carries no dd marker).
- Not in this PR: anything but dump()/dd() (no queries/jobs/
  logs/HTTP/cache), CLI capture/tinker, state.db persistence,
  an `env` field in ServiceDef, a native PHP extension.
  Live-only: real PHP + a real app with var-dumper (serve,
  capture ON, open a page that dumps), `dd()` killing the page
  while the entry stays, an app without var-dumper still
  answering 200, the desktop tab clicked in a real browser,
  Windows `php -S` end-to-end.

### Share (G7): Cloudflare Quick Tunnel

- New `share.*` (protocol 1.13 to 1.14, schema stays 3): share a
  local site on the public internet (`share.start/stop/list/url/
  status`) plus `herd share ...` / `herd fetch-share-url` CLI
  and a Share tab in the desktop. One pinned `cloudflared`
  2026.12.0 binary, run as one supervisor service
  `share-<site>` per site against the local proxy (`http://127.0.0.1:80`
  with `--http-host-header <site>`, or `https://127.0.0.1:443`
  with `--no-tls-verify` for secured sites); the public URL is
  parsed from the tunnel log (`https://<words>.trycloudflare.
  com`), kept in daemon memory (not in `state.db`), and dies
  with the daemon
  (no auto-share, no persistence). `--allowed-mail` (email or
  `*@domain`, repeatable or comma-separated) gates the tunnel
  behind a one-time PIN; `server` / `subdomain` / `basic_auth`
  are Expose-only and refused for cloudflared. Provider
  interface (`ShareProvider`: capabilities + argv) is ready for
  the Expose follow-up without RPC changes. `share.stop`
  removes the service definition and log; the binary stays for
  the next start.
- Not in this PR: Expose provider (subdomain, basic auth,
  dashboard, Vite HMR), named tunnels, `share.install` /
  `share.uninstall`, auto-share. Live-only (spike S3: the
  sandbox egress proxy blocks `api.trycloudflare.com`): the
  public URL end-to-end, Host routing, HTTPS sites, the
  `--allowed-mail` PIN flow, Vite HMR, and the time until the
  URL appears (the 60 s start timeout is a guess until measured
  live). The pinned download + SHA-256 verification + version
  check ARE verified in the sandbox (live download test).

### Mail (G6): Mailpit SMTP sink

- New `mail.*` (protocol 1.12 to 1.13, schema stays 3): Mailpit
  as the local SMTP sink (`mail.install/start/stop/status`,
  `mail.list/get/delete/delete_all`, `mail.config`,
  `mail.wire_env`) plus `herd mail ...` CLI and a Mail tab in
  the desktop. SMTP 2525, web UI 8025, loopback only, auth
  accept-any with an empty password (dev-only), retention 500
  messages (Mailpit default). One shared inbox + search/tag
  (`tag:<app-name>` filters by SMTP username); no per-project
  inbox in v0.4.0. `mail.config` prints the `.env` values
  (`MAIL_MAILER=smtp`, `MAIL_HOST=127.0.0.1`,
  `MAIL_PORT=2525`, `MAIL_USERNAME=<app-name>` placeholder,
  `MAIL_PASSWORD=` empty); `mail.wire_env` writes them into a
  Laravel project's `.env` with the same semantics as
  `db.wire_env` (only the mail keys, backup
  `.env.universal-herd.bak` before the first change, atomic
  write, known project + Laravel only, username defaults to
  `APP_NAME`). The desktop tab shows status + message list +
  detail (text body as plain text, never rendered HTML) +
  config/wire-env form; attachments are listed by file name
  only and download from the Mailpit web UI ("Open in
  browser"). There is no `mail.attachment` in this PR.
- Not in this PR: per-project inbox, retention setting,
  attachment download from the panel, `mail.versions`,
  multi-instance, Docker. The `.env` values against a real
  Laravel mailer are still live-only (spike S2 proved the
  transport over raw SMTP, not the Laravel mailer itself);
  integration against a real Laravel mailer is verified after
  the patch merges.

### Managed database services (v2: Redis)

- Redis joins `db.*` (protocol 1.10 to 1.11, schema stays 3):
  detect-only on macOS/Linux, no pinned version (the exact
  detected version, >= 7.0, is recorded), Windows refused
  with the manual routes (WSL2 + apt, or Memurai). The daemon
  writes a minimal `redis.conf` into the data dir
  (`<config>/databases/data/redis/`) and starts
  `redis-server` with it plus `--port`/`--dir` overrides;
  readiness is `redis-cli ping` to `PONG`. A Valkey compat
  binary (`valkey-compat-redis`) is accepted with source
  `system-manager-valkey`, shown in `db.list`.
- Redis backup/restore: `BGSAVE`, wait for `LASTSAVE` to
  advance, copy `dump.rdb` (temp + rename); restore is
  stop, replace `dump.rdb` (checked for the `REDIS` magic
  first), start, with a rollback to the previous dump when
  the restart fails. Both take no `database` parameter.
  `db.create`/`db.drop` refuse Redis (no named databases);
  `db.connection` returns `redis://127.0.0.1:<port>` with
  `REDIS_HOST`/`REDIS_PORT`/`REDIS_PASSWORD=` (empty).
- `db.wire_env` (protocol 1.11 to 1.12): write one service's
  connection settings into a Laravel project's `.env`
  (`herd db wire-env <path> postgres --category database
  [--database myapp]`, `herd db wire-env <path> redis
  --category cache|queue|session`). Only the category's keys
  are touched, comments/order/quotes preserved, a backup
  (`.env.universal-herd.bak`) taken before the first change
  and never overwritten, atomic write (temp + rename). The
  project must be known to the daemon (parked depth 3 or
  linked) and look like Laravel (`laravel/framework` in
  `composer.json`, or an `artisan` file). No auto-install, no
  auto-start: an uninstalled service is -32602, a stopped one
  is wired anyway with `running: false` and a note naming
  `services.start`. The database category auto-creates the
  named database when the service runs (already-exists
  tolerated); without a `database` parameter `DB_DATABASE` is
  left untouched. Duplicate target keys, a missing `.env`,
  and malformed lines are refused. The result always notes
  `php artisan config:clear`.
- Not in v2: multi-instance or custom names, direct port change,
  PostgreSQL extensions, desktop DB UI, Docker,
  `db.versions`, Windows ARM.

### Managed database services (v1)

- New `db.list/install/uninstall/create/drop/connection/backup/restore`
  (protocol 1.9 to 1.10, schema 2 to 3 with one new table
  `db_services`) and `herd db ...` CLI: one instance per type,
  PostgreSQL 17.12 and MySQL 8.0.46. Archive installs keep
  binaries under `<config>/databases/bin/<type>/<version>/`;
  macOS/Linux PostgreSQL uses the detected system install, so
  its binaries stay where the package manager put them. Data
  lives under `<config>/databases/data/<name>/`. Start/stop/logs go through
  the existing `services.*`; the service name is the type
  (`postgres`, `mysql`).
- PostgreSQL Windows installs the EDB zip verified against its
  published `.sha256`; macOS/Linux use a detected system install
  (Homebrew `postgresql@17`, `apt postgresql-17`, or the
  distribution layout), refusing clearly when none is found.
  The EDB macOS zip is NOT used: its `.sha256` answers 403 on
  the CDN (verified 5 Dec 2026), and an archive without a
  publisher checksum is never installed.
- MySQL archives are verified with GPG (a strict OpenPGP
  verifier in the daemon, key `B7B3B788A8D3785C` pinned):
  Oracle publishes no SHA-256 for them, only MD5 and a detached
  signature. MySQL 8.0 reached end of support in April 2026 and
  8.0.46 is the final 8.0 release; v1 ships it on Arya's
  decision (5 Dec 2026).
- Credentials are fixed by design: user `root`, empty password,
  loopback only (development only); `db.connection` says so in
  its `note`. Readiness is `pg_isready` / `mysqladmin ping`,
  polled up to 60 s after first start; a failed readiness rolls
  the whole install back. Uninstall keeps the data dir unless
  `--delete-data`. Autostart is opt-in, default off.
- Not in v1: `.env` wiring per site, Redis, multi-instance or
  custom names, direct port change, PostgreSQL extensions,
  desktop DB UI, Docker, `db.versions`, Windows ARM.

### Runtime provisioning (PR #36: serve follow-ups)

- Service names are now escaped injectively (F2b): `-` -> `--`,
  `.` -> `-0`, so `foo.bar.test` and `foo-bar.test` no longer
  collapse to the same service name. Migration, one time: every
  served project's service name changes (e.g. `php-myapp-test`
  becomes `php-myapp-0test`), so a project served before this
  change must be served again; the old definition is not removed
  automatically, because the daemon cannot tell an old php
  service for that project from a user-made service.
- `projects.serve` now synthesizes a router per project at
  `<config_dir>/routers/<service-name>.php` (F4a): a file that
  exists under the docroot is served directly (`return false`),
  everything else falls through to `<docroot>/index.php`, with a
  traversal guard (`realpath` + docroot prefix check). The file
  is written on serve and removed on unserve and on failed serve
  (rollback). Without `index.php` in the docroot there is no
  router, as before. Protocol stays 1.9: no new method or field.
-  Service names are now up to 128 characters (was 64). The
   injective escaping lengthens names, so the old 64-character
   limit would reject domains that served before under the new
   encoding (e.g. a 55-character label plus `.test` becomes a
   65-character name).
-  The router decodes percent-encoded paths (`rawurldecode`, so
   files with spaces or non-ASCII names are served directly) and
   uses `strpos(...) === 0` instead of `str_starts_with`, so it
   also works on PHP 7. The request path is taken as sent
   (origin-form, no authority parsing), and a path containing a
   NUL byte falls through to `index.php` instead of failing.
   The router is written only after the conflict checks, under
   the same locks unserve takes, so a rejected serve never
   touches the running project's router.
- Pin resolution is now one shared function for `runtimes.which`
  and `projects.serve` (G4a): the walk stops at the nearest
  known project (a directory listed by `known_projects_in`) and
  uses only that project's exact pin. A subdirectory inherits
  its project's pin; a nested known project is independent and
  never inherits its parent's pin. `runtimes.which` previously
  walked past a nested project to the parent's pin while serve
  used the exact pin only, so the two disagreed.

### Runtime provisioning (PR-C)

- New `projects.serve` / `projects.unserve`: serve one site with
  `php -S`, using the PHP binary the project resolves to (pin,
  then global default, then system, design section 4.4). The
  daemon synthesizes a service named `php-<domain>` (the
  domain escaped since PR #36 F2b, since service names allow
  only `a-z`, `0-9`, `-`)
  with kind `php`, starts it through the supervisor, and returns
  the domain, `http://<domain>` URL, port, runtime, and version.
  The proxy already routes a running service by project workdir,
  so no proxy change was needed. `projects.list` now reports
  `"serving": {"port": N} | null` per project, derived from
  running services. `herd projects serve <path>` /
  `herd projects unserve <path>` are the CLI for them.
  Protocol 1.8 to 1.9. (PR #36 changes the name escaping and
  the router: see the PR #36 section above.)
- New `herd php` / `herd composer`: run the PHP binary (or
  Composer) the current project resolves to, passing arguments
  through verbatim and exiting with the child's exit code.
  `runtimes.install php` now also provisions `composer.phar`
  (latest stable from getcomposer.org, verified against the
  publisher's SHA-256) at
  `<config_dir>/runtimes/composer/composer.phar`; the download
  is idempotent and a failure fails the install with a message
  naming where PHP itself was installed.
- `php -S` is single-threaded and development-only: the serve
  response says so in a `note` field, and concurrent requests
  queue. Docroot is the first of `public`, then the project
  root, holding `index.php`; a synthesized router is written
  for the project when `index.php` exists (PR #36 F4a; before
  that, the file itself was passed as the router script, which
  routed static assets through the front controller). Serve refuses a project pinned to another
  runtime instead of silently serving it with PHP, refuses a
  project with no domain, and refuses a second serve while one
  is running; a failed serve removes the definition it created,
  so the next attempt is not trapped.
- Not live-tested in the sandbox: the Laravel router behaviour.
  Real PHP execution was live-tested in the sandbox after this
  PR opened (PHP 8.3.6 installed via apt; that install may not
  persist across sessions). The serve flow is tested end to end
  with a fake `php` that binds like `php -S`; real PHP + Laravel
  still need a live test on Windows or macOS (design section
  6.3). Not in this PR:
  desktop pin UI, auto-start, per-version php.ini, disk size
  in `runtimes.list`, managed databases.
- Known limitation (fixed by PR #36 F4a, see above): static
  assets under the docroot were routed through the front
  controller (`php -S` runs the router script for every request,
  and a Laravel `public/index.php` never returns `false` to let
  the file be served as-is), so a request for a static file was
  handled by `index.php` instead of being served directly.

### Runtime provisioning (PR-B)

- New `runtimes.use` (set the global default version of a
  runtime, or clear it with no version) and `runtimes.which`
  (resolve the binary a project would use: project pin, then
  the global default, then the system version, then a clear
  error naming `runtimes install`). A version stored as the
  default is kept verbatim ("8.4") and resolved at
  resolve-time; it must be installed (exact, a unique
  major/minor prefix, or detected), or the call fails with
  -32602. `herd runtimes use <runtime> <version>` and
  `herd runtimes which <path> <runtime>` are the CLI for them.
  Protocol 1.7 to 1.8.
- Behaviour change, deliberate: a pin with `version: None`
  in `projects.set_runtime` now means "use the global
  default for this runtime" (resolution step 2), not "no
  version pinned". A project with such a pin follows the
  default, and a project with no pin at all does the same.
  A pin with a version still has to be installed, and a
  missing version fails clearly instead of falling back
  silently to another version.
- Finding #25 (interrupted install recovery): the daemon
  now writes a pending-install marker before the atomic
  rename into `runtimes/<runtime>/<version>` and deletes it
  once the registry row is durable. On startup it reconciles
  orphaned markers: marker plus a directory whose probed
  version matches is adopted into the registry; marker with
  no directory is dropped; a directory whose probed version
  does not match keeps its marker and the reinstall refuses
  with a message naming the directory. Reinstalling over an
  orphaned directory adopts it instead of re-downloading.
  No schema change (schema stays 2).
- Review round 1 (12 findings, all fixed): `runtimes.which` and
  `runtimes.use` now resolve against PATH-only detection, so a Herd
  install no longer shadows the system version; a pin for another
  runtime is ignored; system-manager rows are probed for their live
  version instead of trusting the recorded one; marker discovery
  reads only `.json` files; a retry of a registered version no
  longer deletes its directory when the registry save fails; a
  minor default protects the unique patch it resolves to (and the
  uninstall guard no longer traps the repair when the line is
  ambiguous); the missing-binary hint names uninstall-then-install.
- Review round 2 (5 findings, all fixed): a concurrent install
  can no longer leave a registry row pointing at files another
  install's failed-save cleanup deleted (the store lock is held
  across the cleanup, and a row is only saved while its
  directory still exists); the missing-binary and probe-failure
  hints name the pin/default to clear first and say to retry a
  failed probe before reinstalling; the system-manager probe
  runs only the requested runtime's binary, and resolution runs
  on a blocking thread instead of a Tokio worker; the
  detected-source test no longer hard-codes the Unix `bin/`
  layout, so it passes on Windows.
- A pin or default naming a companion binary (npm inside a Herd
  Node archive, which has no registry row of its own) now
  resolves in `runtimes.which` and `runtimes.use` even when that
  binary is absent from PATH; the system step still uses
  PATH-only detection, so a Herd binary never shadows a system
  version there.
- Companion detection now reports every installed version (npm
  in each Node archive, not just the newest), so a pin or
  default can name an older archive's npm; `runtimes.uninstall`
  refuses to remove an install a pin or default for another
  runtime resolves into through a companion binary.
- Not in this PR: desktop UI, auto-start, per-version php.ini, disk
  size in `runtimes.list`.

### Runtime provisioning (PR-A)

- `runtimes.install` now installs Node.js from the official
  nodejs.org/dist archives on Linux, macOS, and Windows (LTS 20,
  22, 24; a major resolves to its newest patch, a full version
  must match exactly, and the archive is verified against the
  release `SHASUMS256.txt` before extraction), and PHP on
  Windows from the official windows.php.net NTS zips (8.1-8.5,
  verified against the SBOM `.cdx.json` next to each archive;
  `php.ini-development` is copied to `php.ini` when no `php.ini`
  exists). PHP on macOS and Linux is delegated to the OS package
  manager (Homebrew / apt / dnf) and never downloaded as a
  third-party binary. Downloads go to a `.download` temp file,
  extraction to a `.tmp` sibling directory, then an atomic
  rename into `runtimes/<runtime>/<version>`; zip-slip and
  symlink-escape entries are refused.
- New `runtimes.uninstall` (exact version, or a major/minor
  prefix matching exactly one install; refuses pinned versions
  and the global default) and `runtimes.list` now reports
  `source` (`herd` or `system`) plus the `defaults` map.
  `projects.set_runtime` rejects a version that is not installed
  with -32602 naming `runtimes install`. `herd runtimes
  uninstall <runtime> <version>` is the CLI for it.
- New `runtime_installs` and `runtime_defaults` tables, schema
  1 to 2 migration on load (a v1 database keeps its pins and
  loads normally). Protocol 1.6 to 1.7.
- The HTTP client is a minimal rustls client built in the
  daemon, not ureq: ureq 2 sends the request target in absolute
  form behind a proxy, which the sandbox egress proxy rejects
  inside a CONNECT tunnel. A real Node install is tested live
  in the sandbox; a real PHP install can only be tested live
  on Windows or macOS.
- Not in this PR: `runtimes.use`/`which` (PR-B), desktop UI, auto-start,
  per-version php.ini, disk size in `runtimes.list`.

### Desktop (Tauri 2 + Svelte 5)

- Linux and macOS installers from CI (PR #31): a new `linux-macos`
  workflow builds `.deb` + `.AppImage` on `ubuntu-latest` and `.dmg` +
  `.app` on `macos-15` (Apple Silicon), mirroring the Windows build
  workflow, and uploads them as workflow artifacts. The herd CLI is
  staged as the Tauri sidecar per target triple. App icons are now the
  full set generated by `tauri icon` from the Slash logo
  (`32x32.png`, `128x128.png`, `128x128@2x.png`, `icon.icns`). The
  CLI binaries, the AppImage, and the macOS `.app` are uploaded as
  tarballs, so their executable permissions survive upload-artifact
  (which stores every file as 0644).

### CI and quality

- Release automation (PR #32): a new `release` workflow builds the
  Windows, Linux, and macOS installers plus the herd CLI in one run
  and creates a draft GitHub release with all of them attached when a
  `v*` tag is pushed (or on manual dispatch with a tag input). No
  release has been cut with it yet; the first real tag push is the
  live test.

### Known issues

- The Linux and macOS installers are unsigned, like the Windows ones.
  macOS Gatekeeper blocks the unsigned `.app`/`.dmg` on first open
  until signing + notarization land (separate item, needs a
  certificate).

## [0.1.0] - 2026-12-01

First release. Everything below landed on main between 27 Nov and 1 Dec
2026, in PRs #1 to #22 (21 merged, PR #4 closed unmerged). No earlier
release or tag exists. Released 1 Dec 2026.

Protocol version at release: 1.6. Daemon JSON-RPC 2.0 over TCP
127.0.0.1:47831, token in the OS config directory (`daemon.token`, 0600
on Unix).

### Daemon and CLI

- G1 park/link and G4 services: project parking, linking, and service
  management over JSON-RPC (PR #1, protocol 1.1).
- G2 per-project runtime pin and G3 local HTTPS (PR #3, protocol 1.2).
- HTTP proxy with computed routes for `.test` domains (PR #8,
  protocol 1.3).
- Embedded DNS for `.test` domains (PR #9, protocol 1.4). The daemon
  answers on 127.0.0.1:53 with a TCP-only forwarder, 2s timeout,
  1 attempt; upstream failure returns SERVFAIL.
- TLS termination on port 443 and CA trust install (PR #13,
  protocol 1.6). `herd domains secure` plus `herd trust install` make
  `https://myapp.test/` verify against the system trust store.
- Linux DNS install: dummy link `herd-dns` plus resolvectl DNS/domain
  (PR #15, address `10.254.254.1/32`), then managed through a networkd
  unit `/run/systemd/network/10-herd-dns.network` so systemd-resolved
  assigns a DNS scope (PR #16).
- `run_command` now logs every invocation and failure to stderr
  (PR #17) and times out after 30s with process-group kill on Unix, so
  a hung child cannot hang the daemon (PR #18).
- CodeRabbit follow-up fixes across PRs #2, #4, #6, #12, and #21.

### Desktop (Tauri 2 + Svelte 5)

- Tauri shell connected to the Herd daemon, Fase A (PR #5).
- UI rebuilt to the FigCraft v2.9.1 design, Structured Neo-Brutalism
  plus Swiss (PR #7).
- DNS/TLS status shown in Domains, Services, Settings, and Overview
  (PR #19).
- Create-service form on the Services page: name, command, args, port,
  workdir, with client validation mirroring the daemon rules and the
  service catalog (postgres, mysql, redis, mailpit) (PR #22).
- CodeRabbit follow-up fixes (PR #20).

### CI and quality

- Windows build workflow: builds the herd CLI in release mode, stages
  it as the Tauri sidecar, builds the Tauri app, and uploads MSI,
  NSIS, and CLI artifacts (PR #10).
- Pakem v1.2 adopted: `pakem.yaml`, pakem-check in CI, PR template
  (PR #11).
- Manual live-verification workflow for DNS and TLS on real runners
  (PR #14). Runs 8 and 9 are all green on Ubuntu, Windows, and macOS.

### Verified live

Live-verify runs 8 (1 Dec ~02:04 WIB) and 9 (1 Dec ~15:55 WIB, run
46609221950) on main prove end to end on GitHub runners: `*.test`
resolves through the system resolver over UDP and TCP, `https://
myapp.test/` verifies without `--cacert`, and the dead-upstream split
check passes.

### Known issues

- macOS trust uninstall hangs headless: `security remove-trusted-cert
  -d` times out after 30s and the CA stays trusted. Live-verify
  Cleanup treats this as best-effort. No fix yet.
- The networkd second-install and managed-revert paths (F5/F6, PR #21)
  are source-proven and shim-tested only, never reproduced live.
- The desktop app was verified in the sandbox only (svelte-check, vite
  build, cargo test, clippy, fmt). The create-service form was never
  clicked in a real Tauri window, and the app was never installed on a
  real machine.
- `resolver_registered` can report "yes" while `system_resolves` is
  "no". Undecided, not folded into any PR.
- Windows-only installers in this release. Linux and macOS users must
  build from source; no CI job produces Linux or macOS binaries, and
  the sandbox cannot build the Tauri desktop binary either (missing
  gdk-3.0 and webkit2gtk, prerequisite install blocked by a libzstd1
  conflict with the sandbox image, verified 1 Dec ~19:08 WIB).
- The Windows installers are unsigned (no signing step in the build
  workflow, no signing keys in `tauri.conf.json`). Expect a SmartScreen
  warning on first install.
- README.md on main is stale: it still says the desktop shell is not
  connected to the daemon and the daemon only supports `system.status`
  and `projects.scan`. Both claims are outdated since PR #5 and PR #1.

### Not in this release

Logs UI (G5), mail (G6), share (G7), containers and plugins UI, dark
theme, SQLite persistence, runtime pin UI (CLI only).
