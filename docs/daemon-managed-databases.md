# Daemon managed databases (v1 + Redis in v2)

Dokumen ini pasangan `managed-db-design.md`: v1 menginstal dan
mengelola PostgreSQL 17 dan MySQL 8.0 sebagai service bernama,
satu instance per tipe. v2 menambah Redis, detect-only di
macOS/Linux (tidak ada binary resmi Redis untuk diunduh;
Windows tidak didukung), plus
backup/restore Redis, plus `db.wire_env` yang menulis
pengaturan koneksi ke `.env` proyek Laravel. Protocol:
**1.12** (naik dari 1.11; method atau field baru wajib
menaikkan versi protokol, bukan cuma versi aplikasi). Skema
tetap 3: tidak ada tabel baru, `db_services` yang sama
menampung `db_type` `"redis"`.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `db.list` | | `{"databases": [...]}` |
| `db.install` | `type`, `version?`, `autostart?` | `{"name", "type", "version", "port", "pid", "status", "autostart"}` |
| `db.uninstall` | `name`, `delete_data?` | `{"name", "uninstalled": true, "data_removed"}` |
| `db.create` | `name`, `database` | `{"name", "database", "created": true}` (Redis: ditolak, tidak ada database bernama) |
| `db.drop` | `name`, `database` | `{"name", "database", "dropped": true}` (Redis: ditolak) |
| `db.connection` | `name`, `database?` | `{"name", "url", "env", "note"}` (Redis: `redis://127.0.0.1:<port>`, env `REDIS_HOST`/`REDIS_PORT`/`REDIS_PASSWORD`, `database` diabaikan) |
| `db.backup` | `name`, `database`, `file` | `{"name", "database", "file", "backed_up": true}` (Redis: tanpa `database`, hasil tanpa field `database`) |
| `db.restore` | `name`, `database`, `file` | `{"name", "database", "file", "restored": true}` (Redis: tanpa `database`, hasil tanpa field `database`) |
| `db.wire_env` | `path`, `name`, `category`, `database?` | `{"path", "name", "category", "keys", "backup", "running", "note"}` (lihat di bawah) |

Start/stop/logs pakai `services.*` yang sudah ada; nama
service sama dengan nama database service (`postgres`,
`mysql`, `redis`).

## `db.install`

1. Tipe harus dikenal (`postgres`, `mysql`); versi harus sama dengan versi yang dipin
   (PostgreSQL 17.12, MySQL 8.0.46) atau tidak disebut sama
   sekali. Versi lain ditolak, bukan diinstal.
2. Install berjalan di blocking thread di bawah satu database
   lock (`state.db`): install + register + start tidak bisa
   disela operasi database lain (termasuk uninstall service
   yang sama). Runtime command (`runtimes.*`) memakai lock-nya
   sendiri dan bisa berjalan selagi install database memegang
   lock-nya.
3. PostgreSQL Windows: unduh zip EDB + `.sha256`-nya,
   verifikasi hash, ekstrak ke temp dir, probe versi,
   `initdb` ke temp data dir lalu rename atomik ke tempatnya
   (pola PR-A: init yang gagal tidak meninggalkan data dir
   setengah jadi). PostgreSQL macOS/Linux: deteksi install
   sistem (Homebrew `postgresql@17`, `/usr/lib/postgresql/17`,
   `/usr/pgsql-17`, lalu PATH); probe `postgres --version`
   dan hanya 17.x yang diterima; bila tidak ada, error
   menyebut perintah install manual. Arsip EDB macOS TIDAK
   dipakai: `.sha256`-nya menjawab 403 di CDN (terverifikasi
   5 Des 2026), dan arsip tanpa checksum penerbit tidak pernah
   diinstal, walau unduhannya sendiri berhasil.
4. MySQL: unduh arsip Oracle + `.asc`-nya,
   verifikasi tanda tangan GPG dengan verifier OpenPGP di
   daemon (`gpg.rs`, kunci `B7B3B788A8D3785C` yang dipin),
   ekstrak, `mysqld --initialize-insecure` ke temp data dir
   lalu rename atomik. Oracle TIDAK menerbitkan SHA-256 untuk
   arsip ini (hanya MD5 + Signature); GPG adalah verifikasi
   yang dipakai, bukan MD5.
5. Port: port katalog (5432/3306) bila bebas, bila tidak port
   bebas lain. Start dicoba sampai 3 kali dengan port segar
   tiap percobaan (pola `projects.serve`); start yang gagal
   menghapus baris registry + definisi service yang percobaan
   itu tulis.
6. Setelah start, readiness di-poll sampai 60 detik:
   `pg_isready` / `mysqladmin ping`, bukan cuma TCP connect
   (server menerima koneksi sebelum siap menjawab query).
   Readiness yang gagal me-rollback install (stop, unregister,
   hapus data dir yang dibuat percobaan ini, plus hapus bin
   hanya untuk install arsip; install sistem tidak menghapus
   binari sistem), jadi service setengah jadi tidak pernah
   tertinggal. Empat pengecualian: data dir yang di-reuse dari
   install sebelumnya dipertahankan; bila rollback registry
   sendiri gagal, error dilaporkan dan file yang terdaftar
   dipertahankan (tidak ada penghapusan dir); bila stop
   gagal, install TIDAK di-rollback sama sekali, service tetap
   terdaftar dan mungkin masih berjalan, error melaporkan log
   untuk diperiksa; dan bila penghapusan dir gagal setelah
   deregistrasi berhasil, install sudah di-rollback tapi
   direktorinya bisa tertinggal, error melaporkannya.

Layout tersimpan: `binary_dir` adalah version root
(`databases/bin/<type>/<version>`, tools di `bin/` di dalamnya)
untuk install arsip; install sistem menyimpan direktori tools
langsung. Uninstall menghapus version root utuh untuk install
arsip, bukan `bin/`-nya saja.

## Kredensial dan keamanan

Login tetap: user `root`, password kosong, loopback saja
(keputusan desain Q5, dev-only). Daemon mengikat 127.0.0.1
dan `db.connection` mengembalikan `note` yang mengatakannya
dengan jelas, supaya tidak ada yang mengira ini setup
produksi. `db.drop` menolak database sistem (`postgres`,
`template0/1`, `mysql`, `information_schema`,
`performance_schema`, `sys`). Nama database divalidasi
sebagai identifier SQL (huruf/`_` di awal, lalu huruf,
angka, `_`, `$`, maks 63 karakter) sebelum mencapai client
command.

## `db.uninstall`

Stop dulu bila berjalan, hapus definisi service + baris
registry + file log. Binary arsip dihapus; binary install
sistem TIDAK dihapus (milik package manager OS). Data dir
dipertahankan kecuali `--delete-data` eksplisit.

## `db.backup` / `db.restore`

Satu database per panggilan (`pg_dump` / `mysqldump` ke
file, `psql` / `mysql` dari file). Target backup tidak boleh
sudah ada (menimpa file pengguna diam-diam bukan backup);
file restore harus ada; database tujuan restore harus sudah
dibuat dulu (`db.create`). Path file harus absolut (daemon
tidak menebak relatif terhadap siapa).

## Autostart

`db.install` menerima `autostart` (default off, opt-in).
Service yang ditandai autostart dijalankan saat daemon boot
oleh task latar: kegagalan dicatat di log, boot tidak pernah
gagal karenanya. Mengubah autostart setelah install berarti
uninstall + install ulang (seperti port).

## Redis (v2, detect-only)

Tidak ada binary resmi Redis (hanya tarball source), jadi
`db.install redis` tidak pernah mengunduh atau menginstal
apa pun: daemon mendeteksi `redis-server` sistem dan
mencatat versi persis yang ditemukan (minimal 7.0;
`redis-server --version` mencetak `v=8.12.1`, parser versi
menerima bentuk itu). Kandidat: Homebrew
(`/opt/homebrew/bin`, `/usr/local/bin`) di macOS,
`/usr/bin` lalu `/usr/local/bin` di Linux, lalu PATH.
Kandidat harus punya `redis-server` DAN `redis-cli`;
kandidat yang kehilangan satu dilewati dan disebut di error
akhir. Bila binary yang ditemukan adalah Valkey compat
(`valkey-compat-redis`, `redis-server --version` mencetak
`Valkey server v=...`), `source` tercatat
`system-manager-valkey` dan tampil begitu di `db.list`.
Windows tidak didukung: `db.install redis` gagal jelas
dengan rute manual (WSL2 + apt, atau Memurai). Daemon tidak
pernah sudo dan tidak pernah `brew install`.

Install menulis `redis.conf` minimal ke data dir
(`<config>/databases/data/redis/`): baris pertama penanda
`# Generated by Universal Herd; edit with care, restart the
service to apply`, lalu `bind 127.0.0.1 -::1`,
`protected-mode yes`, `port 6379` (placeholder),
`dir "<data>"` (dikutip, agar path berisi spasi tidak pecah
menjadi beberapa argumen config), `dbfilename dump.rdb`, `save 3600 1 300 100 60
10000`, `appendonly no`, `daemonize no`. Service dijalankan
dengan file conf itu sebagai argumen pertama, ditambah
override `--port <port> --dir <data>` (argumen menimpa file).
File conf TIDAK pernah ditimpa saat data dir dipakai ulang:
pengguna boleh mengeditnya (maxmemory, AOF) lalu restart.
Mengaktifkan AOF (`appendonly yes`) membuat `db.restore`
ditolak sampai AOF dimatikan: restore hanya mengganti
`dump.rdb`, dan dengan AOF aktif Redis memuat AOF saat startup
dan mengabaikan RDB.
Reuse data dir mensyaratkan `redis.conf` Herd ada di sana
(baris pertama penandanya); data dir tanpa penanda ditolak
seperti cluster PG/MySQL asing.

`db.install redis` menolak `--version` (tidak ada versi yang
dipin; versi deteksi yang dicatat). Readiness adalah
`redis-cli ping` ke `PONG`, bukan cuma TCP connect.
`db.create`/`db.drop` menolak Redis: tidak ada database
bernama. `db.connection` mengembalikan
`redis://127.0.0.1:<port>` dan env `REDIS_HOST`,
`REDIS_PORT`, `REDIS_PASSWORD=` (kosong, bukan `null`;
apakah Laravel memperlakukan keduanya sama masih perlu
verifikasi live, belum terverifikasi: `REDIS_PASSWORD`
kosong vs `null` terhadap Laravel nyata, Redis/Valkey nyata
di macOS/Linux, dan `dump.rdb` dipakai ulang antar major).

## `db.backup` / `db.restore` untuk Redis

Backup: `redis-cli BGSAVE`, tunggu `LASTSAVE` maju melewati
nilai sebelum BGSAVE DAN mtime `dump.rdb` lebih baru dari
instant sesudah BGSAVE diterima (batas 60 detik; `LASTSAVE`
bergranular detik, jadi sebelum BGSAVE daemon menunggu sisa
detik yang berjalan, maksimal 2 detik, agar save baru pasti
jatuh di detik berikutnya). Dua syarat itu perlu: `LASTSAVE`
saja tidak bisa membedakan BGSAVE yang diminta dari save
otomatis yang selesai sesudah pembacaan pertama dan sebelum
BGSAVE diterima; begitu BGSAVE diterima Redis menolak save
latar lain, jadi dump berikutnya yang ditulis pasti dari save
yang diminta. Lalu salin `dump.rdb` ke target (temp + rename,
pola v1). Restore: stop service, ganti `dump.rdb` (file restore
harus diawali magic `REDIS`, diperiksa SEBELUM service
dihentikan; restore ditolak bila `redis.conf` mengaktifkan AOF
— dengan AOF aktif Redis memuat AOF saat startup dan
mengabaikan RDB), start lagi, tunggu readiness. Bila start
dengan dump baru gagal, dump sebelumnya dikembalikan dari
salinan pengaman dan service dijalankan lagi, lalu error
dilaporkan. Keduanya tanpa param `database`: caller yang
mengisinya mendapat error jelas (-32602).

## `db.wire_env` (v2)

Menulis pengaturan koneksi satu service ke `.env` proyek
Laravel: `herd db wire-env <path> postgres --category
database [--database myapp]`, `herd db wire-env <path>
redis --category cache|queue|session`. Kategori menentukan
kunci yang ditulis, dan hanya kunci itu yang disentuh:

| Kategori | Service | Kunci |
|---|---|---|
| `database` | postgres/mysql | `DB_CONNECTION`, `DB_HOST`, `DB_PORT`, `DB_USERNAME`, `DB_PASSWORD`, plus `DB_DATABASE` hanya bila caller menyebut `database` |
| `queue` | redis | `QUEUE_CONNECTION=redis`, `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD` |
| `cache` | redis | `CACHE_STORE=redis`, `CACHE_DRIVER=redis`, `REDIS_*` |
| `session` | redis | `SESSION_DRIVER=redis`, `REDIS_*` |

Aturan (keputusan Q8-Q11): tidak auto-install dan tidak
auto-start. Service harus sudah ter-install (bila belum,
-32602); bila tidak jalan, wiring tetap dilakukan dan hasil
menyebut `services.start` (`running: false`). Kategori
`database` dengan `database` yang disebut dan service yang
jalan membuat database dulu bila belum ada (database yang
sudah ada ditoleransi, error lain menggagalkan wire). Bila
service berhenti, database TIDAK dibuat: `.env` tetap
mendapat `DB_DATABASE` yang menunjuk database yang belum
ada; start service dulu (`services.start`), lalu
`herd db create <name> <database>`.
Proyek harus dikenal daemon (parked depth 3 atau linked)
DAN tampak seperti Laravel (`composer.json` mensyaratkan
`laravel/framework`, atau file `artisan` di root); selain
itu -32602. `DB_DATABASE` tidak pernah ditulis dari default
`connection_info` (`postgres` atau kosong): tanpa param
`database`, nilai `.env` pengguna dibiarkan apa adanya.

Editor `.env` (`env.rs`, murni, tanpa I/O daemon):
berbasis baris, mempertahankan komentar, urutan, dan gaya
quote; awalan `export ` dan kunci telanjang dikenali; kunci
yang dikomentari tidak dihitung. Backup
`.env.universal-herd.bak` diambil sebelum perubahan
pertama dan tidak pernah ditimpa. Tulis atomik (temp +
rename di dir yang sama). File yang tidak ada adalah error,
bukan file yang dibuat. File dengan duplikat kunci target
ditolak (phpdotenv membaca kemunculan pertama di bawah
`createImmutable`, jadi menulis yang kedua diam-diam salah).
Baris yang bukan komentar, baris kosong, atau entri bersih
adalah file malformed dan ditolak; begitu juga byte NUL,
UTF-8 tidak valid, dan carriage return telanjang (phpdotenv
memisah baris di `\r\n`, `\n`, atau `\r`). Nilai unquoted
dengan spasi di tengah (`NOTE=two words`) dan escape
double-quoted yang tidak didukung (`\q`) ditolak juga, karena
phpdotenv menolak keduanya dan wiring yang melaporkan sukses
atas file yang tidak bisa dimuat Laravel adalah bohong. Sebuah
`.env` non-kosong `DB_URL` (kategori `database`) atau
`REDIS_URL` (kategori Redis) menolak wire sebelum database
dibuat: Laravel membiarkan URL itu meng-override host dan port
yang ditulis. `.env` berupa symlink diedit lewat targetnya
bila target itu di dalam proyek, ditolak bila di luar proyek.
Hasil selalu menyebut `php artisan config:clear`: config yang
di-cache mengabaikan perubahan `.env`. Tidak ada
`db.unwire_env`: kembalikan manual dari backup.

## Yang belum ada (v2)

Multi-instance/nama custom,
ubah port langsung, ekstensi PostgreSQL, UI desktop, Docker,
`db.versions`, Windows ARM. MySQL 8.0 sudah end of support
(April 2026) dan 8.0.46 adalah rilis 8.0 terakhir; v1
memakainya atas keputusan Arya 5 Des 2026, bukan karena
Oracle masih merilisnya.
