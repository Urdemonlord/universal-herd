# Daemon managed databases (v1)

Dokumen ini pasangan `managed-db-design.md`: v1 menginstal dan
mengelola PostgreSQL 17 dan MySQL 8.0 sebagai service bernama,
satu instance per tipe. Protocol: **1.10** (naik dari 1.9;
method atau field baru wajib menaikkan versi protokol, bukan
cuma versi aplikasi). Skema 2 ke 3: satu tabel baru
`db_services`.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `db.list` | | `{"databases": [...]}` |
| `db.install` | `type`, `version?`, `autostart?` | `{"name", "type", "version", "port", "pid", "status", "autostart"}` |
| `db.uninstall` | `name`, `delete_data?` | `{"name", "uninstalled": true, "data_removed"}` |
| `db.create` | `name`, `database` | `{"name", "database", "created": true}` |
| `db.drop` | `name`, `database` | `{"name", "database", "dropped": true}` |
| `db.connection` | `name`, `database?` | `{"name", "url", "env", "note"}` |
| `db.backup` | `name`, `database`, `file` | `{"name", "database", "file", "backed_up": true}` |
| `db.restore` | `name`, `database`, `file` | `{"name", "database", "file", "restored": true}` |

Start/stop/logs pakai `services.*` yang sudah ada; nama
service sama dengan nama database service (`postgres`,
`mysql`).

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

## Yang belum ada (v2)

Wiring `.env` per site, Redis, multi-instance/nama custom,
ubah port langsung, ekstensi PostgreSQL, UI desktop, Docker,
`db.versions`, Windows ARM. MySQL 8.0 sudah end of support
(April 2026) dan 8.0.46 adalah rilis 8.0 terakhir; v1
memakainya atas keputusan Arya 5 Des 2026, bukan karena
Oracle masih merilisnya.
