# DB admin UI (Adminer)

Protokol 1.20. Adminer 6.3.2 satu file PHP, jalan di
loopback 8081 untuk database managed MySQL dan
PostgreSQL. SQLite belum, v1 dua engine itu saja.

## Kenapa ada user `herd_admin`

Adminer menolak login tanpa password. Database managed
Herd root-nya password kosong di loopback. Herd tidak
mengubah root, supaya proyek yang sudah wire `.env`
tetap jalan. Herd membuat user khusus `herd_admin`
dengan password ter-generate.

- MySQL: `CREATE USER IF NOT EXISTS
  'herd_admin'@'127.0.0.1'`, lalu `ALTER USER` dengan
  password yang sama, lalu `GRANT ALL PRIVILEGES ON *.*`
  dengan grant option.
- PostgreSQL: role `herd_admin` login superuser, dibuat
  bila belum ada, lalu `ALTER ROLE` password-nya.
- SQL dikirim lewat stdin client database, tidak pernah
  lewat argv. Password tidak masuk `ps`, log, atau
  `state.db`.
- Password dibuat sekali, disimpan
  `<config>/db-admin-password`, mode 0600 di Unix, ACL owner-only di Windows. Bertahan
  uninstall tanpa `delete_data` dan reinstall. Bila file
  hilang, password baru dibuat dan user di-reset ke nilai
  baru pada start berikutnya. Root kosong membuat reset
  selalu mungkin.
- `wire_env` proyek tidak berubah. Password admin bukan
  kredensial aplikasi.

User dibuat saat `db.admin_install` dan setiap
`db.admin_start`, untuk database yang sedang jalan.
Database yang berhenti dilewati. Status menyebut
`user_ready` per database. Database yang start sesudah
Adminer mendapat user-nya pada Open berikutnya, karena
Open memanggil start lagi.

## Install dan server

File Adminer ter-pin versi dan SHA-256 dari digest asset
rilis GitHub `vrana/adminer` v6.3.2, build English.
Unduh saat install, simpan `<config>/adminer/index.php`.
File lama yang tidak cocok hash pin tidak pernah
disajikan, diganti unduhan terverifikasi.

Server `php -S 127.0.0.1:8081` dengan PHP ter-resolve
pola serve, supervisor yang sudah ada. Port bentrok
dilaporkan jujur dengan log tail, tidak diam-diam pindah
port. Readiness cek port dan proses anak masih hidup.

Adminer butuh ekstensi PHP `mysqli` untuk MySQL dan
`pgsql` untuk PostgreSQL. Install melaporkan ekstensi
yang dimiliki PHP ter-resolve di `php_extensions`. PHP
tanpa ekstensi itu tidak bisa login ke engine tersebut.

Adminer tidak autostart bersama daemon. Start saat
dibuka, stop manual.

## Login

Auto-login POST dari desktop tidak bisa. Form login
Adminer memakai token CSRF, dan `verify_token` di file
Adminer mensyaratkan `Sec-Fetch-Site` same-origin.
POST dari webview desktop ditolak.

Alur jujurnya: Open membuka halaman login terisi server
dan user `herd_admin`. Password tidak pernah di URL.
Tempel password dari tombol Reveal di desktop, atau
`herd db admin config` di CLI.

- MySQL: `http://127.0.0.1:8081/?server=127.0.0.1:3306&username=herd_admin`
- PostgreSQL: `http://127.0.0.1:8081/?pgsql=127.0.0.1:5432&username=herd_admin`

## RPC dan CLI

- `db.admin_install`, `db.admin_uninstall`,
  `db.admin_start`, `db.admin_stop`, `db.admin_status`,
  `db.admin_config`. Password hanya keluar lewat
  `db.admin_config`. Semua handler yang menyentuh secret
  memegang managed lock.
- CLI: `herd db admin install|uninstall|start|stop|status|config`.
- Desktop: kartu DB Admin di tab Services, Open per
  database, Reveal eksplisit, dibersihkan saat disconnect
  dan pindah tab.

## Batas jujur

Ini alat pengembangan lokal di loopback. Root database
tetap password kosong, dan `pg_hba.conf` managed trust
loopback, jadi proses lokal lain bisa masuk tanpa
password. Itu status quo Herd, bukan regresi fitur ini.
Jangan expose port 8081, 3306, atau 5432 ke jaringan.
