# Daemon mail (Mailpit SMTP sink, G6)

Dokumen ini pasangan `v0.4.0-design.md` §3 dan §6.1: Mailpit
sebagai SMTP sink lokal (satu binary Go statis, MIT), dijalankan
daemon sebagai service bernama `mailpit`, dibaca desktop lewat
REST API-nya via method `mail.*` baru. Protocol: **1.13** (naik
dari 1.12; method atau field baru wajib menaikkan versi
protokol, bukan cuma versi aplikasi). Skema tetap 3: Mailpit
memiliki SQLite-nya sendiri, tidak ada tabel baru.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `mail.install` | | `{"version", "source", "path"}` |
| `mail.uninstall` | `delete_data?` | `{"removed": true}` |
| `mail.start` / `mail.stop` | | `{"running": bool}` |
| `mail.status` | | `{"installed", "running", "smtp_port", "ui_port", "messages"}` (`messages` null bila tidak jalan) |
| `mail.list` | `limit?`, `start?`, `query?` | `{"total", "messages": [...]}` |
| `mail.get` | `id` | `{...message...}` (objek message Mailpit apa adanya) |
| `mail.delete` | `id` | `{"deleted": true}` |
| `mail.delete_all` | | `{"deleted": N}` |
| `mail.config` | | `{"host", "smtp_port", "ui_port", "env": [...]}` |
| `mail.wire_env` | `path`, `username?` | `{"path", "keys", "backup"}` |

`mail.list` memproksi `GET /api/v1/messages` / `/search` Mailpit;
objek message adalah bentuk Mailpit apa adanya: `ID`, `From`,
`To`, `Subject`, `Created`, `Size`, `Attachments`, `Read`,
`Tags`, `Username`. Isi pesan (`mail.get`) membawa `Text` dan
`HTML` dari Mailpit; panel desktop menampilkan teks dulu, dan
bila tidak ada teks menampilkan HTML sebagai teks (tidak pernah
dirender sebagai HTML).

## `mail.install`

Unduh rilis Mailpit yang di-pin (v1.33.1) dari
`github.com/axllent/mailpit/releases`, verifikasi SHA-256
tarball lawan hash yang di-pin di kode daemon **sebelum**
dipakai, simpan di `<config>/mailpit/mailpit` (pola
`runtimes/`). Bila binary sudah ada di PATH (mis.
`brew install mailpit`), `mail.install` boleh memakai yang
itu dan mencatat `source: system` (pola
`db_services.source`). Daemon tidak pernah sudo, tidak pernah
`apt`/`brew`.

Catatan dari spike S2: rilis v1.33.1 **tidak menerbitkan file
checksum** (daftar asset API GitHub: 8 asset, hanya
tarball/zip, tanpa checksum), jadi tidak ada checksum
penerbit yang bisa diverifikasi. Sebagai gantinya, hash
tarball per platform dicatat di kode daemon (linux-amd64:
`84d7fe375ebef25df26758984dc0d5d5e17d8c0734cb2e77be7873b14ab51716`,
dicatat spike S2) dan tarball diverifikasi lawan hash itu
sebelum dipakai.

## Menjalankan

Mailpit jalan sebagai supervisor service bernama `mailpit`
(command absolut, args `--smtp 127.0.0.1:2525 --listen
127.0.0.1:8025 --database <config>/mailpit/mailpit.db --max 500
--smtp-auth-accept-any --smtp-auth-allow-insecure
--tags-username`, workdir data dir). Loopback saja di kedua
port. Readiness: `GET /livez` 200 (Mailpit sendiri
menyediakannya, tanpa kredensial).

Flag yang dipelajari spike S2: `--max-messages` tidak ada, flag
benar `-m`/`--max` (default 500);
`--smtp-auth-accept-any` butuh `--smtp-auth-allow-insecure`
untuk auth plaintext (loopback, tanpa TLS); `--tags-username`
menandai tiap pesan dengan username auth.

Autostart: **default ON** (keputusan desain Q1, beda dari db
yang opt-in): sink yang mati membuat `Mail::send` aplikasi
gagal keras (connection refused) dan developer bingung; Herd
menjalankan mail server-nya bersama aplikasi.

Port bentrok: instance kedua di port sama keluar dengan error
jelas `listen tcp 127.0.0.1:2525: bind: address already in
use` (terbukti spike S4). Stop bersih: SIGTERM, keluar rc=0.

## Kredensial dan keamanan

SMTP loopback saja, tanpa TLS, auth accept-any dengan password
kosong (dev-only, bukan setup produksi). Mailpit tidak pernah
mengirim mail ke dunia luar: ia menyimpan semuanya ke SQLite-nya
sendiri.

Satu inbox bersama + search/tag di v0.4.0 (keputusan desain
Q2): permukaan API Mailpit tidak punya pengelompokan inbox per
proyek. Username auth SMTP tersimpan di kolom
`mailbox.Metadata` sebagai JSON (`{"Username": ...}`) dan
sebagai tag lewat `--tags-username`; filter per aplikasi jalan
lewat search `tag:<app-name>` atau lewat baca Metadata JSON.
Tidak ada query SQL `WHERE Username = ...`.

## `mail.uninstall`

Stop dulu bila berjalan, hapus definisi service + file log
supervisor (`mailpit.log`). Binary dihapus hanya bila
di-download daemon; binary sistem di PATH dipertahankan.
SQLite Mailpit dipertahankan kecuali `--delete-data`
eksplisit (`herd mail uninstall --delete-data`).

## `mail.list` / `mail.get` / `mail.delete` / `mail.delete_all`

Proksi REST API Mailpit dari loopback. `mail.list` memakai
`limit` (default 50 di Mailpit), `start` (offset halaman), dan
`query` (search teks Mailpit, atau `tag:<nama>` untuk filter
per aplikasi). `mail.delete_all` adalah tombol "Delete all" ala
Herd; hasilnya `{"deleted": N}`.

Retensi: 500 pesan terakhir (default Mailpit, keputusan desain
Q4). Tidak ada pengaturan retensi di v0.4.0; "Delete all"
menutup kasus ribuan mail nyasar.

## `mail.config`

Cerminan `herd mail:config` Herd: host, port SMTP, port UI, dan
nilai `.env` untuk aplikasi:

```text
MAIL_MAILER=smtp
MAIL_HOST=127.0.0.1
MAIL_PORT=2525
MAIL_USERNAME=<app-name>
MAIL_PASSWORD=
```

`MAIL_USERNAME=<app-name>` adalah placeholder, bukan nilai
jadi: ganti dengan `APP_NAME` proyek, atau pakai
`mail.wire_env` yang mengisinya dari `APP_NAME` secara
otomatis. `MAIL_PASSWORD` kosong: Mailpit accept-any menerima
password kosong (terbukti lewat SMTP mentah di spike S2).

## `mail.wire_env`

Menulis pengaturan SMTP Mailpit ke `.env` proyek Laravel:
`herd mail wire-env <path> [--username NAME]`. Semantik sama
dengan `db.wire_env` persis (keputusan desain Q6, Q9 desain DB
v2): timpa kunci kategori saja, backup
`.env.universal-herd.bak` sebelum perubahan pertama (jangan
timpa yang sudah ada), tulis atomik temp+rename, edit berbasis
baris, `.env` hilang berarti error, duplikat kunci target
berarti tolak, hanya proyek dikenal + Laravel. Kunci:

| Kunci | Nilai |
|---|---|
| `MAIL_MAILER` | `smtp` |
| `MAIL_HOST` | `127.0.0.1` |
| `MAIL_PORT` | `2525` |
| `MAIL_USERNAME` | `APP_NAME` proyek, atau `--username` bila disebut |
| `MAIL_PASSWORD` | (kosong) |

Tidak auto-install dan tidak auto-start. Hasil selalu menyebut
`php artisan config:clear`: config yang di-cache mengabaikan
perubahan `.env`. Tidak ada `mail.unwire_env`: kembalikan
manual dari backup.

## Desktop

Tab **Mail** di samping Projects/Services/Domains/Runtimes,
mengikuti pola G5: satu Tauri command per RPC (pola satu baris
`client::call(...)` di `commands.rs`), fetch saat tab dibuka,
tombol Refresh manual. Isi tab: status Mailpit +
Install/Start/Stop/Uninstall + "Open in browser" (web UI
Mailpit di `http://127.0.0.1:8025`, jalan keluar sekunder Q5);
daftar pesan (From, To, Subject, waktu, jumlah attachment,
tag/username) + search box + klik baris membuka detail; detail
pesan (header, isi teks, daftar attachment berupa nama file
saja, tombol Delete + Delete all dengan konfirmasi); panel
`mail.config` + form wire-env.

Konten mail adalah teks tidak tepercaya: dirender sebagai
interpolasi teks Svelte, tidak pernah `{@html}` (aturan G5 §6).
Isi HTML pesan ditampilkan sebagai teks, bukan dirender.

## Yang belum ada (v0.4.0)

- Unduh attachment dari panel desktop: **tidak ada
  `mail.attachment` di PR ini.** Panel hanya menampilkan nama
  file attachment; unduh lewat "Open in browser" (web UI
  Mailpit). Method download attachment adalah follow-up.
- Inbox per proyek (Q2): satu inbox + search/tag saja.
- Pengaturan retensi (`max_messages` sebagai opsi config).
- `mail.versions`, multi-instance, Docker.
- TLS di SMTP (Mailpit mendukung TLS opsional, default mati;
  di luar v0.4.0: tidak ada opsi TLS di Herd).

## Yang hanya bisa dites live (macOS / Linux nyata / Windows)

- Nilai `.env` lawan Laravel nyata (spike S2: BUTUH LIVE):
  yang terbukti adalah nilai transport (host 127.0.0.1, port
  2525, username dari `APP_NAME`, password kosong, accept-any)
  jalan lewat SMTP mentah. Yang belum terbukti: mailer Laravel
  kirim username itu sebagai username SMTP dan password kosong
  diterima transport Laravel. Butuh: mesin nyata + PHP +
  aplikasi Laravel.
- Mail end-to-end: aplikasi Laravel nyata kirim mail
  (pendaftaran + reset password) → tampil di inbox →
  `mail.wire_env` + `APP_NAME` sebagai username → attachment
  dibuka → delete-all.
- Tiga OS untuk binary Mailpit (terutama Windows: `.exe`).
- Verifikasi live mengikuti pola yang sudah ada (live-verify
  workflow, mesin nyata), bukan CI: CI tidak punya PHP/Laravel
  dan tidak boleh mengunduh binary tiap run.
