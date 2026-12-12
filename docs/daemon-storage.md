# Daemon storage (MinIO-compatible object storage)

Object storage kompatibel S3 dan MinIO, dijalankan daemon
sebagai service bernama `minio`. API di `127.0.0.1:9000`,
console di `127.0.0.1:9001`. Protocol: **1.19**. Skema
tetap 4, tidak ada tabel baru.

## Kenapa binary-nya Silo, bukan MinIO

MinIO menghentikan distribusi community. Repo
`minio/minio` diarsipkan dan semua path community
`dl.min.io` menjawab 410 Gone, terverifikasi 12 Des 2026.
Daemon memakai Silo, fork community PGSTY dari server
MinIO open-source, lisensi AGPL-3.0. Perintah `server`,
env `MINIO_ROOT_USER` dan `MINIO_ROOT_PASSWORD`, format
data di disk, dan console sama. Nama service dan kontrak
`.env` tetap MinIO karena itu yang dikenal proyek Laravel.
`storage.status` menyebut engine-nya secara jujur.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `storage.install` | | `{"version", "source", "path", "api_port", "console_port"}` |
| `storage.uninstall` | `delete_data?` | `{"removed": true}` |
| `storage.start` / `storage.stop` | | `{"running": bool}` |
| `storage.status` | | `{"installed", "running", "api_port", "console_port", "endpoint", "console", "version", "engine"}` |
| `storage.config` | | `{"endpoint", "console", "api_port", "console_port", "bucket", "env": [...]}` |
| `storage.wire_env` | `path` | `{"path", "keys", "backup", "note"}` |

## `storage.install`

Binary yang di-pin adalah Silo
`RELEASE.2026-12-07T07-00-00Z` dari
`github.com/pgsty/silo/releases`. SHA-256 per platform
di-pin di kode daemon dari digest asset GitHub. Hash
linux-amd64 dikonfirmasi dengan unduhan dan hash lokal
pada 12 Des 2026. Urutan sumber: binary managed yang
sudah ada di `<config>/minio/`, lalu binary `silo` atau
`minio` di PATH, lalu unduhan terverifikasi.

Root credentials dibuat lokal saat install. Credentials
disimpan di `<config>/minio/credentials`, mode 0600 di Unix, ACL owner-only di Windows.
Credentials tidak pernah masuk `state.db` dan tidak
pernah masuk log. Credentials diberikan ke proses anak
lewat env saat start. Credentials keluar dari daemon
hanya lewat `storage.config` dan `storage.wire_env`.
Credentials bertahan melewati uninstall tanpa
`delete_data` dan reinstall.

## `storage.start`

Readiness adalah `GET /minio/health/live` 200, ditunggu
sampai 30 detik. Start gagal mempertahankan install.
Service yang sudah terinstall jalan otomatis bersama
daemon, sama seperti Mail. Data di
`<config>/minio/data`.

## `storage.wire_env`

Menulis kunci disk S3 Laravel ke `.env` proyek Laravel
yang dikenal daemon: `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION=us-east-1`,
`AWS_BUCKET=herd`, `AWS_ENDPOINT=http://127.0.0.1:9000`,
`AWS_USE_PATH_STYLE_ENDPOINT=true`. Pola sama
`mail.wire_env`: backup sekali, tulis atomik, kunci lain
tidak disentuh. Install tidak wajib. Bucket `herd` tidak
dibuat otomatis. Buat bucket di console sebelum aplikasi
menulis object.

## Batas jujur

Ini service pengembangan lokal di loopback, satu node,
tanpa TLS. Root credentials adalah akses penuh. Jangan
expose port 9000 atau 9001 ke jaringan. Untuk produksi
pakai object storage sungguhan.
