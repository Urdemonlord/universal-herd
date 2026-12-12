# Daemon search (Meilisearch)

Meilisearch sebagai search engine lokal, dijalankan daemon
sebagai service bernama `meilisearch` di `127.0.0.1:7700`.
Protocol: **1.19**. Skema tetap 4, tidak ada tabel baru.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `search.install` | | `{"version", "source", "path", "port"}` |
| `search.uninstall` | `delete_data?` | `{"removed": true}` |
| `search.start` / `search.stop` | | `{"running": bool}` |
| `search.status` | | `{"installed", "running", "port", "host", "version"}` |
| `search.config` | | `{"host", "port", "env": [...]}` |
| `search.wire_env` | `path` | `{"path", "keys", "backup", "note"}` |

## `search.install`

Binary yang di-pin adalah Meilisearch v1.60.1 dari
`github.com/meilisearch/meilisearch/releases`. SHA-256 per
platform di-pin di kode daemon dari digest asset GitHub.
Hash linux-amd64 dikonfirmasi dengan unduhan dan hash lokal
pada 12 Des 2026. Asset enterprise tidak pernah dipakai.
Urutan sumber: binary managed yang sudah ada di
`<config>/meilisearch/`, lalu binary `meilisearch` di PATH,
lalu unduhan terverifikasi. Binary sekitar 356 MB.

Master key dibuat lokal saat install. Key disimpan di
`<config>/meilisearch/master-key`, mode 0600 di Unix, ACL owner-only di Windows. Key tidak
pernah masuk `state.db` dan tidak pernah masuk log. Key
diberikan ke proses anak lewat env `MEILI_MASTER_KEY` saat
start, tidak pernah lewat argv. Key keluar dari daemon
hanya lewat `search.config` dan `search.wire_env`. Key
bertahan melewati uninstall tanpa `delete_data` dan
reinstall, jadi `.env` proyek yang sudah di-wire tetap
valid.

## `search.start`

Proses jalan dengan `--env production` dan
`--no-analytics`. Readiness adalah `GET /health` 200,
ditunggu sampai 30 detik. Start gagal mempertahankan
install. Service yang sudah terinstall jalan otomatis
bersama daemon, sama seperti Mail.

## `search.wire_env`

Menulis `MEILISEARCH_HOST=http://127.0.0.1:7700` dan
`MEILISEARCH_KEY` ke `.env` proyek Laravel yang dikenal
daemon. Pola sama `mail.wire_env`: backup sekali, tulis
atomik, kunci lain tidak disentuh. Install tidak wajib.
Key dibuat bila belum ada, jadi nilai yang di-wire sama
dengan service saat nanti diinstall.

## Batas jujur

Ini service pengembangan lokal di loopback. Master key
adalah satu-satunya auth. Jangan expose port 7700 ke
jaringan tanpa reverse proxy dan TLS sendiri. Index
disimpan di `<config>/meilisearch/data.ms`.
