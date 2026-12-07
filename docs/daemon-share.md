# Daemon share (Cloudflare Quick Tunnel, G7)

Dokumen ini pasangan `v0.4.0-design.md` §4 dan §6.1: Cloudflare
Quick Tunnel sebagai cara share site lokal ke internet publik
(satu binary `cloudflared` statis, tanpa akun, URL acak
`trycloudflare.com`), dijalankan daemon sebagai service
`share-<site>` per site, dibaca desktop lewat method `share.*`
baru. Protocol: **1.14** (naik dari 1.13; method atau field baru
wajib menaikkan versi protokol, bukan cuma versi aplikasi).
Skema tetap 3: share hanya hidup di memori daemon, tidak ada
tabel baru.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `share.start` | `site`, `provider?`, `server?`, `subdomain?`, `basic_auth?`, `allowed_mail?` | `{"site", "provider", "url", "dashboard"}` (`dashboard` null untuk cloudflared) |
| `share.stop` | `site` | `{"site", "sharing": false}` |
| `share.list` | | `{"shares": [...]}` (share yang sedang jalan, dari memori daemon) |
| `share.url` | `site` | `{"site", "url"}` (cerminan `herd fetch-share-url`) |
| `share.status` | | `{"provider", "installed", "version"}` (`version` null bila tidak ter-install) |

`share.start` bersifat idempotent: site yang sudah sharing
mengembalikan URL yang sama tanpa spawn tunnel kedua.
`share.stop` juga idempotent: site yang tidak sharing
mengembalikan `{"sharing": false}`.

## `share.start`

Site harus domain yang dikenal daemon (parked atau linked);
domain tak dikenal ditolak -32602. Target tunnel adalah proxy
lokal (desain §4.1), bukan port `php -S` langsung: HTTP
`http://127.0.0.1:80` dengan `--http-host-header <site>`, atau
HTTPS `https://127.0.0.1:443` dengan `--no-tls-verify` bila site
di-secure (CA lokal Herd self-signed). Tanpa Host yang benar,
proxy tidak tahu site mana yang diminta.

Baris perintah tunnel (persis):

```text
cloudflared tunnel --url http://127.0.0.1:80 --http-host-header <site>
  [--no-tls-verify] [--allowed-mail <a> ...]
  --grace-period 1s --no-autoupdate
```

- `--grace-period 1s`: supervisor mengirim SIGTERM lalu SIGKILL
  sesudah grace 3 detik; grace default cloudflared 30 detik
  tidak akan pernah keluar bersih sebelum SIGKILL.
- `--no-autoupdate`: tunnel tidak boleh me-restart sendiri
  dengan versi yang tidak di-pin.

Provision terjadi di dalam `share.start` (tidak ada
`share.install` di kontrak §6.1): binary yang dikelola daemon
dulu (pin 2026.12.0, sudah di-verifikasi), lalu binary sistem
di PATH, lalu unduh asset pin + verifikasi SHA-256. Binary
disimpan di `<config>/cloudflared/cloudflared` (pola
`runtimes/`). Daemon tidak pernah sudo, tidak pernah
`apt`/`brew`.

URL publik dibaca dari log supervisor: cloudflared mencetak
kotak quick tunnel dengan baris
`https://<kata-acak>.trycloudflare.com`; handler memindai
token itu (bukan sleep tetap) sampai 60 detik. Bila proses
keluar sebelum URL muncul, atau URL tidak muncul dalam 60
detik, start gagal dengan pesan yang menyebut path log +
tail-nya, dan tunnel di-stop. Definisi service TETAP
tersimpan bila start gagal (kegagalan start itu transient;
menghancurkan definisi akan memaksa re-provision untuk
coba lagi).

Catatan dari spike S3: rilis 2026.12.0 **tidak menerbitkan file
checksum** (daftar asset API GitHub: 26 asset, tanpa checksum),
jadi tidak ada checksum penerbit yang bisa diverifikasi.
Sebagai gantinya, hash asset per platform dicatat di kode
daemon (linux-amd64:
`55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef`,
dicatat spike S3) dan asset diverifikasi lawan hash itu
sebelum dipakai. Bentuk asset tidak seragam: linux dan windows
adalah binary telanjang, darwin adalah `.tgz` berisi satu file
`cloudflared` di top-level. Tidak ada asset windows-arm64 di
rilis ini, jadi tabel pin hanya 5 platform.

## Menjalankan

Tunnel jalan sebagai supervisor service bernama `share-<site>`
(command absolut, args seperti di atas, kind `"share"`,
workdir data dir). `port: None`: tunnel tidak membuka port
lokal, jadi `healthy()` berarti "proses hidup". Readiness:
URL muncul di log (bukan port, bukan HTTP probe).

Nama service hanya boleh `[a-z0-9-]`, jadi titik di domain
menjadi dash (`myapp.test` → `share-myapp-test`). Dua domain
yang sama sesudah pemetaan itu (`foo.bar.test` vs
`foo-bar.test`) ditangani: bila definisi dengan nama itu sudah
ada, handler membaca arg `--http-host-header`-nya; bila
domainnya sama, itu share yang sama; bila beda, -32602
(tabrakan nama service).

Share hidup di memori daemon saja (Q10): map `shares`
(`site` → URL + waktu mulai) tidak pernah ditulis ke
`state.db`. `system.shutdown` mematikan semua tunnel
(`stop_all`). Crash daemon (SIGKILL) bisa meninggalkan
cloudflared yatim, sama seperti semua service lain; saat
boot, daemon menghapus definisi `share-*` yang tersisa
(best-effort), supaya `services.start` tidak bisa
menghidupkan lagi tunnel yang URL-nya sudah mati.

`share.stop` menghentikan proses DAN menghapus definisi
service + file log supervisor (share yang berhenti tidak
meninggalkan apa pun). Binary tetap di `<config>/cloudflared/`
untuk `share.start` berikutnya (tanpa unduh ulang).

## Provider interface

`ShareProvider { name, start(site, opts) -> {url, dashboard?},
stop(), supports: {subdomain, basic_auth, vite} }` (desain
§4.2). Implementasi Rust-nya tipis: trait hanya menjawab
kapabilitas + membangun argv; lifecycle (spawn, readiness,
stop, log) tetap milik supervisor + handler, supaya PR
follow-up Expose hanya mengisi kapabilitas + argv-nya sendiri
tanpa mengubah method RPC. Cloudflare mengisi `supports`
dengan: subdomain tidak, basic auth tidak, Vite tidak,
`--allowed-mail` ya (butuh cloudflared 2026.9.2+; pin
2026.12.0 memenuhinya).

Param `server` / `subdomain` / `basic_auth` di `share.start`
adalah Expose-only: untuk provider cloudflared ditolak
-32602, bukan diabaikan diam-diam. Provider selain
`cloudflared` ditolak -32602 (`"unknown provider ..."`).
`allowed_mail` menerima string koma-pisah atau array string;
tiap entri harus alamat email (`user@domain`) atau wildcard
domain (`*@example.com`).

## Kredensial dan keamanan

Tidak ada auth default (Q9): siapa pun yang punya URL bisa
mengakses site. `--allowed-mail` adalah opt-in: Cloudflare
meminta PIN sekali pakai lewat email sebelum pengunjung masuk.
Tidak ada auto-share: share hanya eksplisit, dan URL mati
saat tunnel berhenti (URL baru tiap start).

Tidak ada token di PR ini (token Expose adalah follow-up Q11:
file mode 0600 di config dir, tidak pernah di `state.db` /
log). Quick Tunnel punya batas yang dinyatakan Cloudflare:
tanpa jaminan uptime, maks 200 in-flight request per tunnel,
tanpa SSE, hostname berubah tiap tunnel dibuat.

Kesenjangan yang diakui (desain §4.1): cloudflared tidak
menangani Vite dev server seperti Expose (tidak ada rewrite
HMR). Bila `npm run dev` jalan, HMR lewat tunnel butuh
konfigurasi Vite (`server.hmr`) atau berbagi port Vite
terpisah. Dicatat, bukan disembunyikan.

## Desktop

Tab **Share** di samping Projects/Services/Domains/Runtimes,
mengikuti pola G5: satu Tauri command per RPC (pola satu baris
`client::call(...)` di `commands.rs`), fetch saat tab dibuka,
tombol Refresh manual. Isi tab: status cloudflared (provider,
installed, version) + peringatan bahwa URL itu publik; form
`--allowed-mail` opsional (koma-pisah); daftar site dari
`domains.list` + status share + URL publik (Copy URL / Open)
+ tombol Start/Stop per site.

URL adalah teks: dirender sebagai interpolasi teks Svelte,
tidak pernah `{@html}` (aturan G5 §6).

## CLI

```text
herd share <site> [--provider cloudflared] [--server ...] [--subdomain ...]
  [--basic-auth user:pass] [--allowed-mail ...]
herd share stop <site> | herd share list | herd share status
herd fetch-share-url <site>
```

`herd share` tanpa argumen memakai site dari direktori saat
ini (proyek di direktori itu, atau leluhur terdekatnya, lewat
`projects.list`).

## Yang belum ada (v0.4.0)

- Expose sebagai provider kedua (Q7): hanya trait +
  `supports_*` yang disiapkan; tidak ada kode PHAR/token/PHP.
  `server` / `subdomain` / `basic_auth` ditolak sampai
  provider itu ada.
- Named tunnel Cloudflare (butuh akun + domain di DNS
  Cloudflare), follow-up bila Arya memintanya.
- `share.install` / `share.uninstall` (tidak ada di kontrak
  §6.1; provision terjadi di `share.start`, penghapusan
  definisi terjadi di `share.stop`).
- Penanganan Vite HMR, dashboard lokal cloudflared (tidak
  ada; `dashboard: null`).
- Auto-share saat serve (share hanya eksplisit).

## Yang hanya bisa dites live (VPS / mesin nyata)

- URL publik end-to-end (spike S3: BUTUH LIVE): `share.start`
  dari laptop → URL publik dibuka dari HP → halaman site
  tampil. Sandbox tidak bisa: egress proxy memblokir
  `api.trycloudflare.com` dengan 403.
- Host routing: dua site di-share bergantian; tiap URL
  menampilkan site yang benar (bukan placeholder / site lain).
- Site HTTPS: `domains.secure` lalu share → target
  `https://127.0.0.1:443` + `--no-tls-verify` jalan.
- `--allowed-mail`: share dengan satu email → buka URL tanpa
  PIN ditolak, dengan PIN masuk.
- Vite HMR lewat tunnel: catat perilaku (HMR mati / perlu
  config Vite), bukan memperbaiki.
- Stop saat quit: `system.shutdown` mematikan tunnel; URL mati
  sesudahnya. Restart daemon: `share.list` kosong + tidak ada
  definisi `share-*` di store.
- Waktu sampai URL muncul (untuk menyetel timeout 60 detik
  yang sekarang masih tebakan).
- Binary macOS/Windows: hash terverifikasi dari asset unduhan,
  tapi binary tidak pernah dijalankan di sandbox (hanya
  linux-amd64 yang jalan). Ekstrak `.tgz` darwin + `.exe`
  Windows belum dieksekusi end-to-end.
- Verifikasi live mengikuti pola yang sudah ada (live-verify
  workflow, mesin nyata), bukan CI: CI tidak boleh mengunduh
  binary tiap run (tes live `#[ignore]` + env-gated).
