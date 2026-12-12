# Daemon share (Cloudflare Quick Tunnel + Expose, G7)

Dokumen ini pasangan `v0.4.0-design.md` §4 dan §6.1: dua
provider share site lokal ke internet publik. Cloudflare Quick
Tunnel adalah default (satu binary `cloudflared` statis, tanpa
akun, URL acak `trycloudflare.com`). Expose (expose.dev)
adalah provider kedua (Q7): client PHP PHAR + token akun,
subdomain tetap / basic auth di plan Pro; Vite HMR adalah fitur client, gerbang plan-nya belum terverifikasi. Keduanya
dijalankan daemon sebagai service `share-<site>` per site,
dibaca desktop lewat method `share.*`. Protocol: **1.16**
(1.14 untuk `share.*`, 1.16 untuk provider Expose +
`share.set_token` + bentuk `share.status` per provider;
method atau field baru wajib menaikkan versi protokol, bukan
cuma versi aplikasi). Skema tetap 3: share hanya hidup di
memori daemon, tidak ada tabel baru. Token Expose adalah
file, bukan baris database.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `share.start` | `site`, `provider?`, `server?`, `subdomain?`, `basic_auth?`, `allowed_mail?` | `{"site", "provider", "url", "dashboard"}` (`dashboard` null untuk cloudflared) |
| `share.stop` | `site` | `{"site", "sharing": false}` |
| `share.list` | | `{"shares": [...]}` (share yang sedang jalan, dari memori daemon) |
| `share.url` | `site` | `{"site", "url"}` (cerminan `herd fetch-share-url`) |
| `share.status` | | `{"cloudflared": {"installed", "version"}, "expose": {"installed", "version", "token_set"}}` (`version` null bila tidak ter-install; status tidak mengunduh apa pun) |
| `share.set_token` | `token` | `{"stored", "token_set"}` (token kosong menghapus; token tidak pernah dibalas) |

`share.start` bersifat idempotent: site yang sudah sharing
mengembalikan URL yang sama tanpa spawn tunnel kedua,
provider apa pun yang diminta (record menyebut provider yang
sedang jalan). `share.stop` juga idempotent: site yang tidak
sharing mengembalikan `{"sharing": false}`.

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
ada, handler membaca site-nya dari argv (arg
`--http-host-header` untuk cloudflared, target
`http(s)://<site>` untuk expose); bila domainnya sama, itu
share yang sama; bila beda, -32602 (tabrakan nama service).
Definisi dari provider lain diganti, bukan dipakai ulang.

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
stop, log) tetap milik supervisor + handler. Cloudflare
mengisi `supports` dengan: subdomain tidak, basic auth tidak,
Vite tidak, `--allowed-mail` ya (butuh cloudflared 2026.9.2+;
pin 2026.12.0 memenuhinya). Expose mengisi: subdomain ya,
basic auth ya, Vite ya, allowed-mail tidak.

Param `server` / `subdomain` / `basic_auth` di `share.start`
adalah Expose-only: untuk provider cloudflared ditolak
-32602, bukan diabaikan diam-diam. `allowed_mail` sebaliknya
cloudflared-only: untuk provider expose ditolak -32602.
Provider selain `cloudflared` / `expose` ditolak -32602 dan
pesannya menyebut keduanya. Nilai `subdomain` / `server`
harus pola label aman (huruf kecil, angka, dash, tidak diawali
atau diakhiri dash); `basic_auth` harus `user:pass` dengan
keduanya tidak kosong. `allowed_mail` menerima string
koma-pisah atau array string; tiap entri harus alamat email
(`user@domain`) atau wildcard domain (`*@example.com`).

## Expose

Provider Expose menjalankan client resmi Expose 3.2.4 (PHAR
PHP, butuh PHP >= 8.2). Provision pola cloudflared: PHAR
terkelola di `<config>/expose/expose.phar` dulu (pin versi +
SHA-256 di kode; penerbit tidak menerbitkan checksum, hash
dihitung dari PHAR tag 3.2.4 dan diverifikasi jalan di PHP
8.3.6), lalu binary `expose` sistem di PATH, lalu unduh PHAR
pin dari repo `exposedev/expose` + verifikasi SHA-256. Unduh
hanya saat `share.start` expose pertama; `share.status`
tidak mengunduh. PHP dipilih dari resolusi runtime yang ada
(pin proyek, default global, sistem) dan wajib >= 8.2;
error-nya menyebut versi yang ketemu. Ekstensi PHP yang
dipakai client tapi tidak dinyatakan di composer.json-nya:
`dom` dan `pdo_sqlite` (dashboard lokal). Bila PHP tidak
punya keduanya, client keluar dengan error dan log
menyebutnya.

Token wajib sebelum spawn. Tanpa token, client resmi memulai
alur login browser dan polling menunggu (terbukti di
sandbox), jadi daemon menolak lebih dulu dengan error yang
menyebut `herd share token` / Settings. Token disimpan lewat
`share.set_token` ke `<config>/expose-token` (mode 0600 di Unix, ACL owner-only di Windows),
tidak pernah masuk `state.db`, tidak pernah di-log, tidak
pernah dibalas RPC. Token diteruskan ke client lewat file
config terisolasi `<config>/expose/.expose.php` (mode 0600 di Unix, ACL owner-only di Windows,
dibuat ulang dari token tiap start; client membaca
`.expose.php` di direktori kerjanya, dan workdir service
adalah `<config>/expose/`). Config Expose pribadi user
(`~/.expose/config.php`) tidak disentuh. Token tidak pernah
lewat argv.

Baris perintah (persis):

```text
php <config>/expose/expose.phar share http://<site>
  [--subdomain=<label>] [--server=<label>]
  [--basicAuth=<user:pass>] --no-interaction --no-ansi
```

Site yang di-secure memakai target `https://<site>` (client
tidak memverifikasi TLS lokal, jadi CA self-signed Herd
aman). Client me-resolve `<site>` lewat DNS lokal Herd dan
menyambung ke proxy dengan Host site itu, sama seperti
browser lokal. `--basicAuth` memang lewat argv (client tidak
menyediakan jalur file untuk share target URL; `expose.yml`
hanya untuk `share-cwd`), jadi password basic auth terlihat
di `ps` dan di args definisi service selama share jalan;
`share.stop` menghapus definisi itu. Itu batas yang diakui,
bukan disembunyikan.

URL publik dibaca dari tabel koneksi yang dicetak client
(baris `Public URL`, `Dashboard`, `Shared site`; kode ANSI
dibuang sebelum parse). Dashboard lokal client di
`http://127.0.0.1:4040` (port bebas pertama dari 4040,
bind 0.0.0.0 oleh client) dibalas sebagai `dashboard` di
hasil `share.start`.

Plan: Hobby gratis memberi subdomain acak, koneksi
time-limited, satu server EU (`server: "free"` adalah
default config yang dibuat Herd, sama seperti setup token
gratis client sendiri). Subdomain tetap, pilihan server,
dan custom domain adalah Pro. Bila plan menolak subdomain
atau server yang diminta, client keluar dengan error server
dan `share.start` gagal menyebut log; pesan persisnya belum
terverifikasi live (butuh token akun nyata). Basic auth
ditegakkan di client; apakah server juga menggerbanginya per
plan belum terverifikasi live.

## Kredensial dan keamanan

Tidak ada auth default (Q9): siapa pun yang punya URL bisa
mengakses site. `--allowed-mail` adalah opt-in: Cloudflare
meminta PIN sekali pakai lewat email sebelum pengunjung masuk.
Tidak ada auto-share: share hanya eksplisit, dan URL mati
saat tunnel berhenti (URL baru tiap start).

Token Expose mengikuti Q11: file mode 0600 di Unix dan ACL owner-only di Windows, di config dir,
tidak pernah di `state.db` / log / argv (lihat bagian
Expose). Quick Tunnel punya batas yang dinyatakan Cloudflare:
tanpa jaminan uptime, maks 200 in-flight request per tunnel,
tanpa SSE, hostname berubah tiap tunnel dibuat.

Kesenjangan yang diakui (desain §4.1): cloudflared tidak
menangani Vite dev server seperti Expose (tidak ada rewrite
HMR). Bila `npm run dev` jalan, HMR lewat tunnel butuh
konfigurasi Vite (`server.hmr`) atau berbagi port Vite
terpisah, atau share lewat provider expose (client Expose
mendeteksi Vite dari config Valet site itu). Dicatat, bukan
disembunyikan.

## Desktop

Tab **Share** di samping Projects/Services/Domains/Runtimes,
mengikuti pola G5: satu Tauri command per RPC (pola satu baris
`client::call(...)` di `commands.rs`), fetch saat tab dibuka,
tombol Refresh manual. Isi tab: status kedua provider
(installed, version, token tersimpan) + peringatan bahwa URL
itu publik; pilihan provider + form opsional per provider
(`--allowed-mail` untuk cloudflared; server/subdomain/basic
auth + token untuk expose); daftar site dari `domains.list`
+ status share + URL publik (Copy URL / Open) + tombol
Start/Stop per site.

URL adalah teks: dirender sebagai interpolasi teks Svelte,
tidak pernah `{@html}` (aturan G5 §6).

## CLI

```text
herd share <site> [--provider cloudflared|expose] [--server ...]
  [--subdomain ...] [--basic-auth user:pass] [--allowed-mail ...]
herd share stop <site> | herd share list | herd share status
herd share token <TOKEN> | herd share token --clear
herd fetch-share-url <site>
```

`herd share` tanpa argumen memakai site dari direktori saat
ini (proyek di direktori itu, atau leluhur terdekatnya, lewat
`projects.list`). Token yang diketik sebagai argumen
`herd share token <TOKEN>` masuk shell history; field token di
desktop adalah jalur tanpa history.

## Yang belum ada

- Custom domain Expose (`--domain`, plan Pro) dan
  `--magic-auth`: tidak diekspos RPC di putaran ini.
- Named tunnel Cloudflare (butuh akun + domain di DNS
  Cloudflare), follow-up bila Arya memintanya.
- `share.install` / `share.uninstall` (tidak ada di kontrak
  §6.1; provision terjadi di `share.start`, penghapusan
  definisi terjadi di `share.stop`).
- Penanganan Vite HMR untuk cloudflared, dashboard lokal
  cloudflared (tidak ada; `dashboard: null`).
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
- Expose end-to-end: token akun nyata (Hobby dulu) →
  `herd share token` → `share.start` provider expose → URL
  publik dibuka dari HP → halaman site tampil, dashboard
  4040 bisa dibuka. Sandbox tidak bisa: tidak ada token, dan
  egress proxy memutus handshake TLS ke server Expose
  (terbukti: client mencetak "Could not connect to the
  server." lalu keluar 1). Juga belum terverifikasi live:
  penolakan subdomain/server di plan Hobby + pesan errornya,
  gerbang basic auth per plan, Vite HMR lewat expose, site
  HTTPS lewat expose, waktu sampai URL muncul.
- Binary macOS/Windows: hash terverifikasi dari asset unduhan,
  tapi binary tidak pernah dijalankan di sandbox (hanya
  linux-amd64 yang jalan). Ekstrak `.tgz` darwin + `.exe`
  Windows belum dieksekusi end-to-end.
- Verifikasi live mengikuti pola yang sudah ada (live-verify
  workflow, mesin nyata), bukan CI: CI tidak boleh mengunduh
  binary tiap run (tes live `#[ignore]` + env-gated).
