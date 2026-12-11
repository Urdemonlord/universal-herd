# Daemon runtime provisioning (PR-C: serve)

Dokumen ini pasangan `runtime-provisioning-design.md`: PR-A
(install + registry) dan PR-B (defaults + resolution) sudah
jalan; PR ini menutup ketiganya dengan serve per site dan
`herd php` / `herd composer`. Protocol: **1.9** (naik dari
1.8; method atau field baru wajib menaikkan versi protokol,
bukan cuma versi aplikasi). Skema tetap 2: tidak ada tabel
baru, serve hanya menambah baris `services` lewat
`add_service` yang sudah ada.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `projects.serve` | `path` | `{"path", "domain", "url", "port", "runtime", "version", "note"}` |
| `projects.unserve` | `path` | `{"path", "serving": false}` |

`projects.list` diperkaya: tiap proyek mendapat field
`"serving"`, `null` atau `{"port": N}`, turunan dari service
yang berjalan, bukan field state baru.

Generic serve (protocol 1.17, skema 4): proyek Node.js
di-serve dengan `npm run dev` atau `npm run start` dari
script `package.json`, proyek Python dari penanda di root
proyek. Bagian di bawah menjelaskan jalurnya.
Hasil serve generic membawa field `command` dan `port`, plus
`warning` bila proses hidup tapi tidak menerima koneksi di
port dalam 30 detik. `projects.list` menambah field
`serve_command` untuk proyek Node.js dan Python, `null`
untuk kind lain dan bila perintah tidak ada. `services.list` menambah field
`env`. Skema 4 menambah kolom `env` di tabel `services`;
definisi lama bermigrasi dengan env kosong.

## `projects.serve`

1. Proyek harus dikenal (cek yang sama dengan
   `projects.set_runtime`) DAN punya domain (link menang, lalu
   auto-domain). Proyek bersarang tanpa domain ditolak dengan
   pesan yang menyebut `projects.link`.
2. Serve bercabang per kind proyek: PHP, Node.js, dan Python.
   Kind lain ditolak dengan menyebut kind-nya. Pin ke runtime
   yang tidak cocok kind ditolak dengan jelas; tanpa
   penolakan ini pin akan diabaikan diam-diam karena resolver
   memfilter pin per runtime.
3. PHP di-resolve mengikuti §4.4 (pin php -> default php ->
   sistem php), pola yang sama dengan `runtimes.which`:
   deteksi PATH-only + companion, resolve di blocking thread.
   Pin diputuskan oleh proyek terdekat yang dikenal
   (`pin_for_nearest_project`): walk berhenti di
   proyek dikenal pertama di atas path dan memakai pin
   exact-nya, jadi serve dan `which` tidak pernah divergen
   lagi. Bila tidak ada PHP, error resolver sendiri yang
   menyebut `runtimes.install`.
4. Daemon mensintesis `ServiceDef` kind `"php"` bernama
   `php-<domain>` dengan domain di-escape (`-` -> `--`, `.` -> `-0`, supaya injektif; nama service hanya
   mengizinkan `a-z, 0-9, '-'`), lalu `add_service` +
   `Supervisor::start`. Bila start gagal, definisi dihapus
   lagi supaya serve yang gagal tidak meninggalkan definisi
   mati, begitu pula router sintesis yang ditulis untuk
   percobaan itu. Serve kedua selagi berjalan ditolak
   ("already serving", beserta portnya).
5. Port dialokasi dengan bind 127.0.0.1:0 lalu dilepas; bila
   start gagal, ulangi dengan port baru, maks 3 percobaan
   total, lalu kembalikan error terakhir (desain §6.1; TOCTOU
   diterima).

Satu lock `runtimes` dipegang selama handler (resolve +
create + start tidak bisa disela uninstall), lalu lock store
write dipegang selama add + start (urutan lock store lalu
supervisor, seperti `services.start`).

### Docroot dan router

Docroot = kandidat pertama yang berisi `index.php` di antara
`public` lalu root proyek. Router = router sintesis per
proyek di `<config_dir>/routers/<service-name>.php`, ditulis saat serve dan dihapus saat unserve (dan saat
serve gagal): file yang ada di docroot dikembalikan langsung
(`return false`), sisanya ke `<docroot>/index.php`, dengan
guard traversal (`realpath` + cek prefix docroot). Bila
tidak ada `index.php` di mana pun, docroot = root proyek dan
tanpa argumen router (statis dilayani langsung oleh `php -S`
sendiri).

Argumen service: `["-S", "127.0.0.1:<port>", "-t",
<docroot>]` + router sintesis bila ada. Command = path
absolut binary PHP hasil resolve.

Alasan router sintesis: `php -S` menjalankan router untuk
setiap request, termasuk aset statis; router harus
mengembalikan `false` supaya file dilayani apa adanya, dan
`public/index.php` Laravel tidak pernah mengembalikan
`false`. Dengan `index.php` sebagai router, request ke aset
statis di docroot (mis. `/css/app.css`) ditangani front
controller, bukan dilayani langsung sebagai file.

### Rute

Tidak ada perubahan proxy: `route_target` sudah
memprioritaskan service yang berjalan dengan workdir =
proyek dan mendeklarasikan port, jadi domain proyek
otomatis mengarah ke `php -S`. Setelah unserve, rute
kembali ke static / placeholder seperti sebelumnya.

### Batas `php -S`

`php -S` single-threaded dan hanya untuk development:
respons serve membawa field `note` yang menyatakannya
("php -S is a single-threaded development server;
concurrent requests queue"), dan CHANGELOG mencatatnya.
Tidak ada php-fpm / FastCGI / nginx di PR ini.

### Generic serve Node.js

Perintah berasal dari script `package.json`: `dev` dulu,
lalu `start`, dijalankan sebagai `npm run <script>` tanpa
shell. Tidak ada script berarti ditolak dan pesannya menyebut
script yang hilang. Herd tidak pernah menebak file untuk
dijalankan. `package.json` rusak ditolak dengan error parse.

Definisi service kind `"node"` bernama `site-<domain>`,
workdir proyek, port loopback bebas dengan pola retry yang
sama seperti `php -S`. Env child: `PORT` dan `HOST=127.0.0.1`
dari Herd, plus direktori bin runtime hasil resolve di depan
`PATH`, jadi node ter-pin adalah node yang dijalankan npm.
Env daemon diwarisi. File `.env` proyek tidak dibaca Herd.
Binary npm dicari di samping binary node dulu (`npm.cmd` di
Windows, di-spawn lewat `cmd /C`), lalu di PATH.

Kesiapan adalah koneksi TCP yang diterima di port, dipoll
maks 30 detik. Proses yang mati sebelum menerima adalah
error berisi ekor log, dan definisi service tetap ada supaya
log tetap terbaca. Proses hidup yang tidak menerima dalam 30
detik dilaporkan serving dengan field `warning`, karena
sebagian framework bind terlambat atau bind port sendiri.
Framework yang mengabaikan `PORT` atau `HOST` tidak bisa
dipaksa Herd; rute proxy ke port alokasi akan mati dan
warning menyebut untuk cek log.

Serve hanya berjalan dari aksi eksplisit, klik desktop atau
CLI. Perintah ditampilkan sebelum serve pertama di desktop
dan dicetak CLI. Tidak ada restart otomatis saat file
berubah; `npm run dev` biasanya watch sendiri.

### Generic serve Python

Perintah dipilih dari penanda di root proyek, urut prioritas,
tanpa shell, tidak pernah menebak:

1. `manage.py` ada: `python manage.py runserver
   127.0.0.1:<port> --noreload`. Port sebagai argumen, Django
   tidak membaca env `PORT`.
2. `pyproject.toml` atau `requirements.txt` menyebut uvicorn
   dan ada `main.py` atau `app/main.py`:
   `python -m uvicorn <module>:app --host 127.0.0.1 --port
   <port>`. Module `main` atau `app.main` dari lokasi file.
   Deteksi uvicorn adalah pindai teks case-insensitive;
   komentar yang menyebut uvicorn ikut cocok, dan serve lalu
   gagal terlihat di log.
3. `main.py` ada: `python main.py`.
4. `app.py` ada: `python app.py`.
5. Tidak ada satupun: ditolak, pesan menyebut yang dicari.

Binary Python: pin runtime proyek bila ada, pin kind lain
ditolak pola yang sama seperti Node. Tanpa pin, `.venv` di
root proyek menang atas PATH (`.venv/bin/python`, Windows
`.venv/Scripts/python.exe`), karena venv memuat dependensi
proyek. Tanpa venv, binary hasil resolve runtime `python`
(`python3`, lalu `python`). Env child sama seperti Node,
plus `PYTHONUNBUFFERED=1` supaya log keluar langsung.
Definisi service kind `"python"`, kesiapan, retry, warning,
dan unserve sama persis Node.

## `projects.unserve`

Mencari definisi serve berdasarkan workdir (kind `"php"`,
`"node"`, atau `"python"`),
bukan domain: domain tidak bisa diturunkan untuk proyek
parked yang direktorinya sudah dihapus, dan satu proyek
yang di-link dua kali bisa punya dua definisi serve.
Setiap definisi yang cocok dihentikan (bila berjalan) dan
dihapus, beserta file router sintesisnya (best-effort: serve dari versi sebelum router sintesis tidak pernah menulis file router). Bila tidak ada
yang cocok, tetap berhasil dengan `{"serving": false}`
(idempotent).

## `herd php` / `herd composer`

Keduanya subcommand top-level CLI yang memanggil
`runtimes.which` dengan path = direktori kerja saat ini,
lalu men-spawn binary hasil resolve dengan argumen
pengguna (verbatim, termasuk yang diawali `-`), mewarisi
stdio, dan keluar dengan exit code anaknya.

- `herd php artisan migrate` = `php artisan migrate`
  dengan php proyek itu.
- `herd composer install` = `php <composer.phar>
  install` dengan php proyek itu. Bila phar belum ada,
  error jelas: jalankan `herd runtimes install php` dulu.

## `composer.phar`

`runtimes.install php` juga mengunduh `composer.phar`
terbaru dari getcomposer.org ke
`<config_dir>/runtimes/composer/composer.phar` (desain
§4.2), di kedua arm php (zip Windows dan system-manager),
SEBELUM baris registry dicatat: kegagalan phar tidak
meninggalkan baris setengah jadi, dan retry mengadopsi
direktori PHP yang sudah ada. Unduh memakai `HttpClient`
+ `verify_file_sha256` yang sudah ada, temp + rename
atomik, dan idempotent (phar yang sudah ada dan cocok
checksum-nya tidak diunduh ulang). Checksum diambil dari
file SHA-256 penerbit
(`https://getcomposer.org/composer.phar.sha256`) dan harus
ter-parse sebagai satu digest 64-hex; tanpa ekspektasi yang
bisa dipercaya, install gagal (desain §4.3 aturan 2).

## Yang tidak ada di sini

Desktop pin UI (v0.4.0), auto-start (Q5), per-version
php.ini (Q7), ukuran disk di `runtimes.list` (Q8), managed
database, php-fpm / FastCGI / nginx, Xdebug, Windows ARM,
PHP 7.4/8.6, menebak start command Node (Q6).

## Tes

- Unit: sintesis `php_service_def` / docroot / router /
  nama service; `ensure_composer_phar` dengan
  `FixtureHttpClient` (unduh + verifikasi, lewati file yang
  cocok, ganti file korup, tolak digest buruk dan file
  checksum malformed).
- Dispatch (`lib.rs`): serve butuh proyek dikenal, butuh
  domain, menolak pin non-php, gagal jelas tanpa PHP, dan
  siklus serve -> list -> serve kedua ditolak -> unserve ->
  serve lagi, semua dengan fake `php` (skrip Python yang
  menjawab `--version` dan mengikat seperti `php -S`).
- Integrasi (`tests/serve_prc.rs`): daemon sungguhan +
  proxy sungguhan; GET lewat proxy dengan Host
  `myapp.test` mengembalikan 200 dari fake php, lalu
  unserve mengembalikan rute ke placeholder.
- Live (`HERD_LIVE_DOWNLOAD=1`): unduh `composer.phar`
  sungguhan dari getcomposer.org + verifikasi terhadap
  checksum penerbit + idempotence.
- Belum terbukti di sandbox (tidak ada PHP): eksekusi
  `index.php` sungguhan oleh `php -S`, router Laravel,
  ganti pin lalu request memakai versi baru. Itu tes live
  desain §6.3 di Windows/macOS dengan PHP nyata.
