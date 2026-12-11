# Daemon dumps (dump viewer, G8)

Dokumen ini pasangan `v0.4.0-design.md` §5 dan §6.1: dump viewer
untuk output `dump()`/`dd()` dari aplikasi lokal (satu dump
server Rust di dalam daemon, tanpa ekstensi PHP, parser
`serialize()` PHP + tree walker + renderer gaya CliDumper),
dibaca desktop lewat method `dumps.*` baru. Protocol: **1.15**
(naik dari 1.14; method atau field baru wajib menaikkan versi
protokol, bukan cuma versi aplikasi). Skema tetap 3: dump hanya
hidup di memori daemon, tidak ada tabel baru.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `dumps.capture` | `site`, `on` | `{"site", "capturing"}` (re-serve site dengan/tanpa prepend) |
| `dumps.list` | `site?`, `type?`, `search?`, `limit?`, `keep?` | `{"entries", "total", "keep_entries"}` (ring buffer, bukan `state.db`) |
| `dumps.clear` | `site?` | `{"cleared"}` (jumlah entri yang dihapus) |
| `dumps.status` | | `{"server_running", "port", "sites_capturing", "keep_entries", "entries", "server_error"}` |

`dumps.capture` bersifat idempotent: site yang sudah dalam
keadaan yang diminta mengembalikan keadaan itu tanpa
re-serve. `dumps.clear` tanpa `site` menghapus semua entri;
dengan `site` hanya entri site itu.

## Dump server

Listener TCP `127.0.0.1:9912` di dalam daemon (port tetap,
loopback saja). Symfony VarDumper mengirim satu baris
`base64(serialize([data, context]))` per dump lewat satu
koneksi per proses PHP (timeout koneksi 3 detik + satu retry,
di sisi PHP). Baris lebih dari 16 MiB ditolak (koneksi
diputus, server tetap jalan).

Server di-ensure secara malas: tiap handler `dumps.*`
memanggil `ensure_dump_server` dulu, dan boot daemon juga
mencobanya (best-effort). Bila bind gagal (daemon lain sudah
memegang 9912), kegagalan dicatat di `server_error` dan
`dumps.status` melaporkan `server_running: false`, bukan
crash: capture tetap jalan dan dump jatuh kembali ke in-page
dumper (spike S5). Panggilan handler berikutnya mencoba bind
lagi.

## Parser, tree walker, renderer

Parser `serialize()` PHP (array, string, int, float, bool,
null, object dengan properti privat berawalan `\0`, referensi
`R`/`r`) mengembalikan `Result`, bukan panic: payload yang
tidak bisa di-parse dibuang diam-diam (satu baris log warn),
server dan daftar tetap jalan. Tree walker `Data` dan
renderer gaya CliDumper di-port dari spike S1 (server Rust
std-only 808 baris, 24 payload Symfony nyata).

Divergensi yang disengaja dan sudah diputuskan: string biner
dirender sebagai UTF-8 valid (byte tinggi menjadi U+00XX),
bukan byte mentah PHP 0xFF 0xFE, karena JSON-RPC wajib UTF-8
valid. Contoh: `dump("\xff\xfe")` dirender
`b"bin\x00aryÿþ"` (U+00FF U+00FE), sementara PHP CliDumper
menulis byte 0xFF 0xFE mentah. Satu dari 24 payload replay
(021) menguji tepat divergensi ini; 23 lainnya identik
byte-per-byte dengan render PHP pembanding.

Perbaikan atas spike S1 (bukan perubahan desain): spike
melewatkan nilai string stub lewat `String::from_utf8_lossy`
dulu sebelum `escape_binary`, sehingga 0xFF menjadi U+FFFD
lalu di-encode ulang (render 021 spike adalah bentuk
double-mangled `ï¿½ï¿½`). Port ini memakai byte mentah untuk
string biner, jadi rendernya adalah U+00FF/U+00FE seperti
yang didesain.

## Bootstrap dan capture

Capture diinjeksikan lewat `-d auto_prepend_file` (desain Q13,
Jalan 1): daemon menulis `<config>/dump-bootstrap.php`, dan
`php_service_def` menambahkan argumen itu (sebelum `-S`)
bila capture ON untuk satu site, tidak ada bila OFF. Baris
perintah `php -S` untuk site yang di-capture (persis):

```text
php -d auto_prepend_file=<config>/dump-bootstrap.php -S 127.0.0.1:<port> -t <docroot> [router]
```

Bootstrap defensif: mencari `vendor/autoload.php` dari
docroot (docroot, satu level di atas, `__DIR__`, cwd);
`class_exists` memeriksa VarDumper, bila tidak ada return
diam-diam (aplikasi tanpa var-dumper tetap menjawab 200);
set `$_SERVER['VAR_DUMPER_FORMAT']='server'` +
`$_SERVER['VAR_DUMPER_SERVER']` dari env
`HERD_DUMP_SERVER` (default `127.0.0.1:9912`); semua
dibungkus try/catch, tidak pernah throw.

**Jangan pernah panggil `VarDumper::register()` dari
bootstrap.** Di Symfony 7.3.0 metode itu `private static`
(`VarDumper.php:63`); panggil dari luar throw. `dump()`
memanggil `register()` sendiri secara malas di dump pertama.
Spike S5 membuktikan bootstrap lama yang memanggilnya gagal.

`dumps.capture` me-re-serve service php site itu (stop,
ganti args, start) bila site sedang serving; site yang belum
serving hanya mencatat flag, dan `projects.serve`
berikutnya membaca flag itu. `projects.unserve` tidak
menghapus flag (capture adalah keadaan site, bukan keadaan
proses). `dumps.capture` menolak site yang bukan domain
yang dikenal daemon (-32602), sama seperti `share.start`.

## Ring buffer dan atribusi

Entri hidup di memori daemon saja (Q15): ring buffer
kapasitas 500, eviction FIFO dari yang terlama. Tidak
dipersistensikan ke `state.db`. Bila request baru (grup
diambil dari `request.identifier`, else `cli.identifier`
`crc32b`) mengirim dump, entri request sebelumnya
dihapus dulu, kecuali "Keep entries" ON. Toggle Keep adalah
flag sticky di daemon, di-set lewat param opsional `keep`
di `dumps.list` (tidak ada method baru); `dumps.status`
melaporkan `keep_entries`. Satu request yang dump berkali-kali
mengakumulasi semua dump-nya (tidak saling mengganti).

Atribusi (Q16): path file sumber (konteks source) utama,
dicocokkan prefix terpanjang dengan path proyek yang dikenal
daemon; Host request kedua (dari `request.uri`); bila tidak
cocok, bucket `"unknown"`. Entri membawa `site`, `kind`,
`file`, `line`, `text`, `timestamp` (Unix detik float).

`kind` selalu `"dump"` di v0.4.0: `dd()` adalah `dump()` plus
`exit(1)` (`Resources/functions/dump.php` di Symfony), dan
wire tidak membawa penanda dd. Filter `type=dd` di
`dumps.list` dan CLI cocok dengan nol entri; itu perilaku
yang didokumentasikan, bukan bug. Bila wire kelak membawa
penanda, `kind` bisa membedakan tanpa mengubah RPC.

## Desktop

Tab **Dumps** di samping Projects/Services/Domains/Runtimes,
mengikuti pola G5: satu Tauri command per RPC (pola satu baris
`client::call(...)` di `commands.rs`), fetch saat tab dibuka,
tombol Refresh manual, plus polling `dumps.list` tiap 2 detik
selagi tab terbuka (dump bisa datang kapan saja, tidak ada
push channel). Isi tab: status dump server (running, port,
site yang capturing, error bila ada) + toggle capture per
site dari `domains.list`; toolbar filter site + search +
toggle Keep + Clear; tabel entri (site, file, baris, cuplikan
dump, waktu) + panel detail teks penuh.

Konten dump adalah teks tidak tepercaya: dirender sebagai
interpolasi teks Svelte, tidak pernah `{@html}` (aturan G5
§6).

## CLI

```text
herd dumps capture <site> on|off
herd dumps list [--site <site>] [--type dump|dd] [--search <text>] [--keep | --no-keep]
herd dumps clear [--site <site>]
herd dumps status
```

`--keep` menyalakan "Keep entries", `--no-keep`
mematikannya lagi; tanpa keduanya flag tidak berubah.
`--type dd` cocok dengan nol entri di v0.4.0 (lihat `kind`
di atas).

`herd php` dan `herd composer` ikut menangkap dump dari
proses CLI (`php artisan tinker`, dsb.) (Q17, sesudah
v0.4.0). Bila capture ON untuk proyek yang memiliki
direktori kerja saat ini, CLI menyetel env
`VAR_DUMPER_FORMAT=server` dan
`VAR_DUMPER_SERVER=127.0.0.1:9912` untuk proses anak. Env
saja cukup: VarDumper membaca `$_SERVER` di SAPI CLI, jadi
tidak perlu bootstrap prepend. `VAR_DUMPER_FORMAT` yang
sudah disetel user sendiri tidak disentuh. Kegagalan query
ke daemon berarti tanpa env: php tetap jalan polos.

## Yang belum ada (v0.4.0)

- Hanya `dump()`/`dd()` (Q14): bukan queries, jobs, logs,
  HTTP, cache. Itu Insights penuh, di luar scope.
- Persistensi `state.db` (Q15): entri hilang saat daemon
  restart, sengaja.
- Field `env` di ServiceDef / skema 4 (Q13): capture
  memakai prepend arg, bukan env.
- Ekstensi PHP native (Q12): ditolak, server Rust sudah
  terbukti spike S1.

## Divergensi dari Herd (dicatat jujur)

- `dd()` mengirim dump lalu request berakhir: halaman tidak menampilkan
  dump (di Herd halaman menampilkan dump). Ini konsekuensi
  server-side dump: request berakhir sebelum merender halaman;
  proses `php -S` sendiri tetap hidup.
- String biner dirender UTF-8 valid, bukan byte mentah PHP
  (lihat di atas).

## Yang hanya bisa dites live (VPS / mesin nyata)

- Real PHP + aplikasi nyata dengan var-dumper: serve,
  capture ON, buka halaman yang memanggil `dump()`, entri
  muncul di `dumps.list` dengan site/file:baris benar (tes
  live `#[ignore]` + env-gated di `dumps_pr1.rs`:
  `HERD_LIVE_DUMPS=1 HERD_LIVE_DUMPS_APP=<path>`).
- `dd()`: dump terkirim, request berakhir (halaman 500, proses
  server tetap hidup), entri tetap ada di list.
- Aplikasi tanpa var-dumper: halaman tetap 200 saat capture
  ON (bootstrap return diam-diam).
- Dump server mati: halaman tetap 200 (fallback in-page
  HtmlDumper, spike S5).
- Desktop: tab Dumps diklik di browser nyata, toggle
  capture, polling 2 detik, Keep, Clear, search.
- CLI: `herd dumps ...` lawan daemon nyata.
- Binary macOS/Windows: dump server adalah Rust murni
  (tidak ada binary platform), tapi path bootstrap dan
  `php -S` di Windows belum dieksekusi end-to-end.
- Verifikasi live mengikuti pola yang sudah ada
  (live-verify workflow, mesin nyata), bukan CI.
