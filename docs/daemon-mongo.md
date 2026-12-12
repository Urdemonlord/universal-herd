# Daemon MongoDB

MongoDB Community sebagai database lokal, dijalankan
daemon sebagai service bernama `mongodb` di
`127.0.0.1:27017`. Protocol: **1.22**. Skema tetap 4,
tidak ada tabel baru.

## Lisensi, disebut jujur

MongoDB Community berlisensi SSPL (Server Side Public
License). SSPL bukan open source menurut OSI. Herd
mengunduh binary resmi ke mesin pengguna dan
menjalankannya lokal untuk pengembangan. Herd tidak
menawarkan MongoDB sebagai layanan ke pihak ketiga.
File `LICENSE-Community.txt` dan `THIRD-PARTY-NOTICES`
dari arsip disimpan di samping binary di
`<config>/mongodb/`.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `mongo.install` | | `{"version", "source", "path", "port", "uri"}` |
| `mongo.uninstall` | `delete_data?` | `{"removed": true}` |
| `mongo.start` / `mongo.stop` | | `{"running": bool}` |
| `mongo.status` | | `{"installed", "running", "port", "uri", "version", "install_hint"}` |
| `mongo.config` | | `{"uri", "port", "env": [...], "install_hint"}` |
| `mongo.wire_env` | `path` | `{"path", "keys", "backup", "note", "hint"}` |

CLI: `herd mongo install|uninstall|start|stop|status|config|wire-env`.
Desktop: kartu MongoDB di tab Services.

## `mongo.install`

Binary yang di-pin adalah MongoDB Community 8.3.18 dari
`fastdl.mongodb.org`. SHA-256 per platform di-pin di kode
daemon dari file `.sha256` resmi di samping tiap arsip,
dibaca 12 Des 2026. Hash linux x86_64 dikonfirmasi
dengan unduhan dan hash lokal pada tanggal yang sama.
Urutan sumber: binary managed yang sudah ada di
`<config>/mongodb/`, lalu binary `mongod` di PATH, lalu
unduhan terverifikasi. Hanya `bin/mongod` yang disimpan
dari arsip, `mongos` dibuang.

Ukuran unduhan arsip ter-pin, disebut sebelum install:
linux x86_64 91.732.866 byte, linux aarch64 85.195.011
byte, macOS x86_64 97.494.316 byte, macOS arm64
89.177.438 byte, Windows x86_64 925.097.067 byte. Zip
Windows besar karena membawa tool dan simbol tambahan.
Arsip linux adalah build Ubuntu 22.04, butuh glibc 2.35
atau lebih baru. Sistem lebih tua bisa memakai `mongod`
sendiri di PATH. Platform tanpa arsip resmi, misalnya
Windows arm64, ditolak jujur dengan pesan yang menyebut
jalan keluarnya.

## `mongo.start`

Proses jalan standalone dengan `--bind_ip 127.0.0.1`,
`--port 27017`, `--dbpath <config>/mongodb/data`, dan
`--wiredTigerCacheSizeGB 0.25`. Tanpa `--auth`: hanya
loopback, tanpa kredensial, pola database managed yang
ada. Siapa pun yang bisa mencapai 127.0.0.1:27017 bisa
baca dan tulis. Jangan expose port ini ke jaringan.

Cache WiredTiger dibatasi 0,25 GB. Manual MongoDB,
Configuration File Options, opsi
`storage.wiredTiger.engineConfig.cacheSizeGB`: nilai
berkisar 0,25 GB sampai 10000 GB, default adalah yang
lebih besar antara 50% dari (RAM dikurangi 1 GB) atau
0,256 GB. Jadi 0,25 adalah batas terkecil yang diterima
server. Laptop kecil tidak menyerahkan separuh RAM ke
service lokal.

Readiness adalah koneksi TCP yang diterima di
127.0.0.1:27017, ditunggu sampai 30 detik, lalu proses
anak dicek masih hidup. Port yang dipegang proses asing
tidak bisa memalsukan readiness. Start dan stop
idempotent. Service yang sudah terinstall jalan otomatis
bersama daemon, sama seperti Mail, search, dan storage.

MongoDB 5.0 ke atas butuh AVX di x86_64. CPU tanpa AVX
gagal start. Error start membawa ekor log supervisor,
jadi sebabnya terbaca, bukan ditebak.

Data bertahan melewati uninstall tanpa `delete_data`.
`delete_data` menghapus seluruh `<config>/mongodb/`.

## `mongo.wire_env`

Menulis hanya `MONGODB_URI=mongodb://127.0.0.1:27017/herd`
ke `.env` proyek Laravel yang dikenal daemon.
`DB_CONNECTION` tidak disentuh. Itu keputusan pengguna,
karena menggantinya berarti mengganti database utama
proyek. Pola sama `mail.wire_env`: backup sekali, tulis
atomik, kunci lain tidak disentuh. Install tidak wajib.

Package `laravel/mongodb` milik proyek. Herd tidak
menginstalnya diam-diam. Hasil wire, `mongo.status`, dan
`mongo.config` membawa `install_hint` yang menyebut
package itu dan `DB_CONNECTION=mongodb` sebagai langkah
manual pengguna.

## Batas jujur

Ini service pengembangan lokal di loopback tanpa auth.
Binary asli 8.3.18 terverifikasi jalan di sandbox Linux
x86_64: `hello` OP_MSG menjawab, cache tercatat 256M,
SIGTERM berhenti bersih. Windows dan macOS compile
keputusan CI. Laravel asli lawan MongoDB belum terbukti
sampai fixture dengan `laravel/mongodb` jalan.
