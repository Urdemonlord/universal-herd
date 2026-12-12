# Daemon Reverb

Laravel Reverb per proyek, dijalankan daemon sebagai
service `reverb-<domain>` di loopback. Protocol: **1.21**.
Skema tetap 4, tidak ada tabel baru.

Reverb adalah package Laravel, bukan binary global. Herd
tidak pernah menginstal package ke proyek. Deteksi:
`laravel/reverb` di `composer.json` require, atau file
`config/reverb.php` ada.

## Method baru

| Method | Params | Hasil |
|---|---|---|
| `reverb.status` | `path` | `{"path", "domain", "laravel", "detected", "running", "port", "default_port", "service", "install_hint"}` |
| `reverb.start` | `path` | status sesudah start |
| `reverb.stop` | `path` | status sesudah stop |
| `reverb.wire_env` | `path` | `{"path", "keys", "backup", "note"}` |

`path` harus proyek yang dikenal daemon, pola
`projects.serve`. Domain tidak wajib. `projects.list`
menambah field `reverb` per proyek PHP, null untuk kind
lain.

## `reverb.start`

Hanya proyek Laravel dengan package terdeteksi. Selain
itu error menyebut perintah install:
`composer require laravel/reverb`, lalu
`php artisan reverb:install`.

Supervisor menjalankan PHP proyek, pin dihormati, pin
runtime lain ditolak:

```
php artisan reverb:start --host=127.0.0.1 --port=<port>
```

Bind dipaksa loopback. Default package `0.0.0.0:8080`
tidak pernah dipakai. Port: port tersimpan bila bebas,
selain itu 8080, selain itu port bebas berikutnya ke
atas. Dua proyek Reverb sekaligus tetap jalan. Definisi
service persisten per proyek, kind `reverb`. Tanpa
autostart, Reverb jalan hanya atas klik atau perintah.
Start idempotent. Readiness: port menerima koneksi dan
proses anak masih hidup. Anak yang hidup tapi tidak
pernah menerima koneksi dihentikan dan dilaporkan dengan
ekor log. Anak yang mati saat startup dicoba ulang di
port baru, tiga kali.

Route proxy dan status serving mengecualikan kind
`reverb`: server websocket berbagi workdir proyek tapi
tidak pernah melayani situsnya.

## `reverb.stop`

Idempotent. Definisi tetap disimpan, pola search dan
storage, jadi port tersimpan menjaga `.env` yang sudah
di-wire tetap benar pada start berikutnya.

## `reverb.wire_env`

Proyek Laravel yang dikenal saja, pola wire search.
Menulis tiga kunci:

```
REVERB_HOST=127.0.0.1
REVERB_PORT=<port tersimpan, atau 8080>
REVERB_SCHEME=http
```

Kredensial `REVERB_APP_ID`, `REVERB_APP_KEY`, dan
`REVERB_APP_SECRET` tidak disentuh, milik proyek.
`VITE_REVERB_*` tidak ditulis, pilihan frontend proyek.
Backup satu kali, tulis atomik.

## CLI dan desktop

`herd reverb status|start|stop|wire-env <path>`.
Desktop: kontrol Reverb di baris proyek Laravel, status,
Start, Stop, Wire .env, hint install bila package belum
ada.

## Batas jujur

Echo client lawan `.test` HTTPS belum terverifikasi.
`allowed_origins` di config proyek bisa menolak browser,
Herd tidak menimpanya. Restart sesudah ubah `.env`
perilakunya milik Reverb.
