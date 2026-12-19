# Peta Aplikasi Herd

Tanggal: 19 Desember 2026
Checkout: `~/workspace/universal-herd/repo` (HEAD `4dd207b`, 29 November 2026)
Catatan: checkout ini lebih lama dari rilis v0.7.0. Peta ini memetakan checkout ini, bukan rilis terbaru.

UI desktop adalah aplikasi Tauri dengan satu file Svelte. Semua layar ada di satu file pemilik. Navigasi sidebar memilih layar aktif, tidak ada router URL.

| Layar/Route | Seksi/tombol utama | File pemilik |
|---|---|---|
| Overview | Kartu statistik Projects, Runtimes, Services, Domains; Get Started; Learn More; Start daemon dan Connect saat daemon mati | `apps/desktop/ui/src/App.svelte` |
| Projects | Filter jenis proyek; Scan, Park, Link, Hide; tabel proyek; tombol Link per baris | `apps/desktop/ui/src/App.svelte` |
| Runtimes | Tabel runtime terdeteksi; tombol Install nonaktif, install lewat CLI | `apps/desktop/ui/src/App.svelte` |
| Services | Daftar service; tombol start dan stop per service | `apps/desktop/ui/src/App.svelte` |
| Domains | Tabel domain lokal; tombol Secure nonaktif, secure lewat CLI | `apps/desktop/ui/src/App.svelte` |
| Containers | Keadaan kosong; tombol Connect a runtime nonaktif | `apps/desktop/ui/src/App.svelte` |
| Plugins | Keadaan kosong; tombol Browse plugins nonaktif | `apps/desktop/ui/src/App.svelte` |
| Settings | Subnavigasi General, Daemon, Runtimes, Domains, Parked Paths; Start daemon; Forget dan Add path nonaktif | `apps/desktop/ui/src/App.svelte` |
| Kerangka global | Sidebar navigasi, tombol Refresh, Manage, Notifications, menu user | `apps/desktop/ui/src/App.svelte` |

File UI pendukung:

| Bagian | File pemilik |
|---|---|
| Gaya global | `apps/desktop/ui/src/style.css` |
| Titik masuk UI | `apps/desktop/ui/src/main.ts` |
| Logo runtime | `apps/desktop/ui/src/logos.ts` |
| Halaman HTML induk | `apps/desktop/ui/index.html` |

## Backend/API

| Bagian | File pemilik |
|---|---|
| Perintah Tauri dari UI ke daemon: status, scan, list, park, link, start dan stop service, start daemon | `apps/desktop/src-tauri/src/commands.rs` |
| Klien protokol ke daemon | `apps/desktop/src-tauri/src/client.rs` |
| Daemon: supervisor service | `crates/herd-daemon/src/supervisor.rs` |
| Daemon: proxy domain lokal | `crates/herd-daemon/src/proxy.rs` |
| Daemon: DNS lokal | `crates/herd-daemon/src/dns.rs` |
| Daemon: sertifikat dan CA lokal | `crates/herd-daemon/src/certs.rs` |
| Daemon: deteksi runtime | `crates/herd-daemon/src/runtimes.rs` |
| Daemon: state proyek, park, dan link | `crates/herd-daemon/src/state.rs` |
| Protokol UI, CLI, dan daemon | `crates/herd-protocol/src/lib.rs` |
| Tipe inti bersama | `crates/herd-core/src/lib.rs` |
| CLI: daemon, status, projects, services, runtimes, domains, proxy, dns, doctor | `apps/cli/src/main.rs` |

Aturan: agent yang mengubah UI wajib memperbarui peta ini di perubahan yang sama.
