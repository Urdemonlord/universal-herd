# Verifikasi live DNS PR #9 (protocol 1.4) — runbook

Status: sudah terbukti di runner CI lewat workflow
`.github/workflows/live-verify.yml` (matrix run 8, 1 Des 2026, hijau
di Ubuntu, macOS, dan Windows; Ubuntu ujung ke ujung sejak dry-run 7).
Yang di bawah ini tetap berlaku sebagai prosedur manual. Sumber:
`docs/daemon-dns-pr2.md` (di repo).

Gate yang dilewati saat PR #9 merge 29 Nov 2026 (atas perintah
Arya): registrasi resolver, trust CA, dan DNS-over-UDP. Ketiganya
kini hijau di runner Ubuntu via live-verify; langkah macOS
fungsional lolos; Windows hijau sejak matrix run 6. Yang masih
terbuka: `trust uninstall` macOS gagal headless (`security
remove-trusted-cert -d` hang, workflow memakai workaround
best-effort) dan item keputusan (a) di bawah.

## 0. Persiapan (semua OS)

- Checkout main terbaru, `cargo build --bin herd`.
- Daemon harus bisa bind port 53: Linux pakai
  `setcap cap_net_bind_service=+ep` pada binary (wajib
  diterapkan ulang tiap binary diganti), atau jalankan sebagai
  root. macOS/Windows ikut catatan per OS di bawah.
- Siapkan satu proyek contoh: `herd projects link <dir> myapp.test`
  (atau pakai state yang sudah ada), lalu `herd daemon` jalan.
- Perintah cek bawaan: `herd doctor` (laporan registrasi +
  `registration_detail`), `herd dns status`.

## 1. Linux (systemd-resolved) — prioritas pertama

Yang dilakukan `herd dns install` (sudah diimplementasi):

```sh
sudo ip link add herd-dns type dummy
sudo ip link set herd-dns up
sudo ip address add 10.254.254.1/32 dev herd-dns
sudo resolvectl dns herd-dns 127.0.0.1
sudo resolvectl domain herd-dns ~test
```

Uninstall (revert): jalankan `herd dns uninstall`. Itu menghapus
registrasi, unit networkd, dan link. Perintah manual di bawah
BUKAN setara: keduanya menyisakan unit networkd
(`/run/systemd/network/10-herd-dns.network`), dan networkd akan
menerapkannya lagi kalau link dibuat ulang. Pakai manual hanya
kalau `herd dns uninstall` tidak bisa jalan, dan hapus juga
unitnya lalu reload:

```sh
sudo resolvectl revert herd-dns
sudo ip link del herd-dns
sudo rm /run/systemd/network/10-herd-dns.network
sudo networkctl reload
```

Cek yang harus lolos:

1. `resolvectl status` menunjukkan link `herd-dns` dengan
   `DNS: 127.0.0.1` dan `Domains: ~test`.
2. `resolvectl query myapp.test` menjawab `127.0.0.1`.
3. **DNS-over-UDP (kritis; terbukti di Ubuntu via live-verify,
   dry-run 7):**
   `dig @127.0.0.1 myapp.test` (UDP, tanpa `+tcp`)
   menjawab `127.0.0.1`, TTL 60.
4. `dig +tcp @127.0.0.1 myapp.test` menjawab sama.
5. Subdomain: `dig @127.0.0.1 api.myapp.test` menjawab
   `127.0.0.1`.
6. Tidak di-link: `dig @127.0.0.1 other.test` NXDOMAIN.
7. Forward: `dig @127.0.0.1 example.com` menjawab (bukan
   SERVFAIL); matikan upstream, ulangi: `.test` tetap
   menjawab, `example.com` SERVFAIL.
8. Browser: buka `http://myapp.test` (proxy port 80) —
   halaman placeholder atau service, bukan error DNS.
9. `herd doctor` melaporkan registrasi OK, bukan
   `run herd dns install`.

Dua item keputusan CodeRabbit PR #9 yang masih terbuka dan
harus dijawab dari hasil live ini:

- (a) Marker ownership untuk link dummy `herd-dns`
  (komentar 4729287474): apakah ada yang perlu menandai
  link itu milik Herd supaya tidak bentrok dengan tool lain?
- (b) Klaim link dummy butuh alamat routable agar
  systemd-resolved mau unicast (komentar 4729287472):
  buktikan atau bantah — kalau `resolvectl query`
  berhasil tanpa alamat routable, klaim itu salah.
  **Terjawab 30 Nov 2026:** bukan routable yang dibutuhkan,
  melainkan alamat dengan scope lebih baik dari link
  (`10.254.254.1/32`, scope global); dibuktikan dari sumber
  systemd (`link_relevant` / `link_address_relevant`) dan
  live-verify dry-run 7.

Tes live di repo sudah ada tapi opt-in, tidak jalan di CI:

```sh
HERD_TEST_LIVE_RESOLVER=1 cargo test --test dns_pr2
```

## 2. Trust CA + HTTPS (Linux)

1. `herd domains secure myapp.test` (atau lewat CLI yang ada),
   ambil CA dari config dir.
2. `sudo cp herd-ca.crt /usr/local/share/ca-certificates/herd-ca.crt`
   lalu `sudo update-ca-certificates`.
3. `curl --resolve myapp.test:443:127.0.0.1 https://myapp.test/`
   harus lolos verifikasi (bukan `--cacert`, tapi trust store
   sistem). Ulangi di Chrome.
4. Firefox TIDAK ikut trust store OS (NSS sendiri):
   `ImportEnterpriseRoots=true` atau impor manual per profil.
   Catat hasilnya terpisah, jangan dianggap lolos dari tes Chrome.

## 3. macOS

```sh
# registrasi: file /etc/resolver/test berisi "nameserver 127.0.0.1"
sudo mkdir -p /etc/resolver
printf 'nameserver 127.0.0.1\n' | sudo tee /etc/resolver/test
sudo killall -HUP mDNSResponder
scutil --dns   # harus menunjukkan resolver .test -> 127.0.0.1
```

- Jangan verifikasi pakai `dig`/`nslookup` (tidak lewat
  resolver sistem). Pakai `scutil --dns` + buka di browser.
- Trust CA: `sudo security add-trusted-cert -d -r trustRoot
  -k /Library/Keychains/System.keychain herd-ca.crt`
  (butuh prompt password/Touch ID interaktif).
- **Risiko terbuka:** laporan bug (satu sumber, macOS 26)
  bahwa `/etc/resolver/` diam-diam rusak untuk TLD di luar
  zona root IANA, termasuk `.test`. Uji ini di macOS 26
  adalah satu-satunya cara membuktikan atau membantahnya.
- Uninstall: `sudo rm /etc/resolver/test`.

## 4. Windows

```powershell
# PowerShell elevated
Add-DnsClientNrptRule -Namespace ".test" -NameServers "127.0.0.1" -DisplayName "Herd"
Get-DnsClientNrptRule
Resolve-DnsName myapp.test   # bukan nslookup
```

- Bentuk namespace yang benar (`".test"` vs `"test"`)
  masih perlu uji live.
- Trust CA: `certutil -addstore Root herd-ca.crt` (elevated);
  hapus: `certutil -delstore Root <thumbprint>`.
- Bind 80/443: raw TCP socket kemungkinan tanpa admin;
  `http.sys` butuh admin/`netsh http add urlacl`. Catat
  mana yang benar dari hasil live.
- Hapus aturan: `Get-DnsClientNrptRule | Where-Object
  {$_.DisplayName -eq "Herd"} | Remove-DnsClientNrptRule -Force`.

## 5. Keamanan menjalankan verifikasi ini

- Jalankan di mesin uji dulu, bukan di VPS produksi: mengubah
  resolver sistem bisa memutus DNS mesin itu kalau salah.
- Tiap OS: catat perintah uninstall di atas sebelum install,
  dan pastikan revert berhasil (`resolvectl status` /
  `scutil --dns` / `Get-DnsClientNrptRule` bersih).
- Jangan jalankan `herd dns install` di sandbox: tidak ada
  systemd-resolved di sana dan `/etc/resolv.conf` read-only.

## 6. Kriteria selesai

- [ ] Linux: cek 1-9 bagian 1 lolos, termasuk UDP (cek 3).
- [ ] Linux: CA trust lolos di curl + Chrome; Firefox dicatat.
- [ ] macOS: resolver + trust CA lolos, risiko `/etc/resolver`
      macOS 26 terjawab.
- [ ] Windows: NRPT + trust CA lolos.
- [ ] Jawaban (a) dan (b) dicatat dari hasil live.
- [ ] Hasil ditulis ke `docs/daemon-dns-pr2.md` (bagian live
      verification) + MEMORY.md.
