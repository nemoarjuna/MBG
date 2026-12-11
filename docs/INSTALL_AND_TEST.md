# Panduan Instalasi & Pengujian Step-by-Step — MBG Hotspot Manager

## A. Prasyarat
1. Windows 10 (1903+) atau Windows 11 dengan fitur **Mobile Hotspot** aktif/tersedia.
2. Python 3.10+ (disarankan 3.11–3.13 atau 3.15) dan Node.js 18+ (untuk build frontend).
3. Hak **Administrator** (hanya untuk proses Packet Engine yang memuat driver `WinDivert64.sys`).
4. Catatan Kompatibilitas:
   - **Secure Boot**: Paket `pydivert` terbaru menyertakan `WinDivert64.dll` & `WinDivert64.sys` bertanda tangan Microsoft sehingga kompatibel dengan Secure Boot Windows 10/11.
   - **Windows Defender / Antivirus**: Beberapa antivirus menandai driver inspeksi paket sebagai PUA. Jika WinDivert gagal dibuka dengan *Access Denied / Error 577 / Blocked*, tambahkan pengecualian folder proyek melalui `-AddDefenderExclusion` pada `setup-mbg.ps1`.

---

## B. Instalasi
Buka **PowerShell sebagai Administrator**, masuk ke folder proyek, lalu jalankan:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\setup-mbg.ps1
```
Nyalakan Mobile Hotspot Windows (via Settings atau script):
```powershell
.\scripts\toggle-hotspot.ps1 -Action Start
```
Daftarkan sebagai service auto-start (atau jalankan mode dev):
```powershell
# Opsi 1: Auto-start terpisah (Engine=SYSTEM, WebAPI=LocalService/Limited)
.\scripts\install-service.ps1

# Opsi 2: Mode Development
.\scripts\start-dev.ps1
```
Buka browser di laptop ke **`http://127.0.0.1:8765`**.
Login default: `admin` / `mbg-admin-123` (segera ganti di halaman **Pengaturan**).

---

## C. Verifikasi Bertahap dari Perangkat Klien

### Tahap 1 — Deteksi Hotspot & Daftar Perangkat
1. Hubungkan HP/laptop klien ke SSID Mobile Hotspot Windows.
2. Buka halaman **Dashboard** dan **Perangkat**.
3. Pastikan kartu **Status Mobile Hotspot** menampilkan `Aktif` dengan subnet (umumnya `192.168.137.0/24`) dan nama adapter virtual yang terdeteksi otomatis.
4. Pastikan klien muncul pada tabel perangkat lengkap dengan IP (`192.168.137.x`), MAC address, status `Online`, dan hostname (bila tersedia).

### Tahap 2 — Monitoring Kecepatan & Riwayat
1. Dari perangkat klien, lakukan download file atau putar video.
2. Amati pembaruan kecepatan real-time setiap ~1,2 detik di grafik **Dashboard** dan kolom **Kecepatan Live** di halaman **Perangkat**.
3. Cek panel **Riwayat Pemakaian Data** (7/30 hari) untuk memastikan delta byte tersimpan di SQLite (`data/mbg.db`).

### Tahap 3 — Verifikasi Batas Kecepatan (Bandwidth Limit) dengan `iperf3`
1. Jalankan `iperf3 -s` pada komputer kedua di jaringan LAN/upstream (lihat penjelasan di `scripts/test-bandwidth-iperf3.ps1` mengapa server tidak diletakkan pada `192.168.137.1`).
2. Pada dashboard MBG -> **Perangkat**, pilih klien -> **Atur Limit** -> pilih profil **Hemat** (1024 kbps DL / 512 kbps UL) atau isi angka kustom (mis. 2000 kbps DL / 1000 kbps UL).
3. Dari perangkat klien hotspot, jalankan:
   - **Uji Download**: `iperf3 -c <IP_SERVER_UPSTREAM> -p 5201 -R -t 15` -> hasil steady-state umumnya berada di sekitar ~0.95–1.05 Mbps untuk limit 1024 kbps.
   - **Uji Upload**: `iperf3 -c <IP_SERVER_UPSTREAM> -p 5201 -t 15` -> hasil sekitar ~0.48–0.53 Mbps untuk limit 512 kbps.
4. Ubah ke **Unlimited** dan ulangi `iperf3` untuk memastikan throughput kembali penuh.

### Tahap 4 — Verifikasi Blokir Website (DNS + SNI + QUIC + DoT/DoH)
1. Buka **Situs Terblokir**, tambahkan `example.com` (atau aktifkan kategori **Media Sosial**).
2. Di **Pengaturan**, pastikan opsi **Blokir QUIC (UDP 443)** dan **Blokir DoT/DoH** aktif.
3. Dari klien, jalankan `nslookup example.com` -> harus mendapat **NXDOMAIN** (atau `0.0.0.0` jika opsi `zero_ip` dipilih).
4. Buka browser di klien menuju `https://example.com` (atau `https://tiktok.com`): koneksi HTTPS gagal segera (*Connection Reset* / tidak bisa dimuat) dan percobaan akses tercatat di halaman **Log -> Situs Terblokir**.
5. Uji aturan **Jadwal** dan **Per-Perangkat** dengan membatasi domain hanya untuk MAC klien A; pastikan klien B tetap dapat mengaksesnya.

### Tahap 5 — Verifikasi Registrasi MAC & Fail-Open Kill Switch
1. Buka **Registrasi MAC**, ubah mode ke **Mode Allowlist Ketat**.
2. Dari klien yang masih berstatus `pending`, coba buka internet -> seluruh paket forwarded di-drop sehingga internet terputus.
3. Klik **Approve** pada klien tersebut -> internet langsung pulih dalam 1–2 detik.
4. Uji **Fail-Open**: buka **Pengaturan -> Matikan Engine (Kill Switch)** atau hentikan proses `engine/main.py` -> jaringan klien harus kembali normal seketika tanpa terkunci.
