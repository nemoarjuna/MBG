# Arsitektur MBG Hotspot Manager

## 1. Ringkasan Arsitektur (3 Proses Terpisah)

```
+-------------------------------------------------------------------+
| Windows 10/11 Mobile Hotspot (ICS) — 192.168.137.0/24             |
| Klien (HP/Laptop) <---> Wi-Fi Direct Virtual Adapter <---> Kernel |
+------------------------------------------------------------+------+
                                                             |
                                  WinDivert 2.x (NETWORK_FORWARD + NETWORK:53)
                                                             v
+-------------------------------------------------------------------+
| 1. Packet Engine (engine/main.py) — Hak Administrator / SYSTEM    |
|  - Hotspot & ARP/Neighbor Auto-Detection (iphlpapi.dll)           |
|  - MAC Guard (Allowlist / Open mode)                              |
|  - Content Filter (DNS 53, TLS SNI 443, QUIC UDP 443, DoT/DoH)    |
|  - Token Bucket Limiter (per-MAC DL/UL, delay queue / drop)       |
|  - Stats Counter & Fail-Open Shutdown                             |
+-------------------------------+-----------------------------------+
                                | Local IPC (127.0.0.1:8766 + HMAC-SHA256)
                                v
+-------------------------------------------------------------------+
| 2. Backend API (backend/main.py) — Hak Minimal (Non-Admin)        |
|  - FastAPI REST + WebSocket (/ws/telemetry)                       |
|  - Auth Argon2id + JWT + Rate Limiter + Local-Only Middleware     |
|  - SQLite WAL (devices, usage_history, rules, audit_log)          |
+-------------------------------+-----------------------------------+
                                | HTTP/WS (Bind 127.0.0.1:8765 / lokal)
                                v
+-------------------------------------------------------------------+
| 3. Frontend Dashboard (React + TypeScript + Tailwind CSS)         |
|  - Responsif HP & Desktop, Bahasa Indonesia, Mode Gelap/Terang    |
+-------------------------------------------------------------------+
```

## 2. Mengapa Memilih WinDivert 2.x (`NETWORK_FORWARD`)?

Windows Mobile Hotspot menggunakan Internet Connection Sharing (ICS) yang melakukan **L3 routing + NAT** di kernel Windows antara adapter virtual Wi-Fi Direct (`192.168.137.1`) dan adapter internet upstream.

- **WinDivert `Layer.NETWORK_FORWARD`**: mencegat paket IP yang diteruskan (*forwarded*) antara klien hotspot dan internet pada level kernel dengan kemampuan **inspect, delay, drop, dan inject** (mis. memalsukan respons DNS NXDOMAIN/0.0.0.0 atau mengirim TCP RST pada TLS ClientHello SNI).
- **WinDivert `Layer.NETWORK` (khusus port 53 ke gateway ICS)**: karena DHCP ICS memberi klien alamat DNS `192.168.137.1` (proxy DNS lokal Windows), paket DNS klien menuju `192.168.137.1:53` masuk ke `NETWORK` (bukan `NETWORK_FORWARD`). Engine menangani kedua layer sekaligus.
- **Fail-Open**: ketika handle WinDivert ditutup (stop, kill switch, atau crash proses), kernel Windows otomatis mengembalikan penerusan paket normal tanpa menyisakan aturan yang mengunci jaringan.

## 3. Alternatif yang Dipertimbangkan & Alasan Ditolak

| Alternatif | Alasan Ditolak |
|---|---|
| `tc`, `iptables`, `nftables`, `hostapd`, `dnsmasq` | Hanya berjalan di Linux; tidak ada di kernel Windows. |
| Windows Firewall / QoS Policy (`New-NetQosPolicy`) | Hanya berlaku untuk trafik endpoint host lokal Windows, **tidak berlaku** untuk trafik forwarded/NAT ICS antar interface. |
| NDIS LWF / WFP Kernel Driver kustom (C/C++) | Memerlukan WDK, EV Code Signing Certificate berbayar, serta berisiko BSOD saat pengembangan; WinDivert sudah menyediakan driver WFP/NDIS yang ditandatangani Microsoft. |
| ARP Spoofing / MITM Proxy di user-space | Tidak stabil di Wi-Fi Direct Windows, tidak diperlukan karena laptop *sudah* menjadi gateway L3 resmi, dan MITM TLS membutuhkan instalasi CA root di semua perangkat klien. |
| WinPcap / Npcap | Bersifat *passive capture*; tidak bisa men-drop atau men-delay paket secara deterministik sebelum diteruskan kernel. |

## 4. Batas Performa MVP (Python + `pydivert`) & Panduan Migrasi ke Go/Rust

### Perkiraan Throughput MVP Python + `pydivert`
Setiap paket melewati batas C↔Python (ctypes/pydivert) dan terkena GIL Python:
- **Throughput wajar pada CPU laptop modern (single-core packet loop)**: sekitar **80 – 200 Mbps** total (atau **~15.000 – 35.000 paket/detik** untuk ukuran rata-rata 1200–1500 byte).
- Cukup untuk koneksi internet rumahan/tethering standar (10–150 Mbps) dan batas maksimal **8 perangkat** Windows Mobile Hotspot.
- Pada beban tinggi (>250 Mbps atau banjir paket kecil UDP), latensi jitter dan pemakaian 1 core CPU akan meningkat.

### Catatan Migrasi Packet Engine ke **Go** atau **Rust**
Karena arsitektur MBG sudah memisahkan **Packet Engine** (`engine/`) dari **Backend API** (`backend/`) melalui kontrak IPC JSON+HMAC di `127.0.0.1:8766`, **Backend FastAPI dan Frontend React tidak perlu diubah** saat mengganti packet engine:
1. Pertahankan protokol IPC (`ping`, `get_telemetry`, `sync_rules`, `set_kill_switch`, `reset_all`) dan baca aturan langsung dari SQLite (`data/mbg.db`) atau terima payload aturan saat `sync_rules`.
2. **Opsi Rust (paling cepat, zero-GC)**: gunakan crate `windivert` (`windivert-sys`) + `etherparse` (zero-copy header parsing) + `tokio`/`crossbeam`. Throughput dapat mencapai **1 – 5+ Gbps** dengan konsumsi CPU jauh lebih rendah.
3. **Opsi Go**: gunakan binding `godivert` / `WinDivert` CGO + `gopacket/layers` + goroutine worker untuk shaper queue. Throughput umumnya **500 Mbps – 2 Gbps**.
4. Catatan penting migrasi: pastikan queue token-bucket tetap *bounded* agar memori tidak membengkak dan handle WinDivert ditutup pada `CTRL_C_EVENT` / `SERVICE_CONTROL_STOP` demi mempertahankan sifat **fail-open**.

## 5. Penjelasan Pilihan Delay vs Drop pada Token Bucket

- **Mode `delay` (default di MBG)**: paket yang sedikit melebihi kuota ditahan sementara di antrean terbatas (`max_queue_packets = 64`, `max_delay = 150 ms`) oleh thread terpisah (tanpa memblokir loop `recv()`), lalu dikirim saat token terisi. Jika antrean penuh, paket berlebih di-*tail-drop*.
  - *Dampak ke TCP*: menghaluskan *micro-burst* sehingga mencegah lonjakan retransmisi TCP pada kecepatan rendah (512 kbps – 2 Mbps), sementara *tail-drop* saat antrean penuh tetap memberi sinyal kongesti ke pengirim (CUBIC/BBR) agar menurunkan *cwnd*.
- **Mode `drop` (strict policing)**: paket tanpa token langsung di-drop tanpa antrean.
  - *Dampak ke TCP*: latensi antrean 0 ms, namun aliran TCP berkecepatan tinggi mengalami *sawtooth* lebih tajam dan lebih banyak retransmisi.
