# MBG — Hotspot Manager untuk Windows 10/11

Aplikasi dashboard web lokal untuk memantau dan mengontrol perangkat yang terhubung ke **Mobile Hotspot (ICS)** bawaan Windows 10/11, menggunakan **WinDivert 2.x (`NETWORK_FORWARD`)**, **FastAPI + WebSocket**, dan **React + Tailwind CSS**.

## Fitur Utama
1. **Deteksi Otomatis Hotspot & Perangkat**: Mendeteksi interface virtual Mobile Hotspot & subnet ICS (`192.168.137.0/24`) secara otomatis via Registry + `iphlpapi.dll` tanpa hardcode; memetakan IP-MAC dari tabel ARP/neighbor dan mempertahankan identitas perangkat berdasarkan MAC saat IP berubah.
2. **Monitoring Kecepatan Real-Time**: Menghitung byte DL/UL per MAC, live chart ~1,2 detik via WebSocket, dan riwayat harian/mingguan di SQLite.
3. **Batas Kecepatan (Token Bucket)**: Limit DL/UL per perangkat dengan mode *bounded delay + tail-drop* atau *strict drop*, profil preset (`Hemat`, `Normal`, `Unlimited`), serta limit default perangkat baru.
4. **Content Moderation**: Blokir domain global/per-perangkat, kategori siap pakai, impor blocklist, jadwal waktu, intersepsi DNS (`NXDOMAIN`/`0.0.0.0`/`drop`), inspeksi TLS SNI (`TCP RST`), blokir QUIC (`UDP 443`), serta blokir DoT (`853`) & DoH publik.
5. **Registrasi MAC & Keamanan**: Mode `Open` vs `Allowlist`, persetujuan perangkat baru, login admin Argon2id + JWT, pemisahan proses (Engine = Admin, Web API = hak minimal) via IPC lokal ber-HMAC, audit log, **Reset semua aturan**, dan **Kill Switch (fail-open)**.

## Keterbatasan yang Diketahui
- **Batas 8 Klien**: Mobile Hotspot Windows (Wi-Fi Direct ICS) dibatasi maksimal 8 perangkat secara bawaan oleh OS.
- **Throughput MVP Python**: `pydivert` Python efektif untuk ~80–200 Mbps (lihat panduan migrasi ke Go/Rust di [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).
- **Bypass Terenkripsi**: ECH (*Encrypted Client Hello*), VPN, atau proxy eksternal dapat melewati inspeksi DNS & SNI.
- **MAC Acak (Private Address)**: Ponsel Android/iOS modern menggunakan MAC acak per SSID; matikan fitur Private Address untuk SSID hotspot ini agar aturan per-MAC konsisten.

Lihat [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) dan [docs/INSTALL_AND_TEST.md](docs/INSTALL_AND_TEST.md) untuk detail lengkap.
