<#
.SYNOPSIS
  Panduan & helper pengujian akurasi bandwidth limit menggunakan iperf3.
.DESCRIPTION
  PENTING: Packet engine MBG bekerja di layer NETWORK_FORWARD (trafik hotspot -> internet/LAN upstream).
  Trafik yang ditujukan langsung ke IP gateway laptop (192.168.137.1) berhenti di host lokal
  (layer NETWORK) sehingga tidak melewati forwarding NAT/ICS.
  Oleh karena itu, jalankan `iperf3 -s` di komputer lain pada jaringan LAN/upstream atau server publik,
  lalu jalankan `iperf3 -c` dari perangkat klien hotspot.
#>
[CmdletBinding()]
param(
    [string]$UpstreamServerIp = "<IP_SERVER_DI_LAN_UPSTREAM>",
    [int]$Port = 5201
)

Write-Host "=== Pengujian Akurasi Bandwidth Limit MBG (iperf3) ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "Langkah 1 (di komputer/server kedua di jaringan LAN atau internet):" -ForegroundColor Yellow
Write-Host "  iperf3 -s -p $Port"
Write-Host ""
Write-Host "Langkah 2 (di perangkat klien yang tersambung ke Mobile Hotspot Windows):" -ForegroundColor Green
Write-Host "  Uji Download (limit DL): iperf3 -c $UpstreamServerIp -p $Port -R -t 15"
Write-Host "  Uji Upload   (limit UL): iperf3 -c $UpstreamServerIp -p $Port -t 15"
Write-Host ""
Write-Host "Catatan: Pastikan IP server berada di luar subnet 192.168.137.0/24 agar trafik melewati"
Write-Host "WinDivert Layer.NETWORK_FORWARD (bukan trafik lokal ke 192.168.137.1)."
