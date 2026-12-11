<#
.SYNOPSIS
  Menghapus Windows Service / Scheduled Task MBG Hotspot Manager (fail-open otomatis).
#>
$ErrorActionPreference = "SilentlyContinue"
$nssm = Get-Command nssm.exe -ErrorAction SilentlyContinue

if ($nssm) {
    & $nssm.Source stop MBG-PacketEngine
    & $nssm.Source remove MBG-PacketEngine confirm
    & $nssm.Source stop MBG-WebAPI
    & $nssm.Source remove MBG-WebAPI confirm
}

Stop-ScheduledTask -TaskName "MBG-PacketEngine"
Unregister-ScheduledTask -TaskName "MBG-PacketEngine" -Confirm:$false
Stop-ScheduledTask -TaskName "MBG-WebAPI"
Unregister-ScheduledTask -TaskName "MBG-WebAPI" -Confirm:$false

Write-Host "Service / Task MBG berhasil dihapus. Forwarding Windows kembali normal (fail-open)." -ForegroundColor Green
