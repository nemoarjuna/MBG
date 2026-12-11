<#
.SYNOPSIS
  Mendaftarkan MBG sebagai 2 proses terpisah yang auto-start saat Windows menyala:
  1) MBG-PacketEngine (Service Administrator / LocalSystem untuk WinDivert 2.x)
  2) MBG-WebAPI (Task/Service non-admin hak minimal, hanya bind ke interface lokal)
.NOTES
  Jalankan sebagai Administrator. Mendukung NSSM (direkomendasikan) atau Scheduled Task.
#>
[CmdletBinding()]
param(
    [string]$BindHost = "127.0.0.1",
    [int]$ApiPort = 8765,
    [string]$NssmPath = "nssm.exe"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$LogDir = Join-Path $ProjectRoot "data\logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Script ini wajib dijalankan sebagai Administrator."
}

if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment tidak ditemukan di $VenvPython. Jalankan setup-mbg.ps1 terlebih dahulu."
}

$nssm = Get-Command $NssmPath -ErrorAction SilentlyContinue

if ($nssm) {
    Write-Host "Menggunakan NSSM ($($nssm.Source)) untuk mendaftarkan Windows Service..." -ForegroundColor Cyan

    # 1. Service Packet Engine (LocalSystem / Administrator)
    & $nssm.Source stop MBG-PacketEngine 2>$null | Out-Null
    & $nssm.Source remove MBG-PacketEngine confirm 2>$null | Out-Null
    & $nssm.Source install MBG-PacketEngine $VenvPython "-m engine.main"
    & $nssm.Source set MBG-PacketEngine AppDirectory $ProjectRoot
    & $nssm.Source set MBG-PacketEngine AppEnvironmentExtra "PYTHONPATH=$ProjectRoot"
    & $nssm.Source set MBG-PacketEngine DisplayName "MBG Hotspot Packet Engine (WinDivert)"
    & $nssm.Source set MBG-PacketEngine Description "Packet engine WinDivert NETWORK_FORWARD untuk MBG Hotspot Manager"
    & $nssm.Source set MBG-PacketEngine Start SERVICE_AUTO_START
    & $nssm.Source set MBG-PacketEngine AppStdout (Join-Path $LogDir "engine.stdout.log")
    & $nssm.Source set MBG-PacketEngine AppStderr (Join-Path $LogDir "engine.stderr.log")
    & $nssm.Source set MBG-PacketEngine AppRotateFiles 1
    & $nssm.Source start MBG-PacketEngine

    # 2. Service Web API (LocalService / hak minimal, tanpa Admin)
    & $nssm.Source stop MBG-WebAPI 2>$null | Out-Null
    & $nssm.Source remove MBG-WebAPI confirm 2>$null | Out-Null
    & $nssm.Source install MBG-WebAPI $VenvPython "-m backend.main"
    & $nssm.Source set MBG-WebAPI AppDirectory $ProjectRoot
    & $nssm.Source set MBG-WebAPI AppEnvironmentExtra "PYTHONPATH=$ProjectRoot" "MBG_API_HOST=$BindHost" "MBG_API_PORT=$ApiPort"
    & $nssm.Source set MBG-WebAPI ObjectName "NT AUTHORITY\LocalService"
    & $nssm.Source set MBG-WebAPI DisplayName "MBG Hotspot Web Dashboard API"
    & $nssm.Source set MBG-WebAPI Start SERVICE_AUTO_START
    & $nssm.Source set MBG-WebAPI AppStdout (Join-Path $LogDir "api.stdout.log")
    & $nssm.Source set MBG-WebAPI AppStderr (Join-Path $LogDir "api.stderr.log")
    & $nssm.Source set MBG-WebAPI AppRotateFiles 1

    # Pastikan NT AUTHORITY\LocalService punya izin baca/tulis folder data SQLite & .ipc_secret
    icacls (Join-Path $ProjectRoot "data") /grant "NT AUTHORITY\LocalService:(OI)(CI)M" /T | Out-Null
    & $nssm.Source start MBG-WebAPI

    Write-Host "Service MBG-PacketEngine (SYSTEM) dan MBG-WebAPI (LocalService) aktif!" -ForegroundColor Green
} else {
    Write-Warning "NSSM tidak ditemukan di PATH. Menggunakan Windows Scheduled Task sebagai fallback..."

    $engineAction = New-ScheduledTaskAction -Execute $VenvPython -Argument "-m engine.main" -WorkingDirectory $ProjectRoot
    $engineTrigger = New-ScheduledTaskTrigger -AtStartup
    $enginePrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName "MBG-PacketEngine" -Action $engineAction -Trigger $engineTrigger -Principal $enginePrincipal -Force | Out-Null

    $apiAction = New-ScheduledTaskAction -Execute $VenvPython -Argument "-m backend.main" -WorkingDirectory $ProjectRoot
    $apiTrigger = New-ScheduledTaskTrigger -AtLogOn
    $apiPrincipal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName "MBG-WebAPI" -Action $apiAction -Trigger $apiTrigger -Principal $apiPrincipal -Force | Out-Null

    Start-ScheduledTask -TaskName "MBG-PacketEngine"
    Start-ScheduledTask -TaskName "MBG-WebAPI"
    Write-Host "Scheduled Task MBG-PacketEngine (SYSTEM) dan MBG-WebAPI (Limited User) terdaftar & dijalankan!" -ForegroundColor Green
}

Write-Host "Buka dashboard di: http://${BindHost}:${ApiPort}" -ForegroundColor Cyan
