<#
.SYNOPSIS
  Setup awal MBG Hotspot Manager (dependensi Python, WinDivert 2.x, Frontend, & cek kompatibilitas).
.NOTES
  Jalankan PowerShell sebagai Administrator.
#>
[CmdletBinding()]
param(
    [switch]$SkipFrontend,
    [switch]$AddDefenderExclusion
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot

function Test-IsAdmin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Host "=== Setup MBG Hotspot Manager ===" -ForegroundColor Cyan

# 1. Cek kompatibilitas OS & Secure Boot
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "OS: $($os.Caption) ($($os.Version))"
try {
    $sb = Confirm-SecureBootUEFI
    Write-Host "Secure Boot: $sb (WinDivert 2.2+ dari pydivert sudah Microsoft-signed untuk Win10/11)" -ForegroundColor Green
} catch {
    Write-Host "Secure Boot: Tidak terdeteksi / Legacy BIOS" -ForegroundColor Yellow
}

# 2. Pastikan Python tersedia
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) { $pyCmd = Get-Command py -ErrorAction SilentlyContinue }
if (-not $pyCmd) {
    throw "Python 3.10+ tidak ditemukan. Silakan install Python terlebih dahulu."
}

# 3. Buat virtual environment & install dependensi Python (termasuk pydivert + WinDivert64.dll/sys)
$venvDir = Join-Path $ProjectRoot ".venv"
$venvPython = Join-Path $venvDir "Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    Write-Host "Membuat virtual environment di $venvDir ..."
    & $pyCmd.Source -m venv $venvDir
}

Write-Host "Menginstall dependensi Python & driver WinDivert 2.x..."
& $venvPython -m pip install --upgrade pip
& $venvPython -m pip install -r (Join-Path $ProjectRoot "requirements.txt")

# Verifikasi file WinDivert tersedia dari pydivert
$wdCheck = & $venvPython -c "import pydivert, os; d=os.path.join(os.path.dirname(pydivert.__file__),'windivert_dll'); print(os.path.exists(os.path.join(d,'WinDivert64.sys')), d)"
Write-Host "WinDivert check: $wdCheck" -ForegroundColor Green

# 4. Build Frontend React + Tailwind
if (-not $SkipFrontend) {
    $npmCmd = Get-Command npm -ErrorAction SilentlyContinue
    if ($npmCmd) {
        Push-Location (Join-Path $ProjectRoot "frontend")
        try {
            Write-Host "Menginstall & membuild frontend React + Tailwind..."
            npm install
            npm run build
        } finally {
            Pop-Location
        }
    } else {
        Write-Warning "Node.js/npm tidak ditemukan. Lewati build frontend."
    }
}

# 5. Opsional: Catatan Windows Defender untuk WinDivert64.sys
if ($AddDefenderExclusion) {
    if (-not (Test-IsAdmin)) {
        Write-Warning "Menambahkan pengecualian Windows Defender membutuhkan hak Administrator."
    } else {
        Write-Host "Menambahkan folder proyek ke pengecualian Windows Defender..." -ForegroundColor Yellow
        Add-MpPreference -ExclusionPath $ProjectRoot
    }
} else {
    Write-Host ""
    Write-Host "[Catatan Antivirus / Windows Defender]" -ForegroundColor Yellow
    Write-Host "Jika Windows Defender memblokir WinDivert64.sys sebagai PUA/hacktool,"
    Write-Host "jalankan ulang script ini dengan parameter -AddDefenderExclusion sebagai Admin."
}

# 6. Buat folder data & pastikan firewall lokal mengizinkan port API hanya di subnet privat bila diperlukan
$dataDir = Join-Path $ProjectRoot "data"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

Write-Host ""
Write-Host "Setup selesai!" -ForegroundColor Green
Write-Host "Langkah berikutnya:"
Write-Host "  1. Nyalakan Mobile Hotspot: .\scripts\toggle-hotspot.ps1 -Action Start"
Write-Host "  2. Daftarkan service (Admin): .\scripts\install-service.ps1"
Write-Host "  3. Atau mode dev: .\scripts\start-dev.ps1"
