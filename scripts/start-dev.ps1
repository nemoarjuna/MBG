<#
.SYNOPSIS
  Menjalankan MBG dalam mode pengembangan:
  - Backend API berjalan sebagai user biasa (hak minimal)
  - Packet Engine diluncurkan dengan elevasi UAC Administrator
#>
[CmdletBinding()]
param(
    [string]$BindHost = "127.0.0.1",
    [int]$ApiPort = 8765,
    [switch]$DryRun
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

# Deteksi bila binary Python terpisah dari direktori Lib (mis. C:\Python315 + AppData\...\Python315\Lib)
$PyHome = ""
$cfgPath = Join-Path $ProjectRoot ".venv\pyvenv.cfg"
if (Test-Path $cfgPath) {
    $homeLine = (Get-Content $cfgPath | Where-Object { $_ -match '^home\s*=' } | Select-Object -First 1)
    if ($homeLine) {
        $baseHome = ($homeLine -split '=', 2)[1].Trim()
        if (-not (Test-Path (Join-Path $baseHome "Lib\encodings"))) {
            $altHome = Join-Path $env:LOCALAPPDATA "Programs\Python\Python315"
            if (Test-Path (Join-Path $altHome "Lib\encodings")) {
                $PyHome = $altHome
            }
        }
    }
}

$env:PYTHONPATH = $ProjectRoot
if ($PyHome) { $env:PYTHONHOME = $PyHome }

Write-Host "Menjalankan Packet Engine..." -ForegroundColor Cyan
$envPrefix = "`$env:PYTHONPATH='$ProjectRoot';"
if ($PyHome) { $envPrefix += " `$env:PYTHONHOME='$PyHome';" }

if ($DryRun) {
    Start-Process -FilePath $VenvPython -ArgumentList "-m engine.main --dry-run" -WorkingDirectory $ProjectRoot
} else {
    $cmd = "$envPrefix Set-Location '$ProjectRoot'; & '$VenvPython' -m engine.main"
    Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $cmd) -Verb RunAs
}

Write-Host "Menjalankan Backend FastAPI (hak minimal) di http://${BindHost}:${ApiPort} ..." -ForegroundColor Green
$env:MBG_API_HOST = $BindHost
$env:MBG_API_PORT = "$ApiPort"
& $VenvPython -m backend.main
