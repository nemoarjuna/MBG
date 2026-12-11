<#
.SYNOPSIS
  Mengaktifkan, menonaktifkan, atau memeriksa status Mobile Hotspot Windows 10/11
  menggunakan WinRT NetworkOperatorTetheringManager.
#>
[CmdletBinding()]
param(
    [ValidateSet("Status", "Start", "Stop")]
    [string]$Action = "Status",
    [string]$Ssid = "",
    [string]$Passphrase = ""
)

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Runtime.WindowsRuntime

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq "AsTask" -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq "IAsyncOperation``1"
})[0]

function Await-WinRT($WinRtTask, $ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

[Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType=WindowsRuntime] | Out-Null
[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime] | Out-Null

$profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
if (-not $profile) {
    throw "Tidak ada profil koneksi internet aktif yang dapat dibagikan oleh Mobile Hotspot."
}

$tetheringManager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)

if ($Ssid -and $Passphrase) {
    $cfg = $tetheringManager.GetCurrentAccessPointConfiguration()
    $cfg.Ssid = $Ssid
    $cfg.Passphrase = $Passphrase
    $asyncOp = $tetheringManager.ConfigureAccessPointAsync($cfg)
    $asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq "AsTask" -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq "IAsyncAction"
    })[0]
    $asTaskAction.Invoke($null, @($asyncOp)).Wait(-1) | Out-Null
    Write-Host "Konfigurasi SSID hotspot diperbarui: $Ssid" -ForegroundColor Cyan
}

$curState = $tetheringManager.TetheringOperationalState
Write-Host "Status saat ini: $curState (Klien aktif: $($tetheringManager.ClientCount)/$($tetheringManager.MaxClientCount))"

if ($Action -eq "Start") {
    if ($curState -eq "On") {
        Write-Host "Mobile Hotspot sudah aktif." -ForegroundColor Green
        exit 0
    }
    $res = Await-WinRT ($tetheringManager.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    Write-Host "Hasil Start Hotspot: $($res.Status)" -ForegroundColor Cyan
    if ($res.Status -ne "Success") {
        throw "Gagal menyalakan Mobile Hotspot: $($res.AdditionalErrorMessage)"
    }
} elseif ($Action -eq "Stop") {
    if ($curState -eq "Off") {
        Write-Host "Mobile Hotspot sudah nonaktif." -ForegroundColor Yellow
        exit 0
    }
    $res = Await-WinRT ($tetheringManager.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    Write-Host "Hasil Stop Hotspot: $($res.Status)" -ForegroundColor Yellow
}
