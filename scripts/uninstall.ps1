#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\RfidWindowsLock",
    [switch]$PurgeConfig
)

$ErrorActionPreference = "Stop"

$svc = Get-Service -Name "RfidLockService" -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name "RfidLockService" -Force
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    }
    & sc.exe delete RfidLockService | Out-Null
    Write-Host "Removed RfidLockService."
}

$installedDll = Join-Path $InstallDir "RfidCredentialProvider.dll"
if (Test-Path $installedDll) {
    Start-Process -FilePath "regsvr32.exe" -ArgumentList "/u", "/s", "`"$installedDll`"" -Wait | Out-Null
    Write-Host "Unregistered RfidCredentialProvider.dll."
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
}

if ($PurgeConfig -and (Test-Path "C:\ProgramData\RfidWindowsLock")) {
    Remove-Item -Recurse -Force "C:\ProgramData\RfidWindowsLock"
    Write-Host "Purged C:\ProgramData\RfidWindowsLock."
}

Write-Host "Uninstall complete."
