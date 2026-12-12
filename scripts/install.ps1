#Requires -RunAsAdministrator
param(
    [string]$BuildDir = "$PSScriptRoot\..\windows\build\Release",
    [string]$InstallDir = "$env:ProgramFiles\RfidWindowsLock"
)

$ErrorActionPreference = "Stop"

$dllPath = Join-Path $BuildDir "RfidCredentialProvider.dll"
$svcPath = Join-Path $BuildDir "RfidLockService.exe"
$cliPath = Join-Path $BuildDir "rfid-lock-cli.exe"

foreach ($f in @($dllPath, $svcPath, $cliPath)) {
    if (-not (Test-Path $f)) {
        throw "Missing build artifact: $f. Build the Windows solution first."
    }
}

Write-Host "Stopping existing RfidLockService if running..."
$existing = Get-Service -Name "RfidLockService" -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name "RfidLockService" -Force
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force $dllPath $InstallDir
Copy-Item -Force $svcPath $InstallDir
Copy-Item -Force $cliPath $InstallDir

$installedDll = Join-Path $InstallDir "RfidCredentialProvider.dll"
$installedSvc = Join-Path $InstallDir "RfidLockService.exe"
$installedCli = Join-Path $InstallDir "rfid-lock-cli.exe"

Write-Host "Registering Custom Windows Credential Provider..."
$regProc = Start-Process -FilePath "regsvr32.exe" -ArgumentList "/s", "`"$installedDll`"" -Wait -PassThru
if ($regProc.ExitCode -ne 0) {
    throw "regsvr32 failed with exit code $($regProc.ExitCode)"
}

Write-Host "Installing RfidLockService..."
if (-not $existing) {
    & sc.exe create RfidLockService binPath= "`"$installedSvc`"" start= auto DisplayName= "RFID Windows Lock Service" | Out-Null
    & sc.exe description RfidLockService "Authenticates ESP32 RC522 RFID scans over USB Serial to lock/unlock Windows." | Out-Null
    & sc.exe failure RfidLockService reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
} else {
    & sc.exe config RfidLockService binPath= "`"$installedSvc`"" start= auto | Out-Null
}

$configFile = "C:\ProgramData\RfidWindowsLock\config.dat"
if (-not (Test-Path $configFile)) {
    Write-Host ""
    Write-Host "Running first-time setup (provision ESP32 + enroll RFID card + DPAPI credentials)..." -ForegroundColor Cyan
    & "$installedCli" setup
    if ($LASTEXITCODE -ne 0) {
        throw "Setup failed. You can re-run '$installedCli setup' as Administrator."
    }
}

Write-Host "Starting RfidLockService..."
Start-Service -Name "RfidLockService"
Write-Host "Done! Tap your enrolled RFID card to lock/unlock Windows." -ForegroundColor Green
