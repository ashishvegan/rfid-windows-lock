# RFID Windows Lock (ESP32 30-Pin + RC522)

Production-ready, state-aware **Windows Lock & Unlock** using an **ESP32 (30-Pin)** and **MFRC522 (RC522)** RFID reader.

- **Scan valid card when unlocked** -> locks Windows immediately.
- **Scan valid card when locked** -> unlocks Windows natively via a **Custom Windows Credential Provider**.

---

## Why This Architecture Is Best (vs. BLE HID / Keyboard Emulation)

| Feature | **USB Serial + Windows Service + Credential Provider (This Repo)** | BLE HID Keyboard (`Win+L` + typing PIN) |
| :--- | :--- | :--- |
| **Windows password on ESP32?** | **No** (never leaves Windows; DPAPI encrypted on PC) | **Yes** (plaintext PIN/password in ESP32 flash) |
| **State-aware toggle?** | **Yes** (checks `WTS_SESSIONSTATE_LOCK` before acting) | **No** (blindly types password into open apps if unlocked) |
| **Replay / spoof protection** | **256-bit HMAC-SHA256 challenge-response** per scan | None |
| **Hardware compatibility** | Works on classic **30-pin ESP32** (no native USB HID needed) | Classic ESP32 only has BLE HID (unstable across sleep/boot) |
| **Lock-screen reliability** | Native `ICredentialProvider` inside `LogonUI.exe` | Fragile timing & BLE reconnect delays |

---

## Hardware Wiring (ESP32 30-Pin DevKit v1 <-> RC522)

> **WARNING:** Always power the RC522 from **3.3V**, never 5V.

| RC522 Pin | ESP32 (30-Pin) Pin |
| :--- | :--- |
| `SDA (SS)` | `GPIO 5` |
| `SCK` | `GPIO 18` |
| `MOSI` | `GPIO 23` |
| `MISO` | `GPIO 19` |
| `IRQ` | Not connected |
| `GND` | `GND` |
| `RST` | `GPIO 22` |
| `3.3V` | `3V3` |

Optional:
- Built-in blue LED on `GPIO 2` blinks on success/error.
- Optional buzzer on `GPIO 4` (`+` to GPIO 4, `-` to GND).
- Hold the ESP32 **BOOT** button (`GPIO 0`) for **5 seconds** to factory-reset stored secrets & cards.

---

## Project Structure

- `firmware/` — PlatformIO ESP32 firmware (`mbedTLS` SHA-256 + HMAC-SHA256, NVS `Preferences`, 2.5s card debounce)
- `windows/common/` — Shared protocol constants & Windows DPAPI + CNG (`BCrypt`) helpers
- `windows/credential_provider/` — `RfidCredentialProvider.dll` (`ICredentialProvider` COM DLL for `LogonUI.exe`)
- `windows/service/` — `RfidLockService.exe` (Windows Service, COM port auto-discovery, challenge-response, `WTS` lock/unlock)
- `windows/cli/` — `rfid-lock-cli.exe` (Provisioning, DPAPI credential setup, card enrollment)
- `scripts/` — `install.ps1` and `uninstall.ps1` (Admin PowerShell)
- `.github/workflows/build.yml` — Automated CI build for Windows x64 binaries & ESP32 firmware

---

## Build & Setup

### 1. Flash the ESP32 Firmware
Using PlatformIO:
```powershell
cd firmware
pio run -t upload
```

### 2. Build the Windows Binaries (x64)
Requires **Visual Studio 2022** (or **Build Tools for Visual Studio** with C++ Desktop workload + Windows SDK) and **CMake**:
```powershell
cmake -S windows -B windows\build -A x64
cmake --build windows\build --config Release
```
*(Alternatively, push to GitHub to build automatically via `.github/workflows/build.yml`.)*

### 3. Install & Enroll (Run PowerShell as Administrator)
```powershell
.\scripts\install.ps1
```
This will:
1. Copy binaries to `C:\Program Files\RfidWindowsLock\`.
2. Register `RfidCredentialProvider.dll` via `regsvr32`.
3. Install `RfidLockService` (auto-start on boot, auto-restart on failure).
4. Run `rfid-lock-cli.exe setup` to pair the ESP32 with a 256-bit HMAC secret, store your Windows credentials encrypted via **DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`)** in `C:\ProgramData\RfidWindowsLock\config.dat` (ACL locked to `SYSTEM` + `Administrators`), and enroll your first RFID card.
5. Start `RfidLockService`.

### 4. Managing Cards Later (as Administrator)
Stop the service briefly so the CLI can access the COM port:
```powershell
Stop-Service RfidLockService
& "C:\Program Files\RfidWindowsLock\rfid-lock-cli.exe" enroll-card
& "C:\Program Files\RfidWindowsLock\rfid-lock-cli.exe" list-cards
Start-Service RfidLockService
```

### Uninstall
```powershell
.\scripts\uninstall.ps1 -PurgeConfig
```
