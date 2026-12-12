#include "../common/Protocol.h"
#include "../common/CryptoDpapi.h"
#include "SerialPort.h"
#include "SessionManager.h"

#include <windows.h>
#include <sddl.h>
#include <iostream>
#include <string>
#include <vector>
#include <sstream>

static SERVICE_STATUS        g_serviceStatus{};
static SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
static HANDLE                g_stopEvent = nullptr;
static bool                  g_consoleMode = false;

static CRITICAL_SECTION      g_pipeCs{};
static HANDLE                g_hCredPipe = INVALID_HANDLE_VALUE;
static HANDLE                g_pipeThread = nullptr;

static void LogMsg(const std::string& msg) {
    if (g_consoleMode) {
        std::cout << "[RfidLockService] " << msg << std::endl;
    } else {
        std::string line = "[RfidLockService] " + msg + "\n";
        OutputDebugStringA(line.c_str());
    }
}

static HANDLE CreateSecureCredPipe() {
    PSECURITY_DESCRIPTOR pSD = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)", SDDL_REVISION_1, &pSD, nullptr)) {
        return INVALID_HANDLE_VALUE;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = pSD;
    sa.bInheritHandle = FALSE;

    HANDLE hPipe = CreateNamedPipeW(
        RfidLock::PIPE_NAME,
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_WAIT,
        4,
        256,
        0,
        1000,
        &sa);

    LocalFree(pSD);
    return hPipe;
}

static DWORD WINAPI PipeServerThread(LPVOID) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    while (WaitForSingleObject(g_stopEvent, 0) != WAIT_OBJECT_0) {
        HANDLE hPipe = CreateSecureCredPipe();
        if (hPipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(g_stopEvent, 500);
            continue;
        }

        ResetEvent(ov.hEvent);
        BOOL connected = ConnectNamedPipe(hPipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = { g_stopEvent, ov.hEvent };
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0) {
                    CancelIo(hPipe);
                    CloseHandle(hPipe);
                    break;
                }
                DWORD dummy = 0;
                connected = GetOverlappedResult(hPipe, &ov, &dummy, FALSE);
            } else if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            }
        }

        if (!connected) {
            CloseHandle(hPipe);
            continue;
        }

        EnterCriticalSection(&g_pipeCs);
        if (g_hCredPipe != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(g_hCredPipe);
            CloseHandle(g_hCredPipe);
        }
        g_hCredPipe = hPipe;
        LeaveCriticalSection(&g_pipeCs);

        LogMsg("Credential Provider connected to pipe.");

        // Wait until stop event or pipe is closed by TriggerUnlock / client disconnect
        while (WaitForSingleObject(g_stopEvent, 250) != WAIT_OBJECT_0) {
            EnterCriticalSection(&g_pipeCs);
            bool stillValid = (g_hCredPipe == hPipe);
            LeaveCriticalSection(&g_pipeCs);
            if (!stillValid) break;
        }
    }

    if (ov.hEvent) CloseHandle(ov.hEvent);
    return 0;
}

static bool TriggerCredentialProviderUnlock() {
    EnterCriticalSection(&g_pipeCs);
    HANDLE hPipe = g_hCredPipe;
    bool sent = false;
    if (hPipe != INVALID_HANDLE_VALUE) {
        const char msg[] = "UNLOCK\n";
        DWORD written = 0;
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (WriteFile(hPipe, msg, sizeof(msg) - 1, &written, &ov)) {
            sent = (written == sizeof(msg) - 1);
        } else if (GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0 &&
                GetOverlappedResult(hPipe, &ov, &written, FALSE)) {
                sent = (written == sizeof(msg) - 1);
            }
        }
        if (ov.hEvent) CloseHandle(ov.hEvent);

        if (!sent) {
            DisconnectNamedPipe(hPipe);
            CloseHandle(hPipe);
            g_hCredPipe = INVALID_HANDLE_VALUE;
        }
    }
    LeaveCriticalSection(&g_pipeCs);
    return sent;
}

static bool TryConnectEsp32(RfidLock::SerialPort& port, const std::wstring& preferredPort) {
    std::vector<std::wstring> candidates;
    if (!preferredPort.empty()) {
        candidates.push_back(preferredPort);
    } else {
        candidates = RfidLock::SerialPort::EnumerateComPorts();
    }

    for (const auto& com : candidates) {
        if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) return false;
        if (!port.Open(com, 115200)) continue;

        if (!port.WriteLine("PING")) {
            port.Close();
            continue;
        }

        ULONGLONG start = GetTickCount64();
        std::string line;
        while (GetTickCount64() - start < 700) {
            if (port.ReadLine(line, 200)) {
                if (line.rfind("PONG ", 0) == 0 && line.find("ESP32-RFID-LOCK") != std::string::npos) {
                    LogMsg("Connected to ESP32-RFID-LOCK");
                    return true;
                }
            }
        }
        port.Close();
    }
    return false;
}

static void HandleScanRequest(RfidLock::SerialPort& port,
                              const std::string& uidHashHex,
                              const uint8_t deviceSecret[RfidLock::SECRET_LEN]) {
    uint8_t uidHash[RfidLock::HASH_LEN];
    if (!RfidLock::HexToBytes(uidHashHex, uidHash, RfidLock::HASH_LEN)) {
        port.WriteLine("ERR BAD_UID");
        return;
    }

    uint8_t nonce[32];
    if (!RfidLock::GenerateRandomBytes(nonce, sizeof(nonce))) {
        port.WriteLine("ERR RNG_FAIL");
        return;
    }

    std::string nonceHex = RfidLock::BytesToHex(nonce, sizeof(nonce));
    if (!port.WriteLine("CHALLENGE " + nonceHex)) {
        return;
    }

    std::string resp;
    ULONGLONG start = GetTickCount64();
    bool gotAuth = false;
    while (GetTickCount64() - start < 3000) {
        if (port.ReadLine(resp, 300)) {
            if (resp.rfind("AUTH ", 0) == 0) {
                gotAuth = true;
                break;
            }
        }
    }

    if (!gotAuth) {
        LogMsg("Challenge timeout");
        port.WriteLine("ERR TIMEOUT");
        return;
    }

    std::istringstream iss(resp);
    std::string cmd, respUidHex, respMacHex;
    iss >> cmd >> respUidHex >> respMacHex;

    uint8_t respMac[RfidLock::HASH_LEN];
    if (respUidHex != uidHashHex || !RfidLock::HexToBytes(respMacHex, respMac, RfidLock::HASH_LEN)) {
        port.WriteLine("ERR MALFORMED_AUTH");
        return;
    }

    uint8_t msg[64];
    memcpy(msg, nonce, 32);
    memcpy(msg + 32, uidHash, RfidLock::HASH_LEN);

    uint8_t expectedMac[RfidLock::HASH_LEN];
    if (!RfidLock::ComputeHmacSha256(deviceSecret, RfidLock::SECRET_LEN, msg, sizeof(msg), expectedMac)) {
        port.WriteLine("ERR CRYPTO_FAIL");
        return;
    }

    if (!RfidLock::ConstantTimeEquals(expectedMac, respMac, RfidLock::HASH_LEN)) {
        LogMsg("HMAC verification FAILED!");
        port.WriteLine("ERR AUTH_FAILED");
        return;
    }

    // Authenticated! Toggle Lock / Unlock based on current console session state
    if (RfidLock::IsConsoleSessionLocked()) {
        LogMsg("Valid card scanned while LOCKED -> triggering unlock");
        if (TriggerCredentialProviderUnlock()) {
            port.WriteLine("OK UNLOCKED");
        } else {
            LogMsg("Warning: Credential Provider pipe not connected yet");
            port.WriteLine("ERR CRED_PIPE_NOT_READY");
        }
    } else {
        LogMsg("Valid card scanned while UNLOCKED -> locking workstation");
        if (RfidLock::LockActiveConsoleSession()) {
            port.WriteLine("OK LOCKED");
        } else {
            port.WriteLine("ERR LOCK_FAILED");
        }
    }
}

static void RunServiceWorker() {
    InitializeCriticalSection(&g_pipeCs);
    g_pipeThread = CreateThread(nullptr, 0, PipeServerThread, nullptr, 0, nullptr);

    RfidLock::SerialPort port;
    RfidLock::LockConfig cfg;
    bool hasConfig = RfidLock::LoadProtectedConfig(cfg);
    ULONGLONG lastPingMs = 0;
    ULONGLONG lastCfgReloadMs = 0;

    while (WaitForSingleObject(g_stopEvent, 0) != WAIT_OBJECT_0) {
        ULONGLONG now = GetTickCount64();

        if (!hasConfig || (now - lastCfgReloadMs >= 15000)) {
            hasConfig = RfidLock::LoadProtectedConfig(cfg);
            lastCfgReloadMs = now;
        }

        if (!port.IsOpen()) {
            if (!TryConnectEsp32(port, cfg.comPort)) {
                WaitForSingleObject(g_stopEvent, 1500);
                continue;
            }
            lastPingMs = GetTickCount64();
        }

        std::string line;
        if (port.ReadLine(line, 250)) {
            if (line.rfind("SCAN_REQ ", 0) == 0) {
                if (!hasConfig) {
                    LogMsg("Config not enrolled yet; ignoring scan.");
                    port.WriteLine("ERR NOT_CONFIGURED");
                } else {
                    std::string uidHex = line.substr(9);
                    HandleScanRequest(port, uidHex, cfg.deviceSecret);
                }
            } else if (line.rfind("CARD_DENIED ", 0) == 0) {
                LogMsg("Unauthorized card scanned: " + line.substr(12));
            }
        } else {
            // Periodic keepalive ping every 10s to detect unplugged USB
            if (GetTickCount64() - lastPingMs >= 10000) {
                if (!port.WriteLine("PING")) {
                    LogMsg("ESP32 disconnected.");
                    port.Close();
                } else {
                    lastPingMs = GetTickCount64();
                }
            }
        }
    }

    port.Close();
    cfg.Wipe();

    if (g_pipeThread) {
        WaitForSingleObject(g_pipeThread, 2000);
        CloseHandle(g_pipeThread);
        g_pipeThread = nullptr;
    }

    EnterCriticalSection(&g_pipeCs);
    if (g_hCredPipe != INVALID_HANDLE_VALUE) {
        DisconnectNamedPipe(g_hCredPipe);
        CloseHandle(g_hCredPipe);
        g_hCredPipe = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&g_pipeCs);
    DeleteCriticalSection(&g_pipeCs);
}

static void SetServiceState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    g_serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_serviceStatus.dwCurrentState = state;
    g_serviceStatus.dwWin32ExitCode = exitCode;
    g_serviceStatus.dwWaitHint = waitHint;
    g_serviceStatus.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        : 0;
    if (g_statusHandle) {
        SetServiceStatus(g_statusHandle, &g_serviceStatus);
    }
}

static VOID WINAPI ServiceCtrlHandler(DWORD ctrl) {
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        SetServiceState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_stopEvent) SetEvent(g_stopEvent);
        break;
    default:
        break;
    }
}

static VOID WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerW(RfidLock::SERVICE_NAME, ServiceCtrlHandler);
    if (!g_statusHandle) return;

    SetServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) {
        SetServiceState(SERVICE_STOPPED, GetLastError());
        return;
    }

    SetServiceState(SERVICE_RUNNING);
    RunServiceWorker();

    CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
    SetServiceState(SERVICE_STOPPED);
}

static BOOL WINAPI ConsoleCtrlHandler(DWORD) {
    if (g_stopEvent) SetEvent(g_stopEvent);
    return TRUE;
}

int wmain(int argc, wchar_t* argv[]) {
    if (argc > 1 && wcscmp(argv[1], L"--console") == 0) {
        g_consoleMode = true;
        g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
        LogMsg("Running in console mode. Press Ctrl+C to exit.");
        RunServiceWorker();
        CloseHandle(g_stopEvent);
        return 0;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(RfidLock::SERVICE_NAME), ServiceMain },
        { nullptr, nullptr }
    };
    StartServiceCtrlDispatcherW(table);
    return 0;
}
