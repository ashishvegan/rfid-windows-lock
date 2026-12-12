#include "../common/Protocol.h"
#include "../common/CryptoDpapi.h"
#include "../service/SerialPort.h"

#include <windows.h>
#include <iostream>
#include <string>
#include <vector>

static std::wstring ReadMaskedPassword() {
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD oldMode = 0;
    GetConsoleMode(hStdin, &oldMode);
    SetConsoleMode(hStdin, oldMode & ~ENABLE_ECHO_INPUT);

    std::wstring pw;
    std::getline(std::wcin, pw);

    SetConsoleMode(hStdin, oldMode);
    std::wcout << L"\n";
    return pw;
}

static bool FindAndOpenEsp32(RfidLock::SerialPort& port, const std::wstring& preferredPort) {
    std::vector<std::wstring> ports;
    if (!preferredPort.empty()) {
        ports.push_back(preferredPort);
    } else {
        ports = RfidLock::SerialPort::EnumerateComPorts();
    }

    for (const auto& com : ports) {
        if (!port.Open(com, 115200)) continue;
        if (!port.WriteLine("PING")) {
            port.Close();
            continue;
        }
        ULONGLONG start = GetTickCount64();
        std::string line;
        while (GetTickCount64() - start < 800) {
            if (port.ReadLine(line, 200)) {
                if (line.rfind("PONG ", 0) == 0 && line.find("ESP32-RFID-LOCK") != std::string::npos) {
                    std::wcout << L"Found ESP32-RFID-LOCK on " << com << L"\n";
                    return true;
                }
            }
        }
        port.Close();
    }
    return false;
}

static void PrintUsage() {
    std::wcout << L"RFID Windows Lock CLI\n"
               << L"Usage:\n"
               << L"  rfid-lock-cli.exe setup [--port COMx]        Provision ESP32 + save DPAPI Windows credentials\n"
               << L"  rfid-lock-cli.exe enroll-card [--port COMx]  Enroll a new RFID card (15s tap window)\n"
               << L"  rfid-lock-cli.exe list-cards [--port COMx]   List enrolled card hashes on ESP32\n"
               << L"  rfid-lock-cli.exe remove-card <hash>         Remove an enrolled card hash\n"
               << L"  rfid-lock-cli.exe status                     Check installation and configuration status\n";
}

static int CmdStatus() {
    RfidLock::LockConfig cfg;
    bool hasCfg = RfidLock::LoadProtectedConfig(cfg);
    std::wcout << L"Config file (" << RfidLock::CONFIG_FILE << L"): "
               << (hasCfg ? L"PRESENT (DPAPI protected)" : L"NOT FOUND") << L"\n";
    if (hasCfg) {
        std::wcout << L"  Account: " << (cfg.domain.empty() ? L"." : cfg.domain) << L"\\" << cfg.username << L"\n";
        std::wcout << L"  COM Port override: " << (cfg.comPort.empty() ? L"Auto-detect" : cfg.comPort) << L"\n";
        cfg.Wipe();
    }

    std::wstring cpKey = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\")
                         + RfidLock::CRED_PROVIDER_CLSID_STR;
    HKEY hKey = nullptr;
    bool cpReg = (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cpKey.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS);
    if (hKey) RegCloseKey(hKey);
    std::wcout << L"Credential Provider registered: " << (cpReg ? L"YES" : L"NO") << L"\n";

    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (hScm) {
        SC_HANDLE hSvc = OpenServiceW(hScm, RfidLock::SERVICE_NAME, SERVICE_QUERY_STATUS);
        if (hSvc) {
            SERVICE_STATUS ss{};
            if (QueryServiceStatus(hSvc, &ss)) {
                std::wcout << L"RfidLockService state: "
                           << (ss.dwCurrentState == SERVICE_RUNNING ? L"RUNNING" : L"STOPPED/OTHER") << L"\n";
            }
            CloseServiceHandle(hSvc);
        } else {
            std::wcout << L"RfidLockService state: NOT INSTALLED\n";
        }
        CloseServiceHandle(hScm);
    }
    return 0;
}

static int CmdEnrollCard(const std::wstring& portOverride) {
    RfidLock::SerialPort port;
    if (!FindAndOpenEsp32(port, portOverride)) {
        std::wcerr << L"Error: Could not find ESP32-RFID-LOCK. (Stop RfidLockService first if it is holding the COM port.)\n";
        return 1;
    }

    if (!port.WriteLine("ENROLL_CARD")) {
        std::wcerr << L"Error: Failed to send ENROLL_CARD.\n";
        return 1;
    }

    std::wcout << L"Tap your RFID card on the RC522 reader within 15 seconds...\n";
    ULONGLONG start = GetTickCount64();
    std::string line;
    while (GetTickCount64() - start < 16000) {
        if (port.ReadLine(line, 250)) {
            if (line.rfind("ENROLLED ", 0) == 0) {
                std::cout << "Card enrolled successfully! UID Hash: " << line.substr(9) << "\n";
                return 0;
            }
            if (line == "EVENT ENROLL_TIMEOUT") {
                std::wcerr << L"Timed out waiting for card.\n";
                return 1;
            }
            if (line.rfind("ERR ", 0) == 0) {
                std::cout << "ESP32 error: " << line << "\n";
                return 1;
            }
        }
    }
    std::wcerr << L"Timed out.\n";
    return 1;
}

static int CmdListCards(const std::wstring& portOverride) {
    RfidLock::SerialPort port;
    if (!FindAndOpenEsp32(port, portOverride)) {
        std::wcerr << L"Error: Could not find ESP32-RFID-LOCK.\n";
        return 1;
    }
    port.WriteLine("LIST_CARDS");
    std::string line;
    if (port.ReadLine(line, 1000)) {
        std::cout << line << "\n";
        return 0;
    }
    return 1;
}

static int CmdRemoveCard(const std::string& hash, const std::wstring& portOverride) {
    RfidLock::SerialPort port;
    if (!FindAndOpenEsp32(port, portOverride)) {
        std::wcerr << L"Error: Could not find ESP32-RFID-LOCK.\n";
        return 1;
    }
    port.WriteLine("REMOVE_CARD " + hash);
    std::string line;
    if (port.ReadLine(line, 1000)) {
        std::cout << line << "\n";
        return (line.rfind("OK ", 0) == 0) ? 0 : 1;
    }
    return 1;
}

static int CmdSetup(const std::wstring& portOverride, bool nonInteractive) {
    RfidLock::SerialPort port;
    if (!FindAndOpenEsp32(port, portOverride)) {
        std::wcerr << L"Error: Could not find ESP32-RFID-LOCK.\n"
                   << L"Make sure the ESP32 is plugged in and RfidLockService is stopped during setup.\n";
        return 1;
    }

    RfidLock::LockConfig cfg;
    bool existingCfg = RfidLock::LoadProtectedConfig(cfg);
    if (!existingCfg) {
        if (!RfidLock::GenerateRandomBytes(cfg.deviceSecret, RfidLock::SECRET_LEN)) {
            std::wcerr << L"Error: Failed to generate random secret.\n";
            return 1;
        }
    }

    // Attempt to provision ESP32 (if already provisioned, ESP32 returns ERR ALREADY_PROVISIONED)
    std::string secretHex = RfidLock::BytesToHex(cfg.deviceSecret, RfidLock::SECRET_LEN);
    port.WriteLine("PROVISION " + secretHex);
    std::string line;
    if (port.ReadLine(line, 1000)) {
        if (line == "OK PROVISIONED") {
            std::wcout << L"ESP32 provisioned with new 256-bit HMAC secret.\n";
        } else if (line == "ERR ALREADY_PROVISIONED") {
            if (!existingCfg) {
                std::wcerr << L"Warning: ESP32 is already provisioned with a different secret, and no local config.dat exists.\n"
                           << L"Hold the ESP32 BOOT button for 5 seconds to factory-reset it, then re-run setup.\n";
                return 1;
            }
            std::wcout << L"ESP32 already provisioned; keeping existing shared secret.\n";
        } else {
            std::cout << "Unexpected response: " << line << "\n";
            return 1;
        }
    }

    // Prompt for Windows credentials
    wchar_t defaultUser[256] = {0};
    DWORD ulen = 256;
    GetUserNameW(defaultUser, &ulen);

    wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD clen = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(compName, &clen);

    if (nonInteractive) {
        std::getline(std::wcin, cfg.domain);
        std::getline(std::wcin, cfg.username);
        std::getline(std::wcin, cfg.password);
        if (cfg.domain.empty()) cfg.domain = compName;
        if (cfg.username.empty()) cfg.username = defaultUser;
    } else {
        std::wcout << L"Windows Domain (press Enter for local PC '" << compName << L"'): ";
        std::getline(std::wcin, cfg.domain);
        if (cfg.domain.empty()) cfg.domain = compName;

        std::wcout << L"Windows Username (press Enter for '" << defaultUser << L"'): ";
        std::getline(std::wcin, cfg.username);
        if (cfg.username.empty()) cfg.username = defaultUser;

        std::wcout << L"Windows Password (input hidden): ";
        cfg.password = ReadMaskedPassword();
    }
    if (cfg.password.empty()) {
        std::wcerr << L"Error: Password cannot be empty.\n";
        return 1;
    }

    cfg.comPort = portOverride;

    if (!RfidLock::SaveProtectedConfig(cfg)) {
        std::wcerr << L"Error: Failed to save DPAPI-protected config. Run as Administrator.\n";
        cfg.Wipe();
        return 1;
    }
    cfg.Wipe();
    std::wcout << L"Saved DPAPI-encrypted configuration to " << RfidLock::CONFIG_FILE << L"\n";

    if (!nonInteractive) {
        std::wcout << L"Enroll an RFID card now? [Y/n]: ";
        std::wstring ans;
        std::getline(std::wcin, ans);
        if (ans.empty() || ans[0] == L'Y' || ans[0] == L'y') {
            port.Close();
            return CmdEnrollCard(portOverride);
        }
    }

    return 0;
}

int wmain(int argc, wchar_t* argv[]) {
    if (argc < 2) {
        PrintUsage();
        return 1;
    }

    std::wstring cmd = argv[1];
    std::wstring portOverride;
    bool nonInteractive = false;
    for (int i = 2; i < argc; ++i) {
        if (wcscmp(argv[i], L"--port") == 0 && i + 1 < argc) {
            portOverride = argv[++i];
        } else if (wcscmp(argv[i], L"--non-interactive") == 0) {
            nonInteractive = true;
        }
    }

    if (cmd == L"setup")       return CmdSetup(portOverride, nonInteractive);
    if (cmd == L"enroll-card") return CmdEnrollCard(portOverride);
    if (cmd == L"list-cards")  return CmdListCards(portOverride);
    if (cmd == L"status")      return CmdStatus();
    if (cmd == L"remove-card" && argc >= 3) {
        std::wstring wHash = argv[2];
        std::string hash(wHash.begin(), wHash.end());
        return CmdRemoveCard(hash, portOverride);
    }

    PrintUsage();
    return 1;
}
