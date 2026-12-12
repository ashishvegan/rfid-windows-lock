#include "SerialPort.h"
#include <algorithm>

namespace RfidLock {

SerialPort::~SerialPort() {
    Close();
}

bool SerialPort::Open(const std::wstring& portName, DWORD baudRate) {
    Close();

    std::wstring path = portName;
    if (path.rfind(L"\\\\.\\", 0) != 0) {
        path = L"\\\\.\\" + portName;
    }

    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    DCB dcb{};
    dcb.DCBlength = sizeof(DCB);
    if (!GetCommState(h, &dcb)) {
        CloseHandle(h);
        return false;
    }

    dcb.BaudRate = baudRate;
    dcb.ByteSize = 8;
    dcb.Parity = NOPARITY;
    dcb.StopBits = ONESTOPBIT;
    dcb.fBinary = TRUE;
    dcb.fDtrControl = DTR_CONTROL_DISABLE; // Avoid resetting ESP32 on connect
    dcb.fRtsControl = RTS_CONTROL_DISABLE;
    dcb.fOutxCtsFlow = FALSE;
    dcb.fOutxDsrFlow = FALSE;
    dcb.fOutX = FALSE;
    dcb.fInX = FALSE;

    if (!SetCommState(h, &dcb)) {
        CloseHandle(h);
        return false;
    }

    COMMTIMEOUTS timeouts{};
    timeouts.ReadIntervalTimeout = 20;
    timeouts.ReadTotalTimeoutConstant = 50;
    timeouts.ReadTotalTimeoutMultiplier = 0;
    timeouts.WriteTotalTimeoutConstant = 200;
    timeouts.WriteTotalTimeoutMultiplier = 10;
    SetCommTimeouts(h, &timeouts);

    PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

    m_hPort = h;
    m_portName = portName;
    m_rxBuffer.clear();
    return true;
}

void SerialPort::Close() {
    if (m_hPort != INVALID_HANDLE_VALUE) {
        CloseHandle(m_hPort);
        m_hPort = INVALID_HANDLE_VALUE;
    }
    m_portName.clear();
    m_rxBuffer.clear();
}

bool SerialPort::WriteLine(const std::string& line) {
    if (!IsOpen()) return false;
    std::string payload = line;
    if (payload.empty() || payload.back() != '\n') {
        payload.push_back('\n');
    }

    DWORD written = 0;
    if (!WriteFile(m_hPort, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr)) {
        return false;
    }
    return written == payload.size();
}

bool SerialPort::ReadLine(std::string& outLine, DWORD timeoutMs) {
    if (!IsOpen()) return false;

    ULONGLONG start = GetTickCount64();
    while (true) {
        size_t pos = m_rxBuffer.find('\n');
        if (pos != std::string::npos) {
            outLine = m_rxBuffer.substr(0, pos);
            m_rxBuffer.erase(0, pos + 1);
            if (!outLine.empty() && outLine.back() == '\r') {
                outLine.pop_back();
            }
            return true;
        }

        if (GetTickCount64() - start >= timeoutMs) {
            return false;
        }

        char chunk[256];
        DWORD bytesRead = 0;
        if (!ReadFile(m_hPort, chunk, sizeof(chunk), &bytesRead, nullptr)) {
            Close();
            return false;
        }
        if (bytesRead > 0) {
            m_rxBuffer.append(chunk, bytesRead);
        }
    }
}

std::vector<std::wstring> SerialPort::EnumerateComPorts() {
    std::vector<std::wstring> ports;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\SERIALCOMM", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return ports;
    }

    DWORD index = 0;
    wchar_t valueName[256];
    wchar_t data[256];
    while (true) {
        DWORD nameLen = 256;
        DWORD dataSize = sizeof(data);
        DWORD type = 0;
        LONG res = RegEnumValueW(hKey, index++, valueName, &nameLen, nullptr, &type,
                                 reinterpret_cast<LPBYTE>(data), &dataSize);
        if (res == ERROR_NO_MORE_ITEMS) break;
        if (res == ERROR_SUCCESS && type == REG_SZ) {
            ports.emplace_back(data);
        }
    }
    RegCloseKey(hKey);
    std::sort(ports.begin(), ports.end());
    return ports;
}

} // namespace RfidLock
