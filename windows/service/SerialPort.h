#pragma once

#include <windows.h>
#include <string>
#include <vector>

namespace RfidLock {

class SerialPort {
public:
    SerialPort() = default;
    ~SerialPort();

    SerialPort(const SerialPort&) = delete;
    SerialPort& operator=(const SerialPort&) = delete;

    bool Open(const std::wstring& portName, DWORD baudRate = 115200);
    void Close();
    bool IsOpen() const { return m_hPort != INVALID_HANDLE_VALUE; }
    const std::wstring& PortName() const { return m_portName; }

    bool WriteLine(const std::string& line);
    bool ReadLine(std::string& outLine, DWORD timeoutMs = 500);

    static std::vector<std::wstring> EnumerateComPorts();

private:
    HANDLE m_hPort = INVALID_HANDLE_VALUE;
    std::wstring m_portName;
    std::string m_rxBuffer;
};

} // namespace RfidLock
