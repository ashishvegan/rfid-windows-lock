#pragma once

#include <windows.h>
#include <cstdint>

namespace RfidLock {

// {7F4B9A2E-3C1D-4E8A-9B5C-2D1E6F8A0C3B}
static const GUID CLSID_RfidCredentialProvider =
    { 0x7f4b9a2e, 0x3c1d, 0x4e8a, { 0x9b, 0x5c, 0x2d, 0x1e, 0x6f, 0x8a, 0x0c, 0x3b } };

constexpr wchar_t CRED_PROVIDER_CLSID_STR[] = L"{7F4B9A2E-3C1D-4E8A-9B5C-2D1E6F8A0C3B}";
constexpr wchar_t CRED_PROVIDER_NAME[]      = L"RfidWindowsLockProvider";
constexpr wchar_t SERVICE_NAME[]            = L"RfidLockService";
constexpr wchar_t SERVICE_DISPLAY_NAME[]    = L"RFID Windows Lock Service";
constexpr wchar_t PIPE_NAME[]               = L"\\\\.\\pipe\\RfidWindowsLockCredPipe";
constexpr wchar_t CONFIG_DIR[]              = L"C:\\ProgramData\\RfidWindowsLock";
constexpr wchar_t CONFIG_FILE[]             = L"C:\\ProgramData\\RfidWindowsLock\\config.dat";

constexpr size_t SECRET_LEN = 32;
constexpr size_t HASH_LEN   = 32;
constexpr uint32_t CONFIG_MAGIC   = 0x52464944; // "RFID"
constexpr uint32_t CONFIG_VERSION = 1;

} // namespace RfidLock
