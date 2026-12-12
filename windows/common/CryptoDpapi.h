#pragma once

#include "Protocol.h"
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <sddl.h>
#include <string>
#include <vector>
#include <cstring>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

namespace RfidLock {

struct LockConfig {
    std::wstring domain;
    std::wstring username;
    std::wstring password;
    std::wstring comPort; // Optional override, e.g. L"COM3" or empty for auto-detect
    uint8_t deviceSecret[SECRET_LEN] = {0};

    ~LockConfig() {
        Wipe();
    }

    void Wipe() {
        if (!password.empty()) {
            SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
            password.clear();
        }
        SecureZeroMemory(deviceSecret, sizeof(deviceSecret));
    }
};

inline std::string BytesToHex(const uint8_t* data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    std::string out(len * 2, '\0');
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = hex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[data[i] & 0x0F];
    }
    return out;
}

inline bool HexToBytes(const std::string& hex, uint8_t* out, size_t outLen) {
    if (hex.size() != outLen * 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < outLen; ++i) {
        int h = nibble(hex[i * 2]);
        int l = nibble(hex[i * 2 + 1]);
        if (h < 0 || l < 0) return false;
        out[i] = static_cast<uint8_t>((h << 4) | l);
    }
    return true;
}

inline bool ConstantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0;
}

inline bool GenerateRandomBytes(uint8_t* out, size_t len) {
    NTSTATUS status = BCryptGenRandom(
        nullptr,
        out,
        static_cast<ULONG>(len),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return BCRYPT_SUCCESS(status);
}

inline bool ComputeHmacSha256(const uint8_t* key, size_t keyLen,
                              const uint8_t* msg, size_t msgLen,
                              uint8_t out[HASH_LEN]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(
            &hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
        return false;
    }

    if (BCRYPT_SUCCESS(BCryptCreateHash(
            hAlg, &hHash, nullptr, 0,
            const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0))) {
        if (BCRYPT_SUCCESS(BCryptHashData(hHash, const_cast<PUCHAR>(msg), static_cast<ULONG>(msgLen), 0))) {
            if (BCRYPT_SUCCESS(BCryptFinishHash(hHash, out, HASH_LEN, 0))) {
                ok = true;
            }
        }
        BCryptDestroyHash(hHash);
    }

    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

namespace detail {
inline void AppendWString(std::vector<uint8_t>& buf, const std::wstring& s) {
    uint32_t charCount = static_cast<uint32_t>(s.size());
    const uint8_t* pCount = reinterpret_cast<const uint8_t*>(&charCount);
    buf.insert(buf.end(), pCount, pCount + sizeof(charCount));
    if (charCount > 0) {
        const uint8_t* pData = reinterpret_cast<const uint8_t*>(s.data());
        buf.insert(buf.end(), pData, pData + charCount * sizeof(wchar_t));
    }
}

inline bool ReadWString(const uint8_t* data, size_t totalLen, size_t& offset, std::wstring& out) {
    if (offset + sizeof(uint32_t) > totalLen) return false;
    uint32_t charCount = 0;
    memcpy(&charCount, data + offset, sizeof(uint32_t));
    offset += sizeof(uint32_t);
    if (charCount > 4096) return false;
    size_t byteCount = static_cast<size_t>(charCount) * sizeof(wchar_t);
    if (offset + byteCount > totalLen) return false;
    out.assign(reinterpret_cast<const wchar_t*>(data + offset), charCount);
    offset += byteCount;
    return true;
}
} // namespace detail

inline bool SaveProtectedConfig(const LockConfig& cfg) {
    CreateDirectoryW(CONFIG_DIR, nullptr);

    // Restrict directory/file ACL to SYSTEM and Built-in Administrators only
    PSECURITY_DESCRIPTOR pSD = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &pSD, nullptr)) {
        SetFileSecurityW(CONFIG_DIR, DACL_SECURITY_INFORMATION, pSD);
        LocalFree(pSD);
    }

    std::vector<uint8_t> plain;
    uint32_t magic = CONFIG_MAGIC;
    uint32_t ver   = CONFIG_VERSION;
    plain.insert(plain.end(), reinterpret_cast<uint8_t*>(&magic), reinterpret_cast<uint8_t*>(&magic) + sizeof(magic));
    plain.insert(plain.end(), reinterpret_cast<uint8_t*>(&ver), reinterpret_cast<uint8_t*>(&ver) + sizeof(ver));
    plain.insert(plain.end(), cfg.deviceSecret, cfg.deviceSecret + SECRET_LEN);
    detail::AppendWString(plain, cfg.domain);
    detail::AppendWString(plain, cfg.username);
    detail::AppendWString(plain, cfg.password);
    detail::AppendWString(plain, cfg.comPort);

    DATA_BLOB inBlob{};
    inBlob.pbData = plain.data();
    inBlob.cbData = static_cast<DWORD>(plain.size());

    DATA_BLOB outBlob{};
    BOOL protectedOk = CryptProtectData(
        &inBlob,
        L"RfidWindowsLockConfig",
        nullptr,
        nullptr,
        nullptr,
        CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
        &outBlob);

    SecureZeroMemory(plain.data(), plain.size());
    if (!protectedOk) {
        return false;
    }

    HANDLE hFile = CreateFileW(
        CONFIG_FILE,
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    bool writeOk = false;
    if (hFile != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        if (WriteFile(hFile, outBlob.pbData, outBlob.cbData, &written, nullptr) &&
            written == outBlob.cbData) {
            writeOk = true;
        }
        CloseHandle(hFile);
    }

    LocalFree(outBlob.pbData);

    if (writeOk) {
        PSECURITY_DESCRIPTOR pFileSD = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &pFileSD, nullptr)) {
            SetFileSecurityW(CONFIG_FILE, DACL_SECURITY_INFORMATION, pFileSD);
            LocalFree(pFileSD);
        }
    }

    return writeOk;
}

inline bool LoadProtectedConfig(LockConfig& cfg) {
    cfg.Wipe();

    HANDLE hFile = CreateFileW(
        CONFIG_FILE,
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0 || fileSize.QuadPart > 1024 * 1024) {
        CloseHandle(hFile);
        return false;
    }

    std::vector<uint8_t> enc(static_cast<size_t>(fileSize.QuadPart));
    DWORD bytesRead = 0;
    BOOL readOk = ReadFile(hFile, enc.data(), static_cast<DWORD>(enc.size()), &bytesRead, nullptr);
    CloseHandle(hFile);

    if (!readOk || bytesRead != enc.size()) {
        return false;
    }

    DATA_BLOB inBlob{};
    inBlob.pbData = enc.data();
    inBlob.cbData = static_cast<DWORD>(enc.size());

    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return false;
    }

    bool ok = false;
    size_t offset = 0;
    if (outBlob.cbData >= sizeof(uint32_t) * 2 + SECRET_LEN) {
        uint32_t magic = 0, ver = 0;
        memcpy(&magic, outBlob.pbData + offset, sizeof(uint32_t));
        offset += sizeof(uint32_t);
        memcpy(&ver, outBlob.pbData + offset, sizeof(uint32_t));
        offset += sizeof(uint32_t);

        if (magic == CONFIG_MAGIC && ver == CONFIG_VERSION) {
            memcpy(cfg.deviceSecret, outBlob.pbData + offset, SECRET_LEN);
            offset += SECRET_LEN;

            if (detail::ReadWString(outBlob.pbData, outBlob.cbData, offset, cfg.domain) &&
                detail::ReadWString(outBlob.pbData, outBlob.cbData, offset, cfg.username) &&
                detail::ReadWString(outBlob.pbData, outBlob.cbData, offset, cfg.password) &&
                detail::ReadWString(outBlob.pbData, outBlob.cbData, offset, cfg.comPort)) {
                ok = true;
            }
        }
    }

    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    if (!ok) {
        cfg.Wipe();
    }
    return ok;
}

} // namespace RfidLock
