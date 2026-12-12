#include "SessionManager.h"
#include <wtsapi32.h>
#include <string>

#pragma comment(lib, "wtsapi32.lib")

namespace RfidLock {

bool IsConsoleSessionLocked() {
    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId == 0xFFFFFFFF) {
        return true;
    }

    LPWSTR pBuffer = nullptr;
    DWORD bytesReturned = 0;
    if (!WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            sessionId,
            WTSSessionInfoEx,
            &pBuffer,
            &bytesReturned)) {
        return false;
    }

    bool locked = false;
    if (pBuffer && bytesReturned >= sizeof(WTSINFOEXW)) {
        auto* pInfo = reinterpret_cast<WTSINFOEXW*>(pBuffer);
        if (pInfo->Level == 1) {
            // Note: On Windows 8/10/11, WTS_SESSIONSTATE_LOCK (0) means locked,
            // WTS_SESSIONSTATE_UNLOCK (1) means unlocked.
            locked = (pInfo->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK);
        }
    }

    if (pBuffer) {
        WTSFreeMemory(pBuffer);
    }
    return locked;
}

bool LockActiveConsoleSession() {
    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId == 0xFFFFFFFF) {
        return false;
    }

    HANDLE hUserToken = nullptr;
    if (!WTSQueryUserToken(sessionId, &hUserToken)) {
        // Fallback if called from interactive user session directly (e.g. --console debug mode)
        return LockWorkStation() != FALSE;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");

    PROCESS_INFORMATION pi{};
    wchar_t cmdLine[] = L"rundll32.exe user32.dll,LockWorkStation";

    BOOL ok = CreateProcessAsUserW(
        hUserToken,
        L"C:\\Windows\\System32\\rundll32.exe",
        cmdLine,
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);

    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    CloseHandle(hUserToken);
    return ok != FALSE;
}

} // namespace RfidLock
