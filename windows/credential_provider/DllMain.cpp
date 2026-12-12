#include <windows.h>
#include <shlwapi.h>
#include <new>
#include <string>
#include "RfidCredentialProvider.h"
#include "../common/Protocol.h"

static LONG g_cDllRef = 0;
static HMODULE g_hModule = nullptr;

void DllAddRef()  { InterlockedIncrement(&g_cDllRef); }
void DllRelease() { InterlockedDecrement(&g_cDllRef); }

class CClassFactory : public IClassFactory {
public:
    CClassFactory() { DllAddRef(); }
    ~CClassFactory() { DllRelease(); }

    IFACEMETHODIMP_(ULONG) AddRef() override {
        return InterlockedIncrement(&m_cRef);
    }

    IFACEMETHODIMP_(ULONG) Release() override {
        LONG cRef = InterlockedDecrement(&m_cRef);
        if (cRef == 0) delete this;
        return cRef;
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (pUnkOuter != nullptr) return CLASS_E_NOAGGREGATION;

        auto* pProvider = new (std::nothrow) RfidCredentialProvider();
        if (!pProvider) return E_OUTOFMEMORY;

        HRESULT hr = pProvider->QueryInterface(riid, ppv);
        pProvider->Release();
        return hr;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) DllAddRef();
        else DllRelease();
        return S_OK;
    }

private:
    LONG m_cRef = 1;
};

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        g_hModule = hModule;
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow() {
    return (g_cDllRef == 0) ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (rclsid != RfidLock::CLSID_RfidCredentialProvider) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    auto* pFactory = new (std::nothrow) CClassFactory();
    if (!pFactory) return E_OUTOFMEMORY;

    HRESULT hr = pFactory->QueryInterface(riid, ppv);
    pFactory->Release();
    return hr;
}

STDAPI DllRegisterServer() {
    wchar_t modulePath[MAX_PATH] = {0};
    if (!GetModuleFileNameW(g_hModule, modulePath, MAX_PATH)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    std::wstring clsidKey = std::wstring(L"CLSID\\") + RfidLock::CRED_PROVIDER_CLSID_STR;
    HKEY hKey = nullptr;
    LONG res = RegCreateKeyExW(HKEY_CLASSES_ROOT, clsidKey.c_str(), 0, nullptr,
                               REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, nullptr);
    if (res != ERROR_SUCCESS) return HRESULT_FROM_WIN32(res);
    RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                   reinterpret_cast<const BYTE*>(RfidLock::CRED_PROVIDER_NAME),
                   static_cast<DWORD>((wcslen(RfidLock::CRED_PROVIDER_NAME) + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);

    std::wstring inprocKey = clsidKey + L"\\InprocServer32";
    res = RegCreateKeyExW(HKEY_CLASSES_ROOT, inprocKey.c_str(), 0, nullptr,
                          REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, nullptr);
    if (res != ERROR_SUCCESS) return HRESULT_FROM_WIN32(res);
    RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                   reinterpret_cast<const BYTE*>(modulePath),
                   static_cast<DWORD>((wcslen(modulePath) + 1) * sizeof(wchar_t)));
    const wchar_t* threading = L"Apartment";
    RegSetValueExW(hKey, L"ThreadingModel", 0, REG_SZ,
                   reinterpret_cast<const BYTE*>(threading),
                   static_cast<DWORD>((wcslen(threading) + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);

    std::wstring cpKey = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\")
                         + RfidLock::CRED_PROVIDER_CLSID_STR;
    res = RegCreateKeyExW(HKEY_LOCAL_MACHINE, cpKey.c_str(), 0, nullptr,
                          REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, nullptr);
    if (res != ERROR_SUCCESS) return HRESULT_FROM_WIN32(res);
    RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                   reinterpret_cast<const BYTE*>(RfidLock::CRED_PROVIDER_NAME),
                   static_cast<DWORD>((wcslen(RfidLock::CRED_PROVIDER_NAME) + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);

    return S_OK;
}

STDAPI DllUnregisterServer() {
    std::wstring cpKey = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\")
                         + RfidLock::CRED_PROVIDER_CLSID_STR;
    SHDeleteKeyW(HKEY_LOCAL_MACHINE, cpKey.c_str());

    std::wstring clsidKey = std::wstring(L"CLSID\\") + RfidLock::CRED_PROVIDER_CLSID_STR;
    SHDeleteKeyW(HKEY_CLASSES_ROOT, clsidKey.c_str());

    return S_OK;
}
