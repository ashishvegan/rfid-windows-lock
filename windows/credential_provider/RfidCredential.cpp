#include "RfidCredential.h"
#include "../common/Protocol.h"
#include "../common/CryptoDpapi.h"
#include <ntsecapi.h>
#include <shlwapi.h>
#include <cstring>

#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "shlwapi.lib")

extern void DllAddRef();
extern void DllRelease();

static HRESULT AllocCoTaskString(PCWSTR src, PWSTR* dst) {
    if (!dst) return E_POINTER;
    *dst = nullptr;
    if (!src) return S_OK;
    size_t len = wcslen(src) + 1;
    PWSTR buf = static_cast<PWSTR>(CoTaskMemAlloc(len * sizeof(wchar_t)));
    if (!buf) return E_OUTOFMEMORY;
    wcscpy_s(buf, len, src);
    *dst = buf;
    return S_OK;
}

static bool LookupNegotiatePackage(ULONG* outPkgId) {
    HANDLE hLsa = nullptr;
    if (LsaConnectUntrusted(&hLsa) != 0) {
        return false;
    }

    LSA_STRING pkgName{};
    const char* name = NEGOSSP_NAME_A;
    pkgName.Buffer = const_cast<PCHAR>(name);
    pkgName.Length = static_cast<USHORT>(strlen(name));
    pkgName.MaximumLength = pkgName.Length + 1;

    NTSTATUS status = LsaLookupAuthenticationPackage(hLsa, &pkgName, outPkgId);
    LsaDeregisterLogonProcess(hLsa);
    return status == 0;
}

RfidCredential::RfidCredential() {
    DllAddRef();
}

RfidCredential::~RfidCredential() {
    if (m_pCredEvents) {
        m_pCredEvents->Release();
        m_pCredEvents = nullptr;
    }
    DllRelease();
}

IFACEMETHODIMP_(ULONG) RfidCredential::AddRef() {
    return InterlockedIncrement(&m_cRef);
}

IFACEMETHODIMP_(ULONG) RfidCredential::Release() {
    LONG cRef = InterlockedDecrement(&m_cRef);
    if (cRef == 0) {
        delete this;
    }
    return cRef;
}

IFACEMETHODIMP RfidCredential::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential) {
        *ppv = static_cast<ICredentialProviderCredential*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

void RfidCredential::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus) {
    m_cpus = cpus;
}

IFACEMETHODIMP RfidCredential::Advise(ICredentialProviderCredentialEvents* pcpce) {
    if (m_pCredEvents) {
        m_pCredEvents->Release();
        m_pCredEvents = nullptr;
    }
    m_pCredEvents = pcpce;
    if (m_pCredEvents) {
        m_pCredEvents->AddRef();
    }
    return S_OK;
}

IFACEMETHODIMP RfidCredential::UnAdvise() {
    if (m_pCredEvents) {
        m_pCredEvents->Release();
        m_pCredEvents = nullptr;
    }
    return S_OK;
}

IFACEMETHODIMP RfidCredential::SetSelected(BOOL* pbAutoLogon) {
    if (pbAutoLogon) *pbAutoLogon = FALSE;
    return S_OK;
}

IFACEMETHODIMP RfidCredential::SetDeselected() {
    return S_OK;
}

IFACEMETHODIMP RfidCredential::GetFieldState(
    DWORD dwFieldID,
    CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) {
    if (!pcpfs || !pcpfis) return E_POINTER;
    if (dwFieldID >= RFID_FID_NUM_FIELDS) return E_INVALIDARG;

    *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
    *pcpfis = CPFIS_NONE;
    if (dwFieldID == RFID_FID_TITLE) {
        *pcpfs = CPFS_DISPLAY_IN_BOTH;
    }
    return S_OK;
}

IFACEMETHODIMP RfidCredential::GetStringValue(DWORD dwFieldID, PWSTR* ppwsz) {
    if (dwFieldID == RFID_FID_TITLE) {
        return AllocCoTaskString(L"RFID Unlock", ppwsz);
    }
    if (dwFieldID == RFID_FID_SUBTEXT) {
        return AllocCoTaskString(L"Tap your enrolled RFID card to unlock Windows", ppwsz);
    }
    return E_INVALIDARG;
}

IFACEMETHODIMP RfidCredential::GetBitmapValue(DWORD, HBITMAP* phbmp) {
    if (phbmp) *phbmp = nullptr;
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::GetCheckboxValue(DWORD, BOOL*, PWSTR*) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::GetSubmitButtonValue(DWORD, DWORD*) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::GetComboBoxValueAt(DWORD, DWORD, PWSTR*) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::SetStringValue(DWORD, PCWSTR) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::SetCheckboxValue(DWORD, BOOL) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::SetComboBoxSelectedValue(DWORD, DWORD) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::CommandLinkClicked(DWORD) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) {

    if (!pcpgsr || !pcpcs) return E_POINTER;
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    RfidLock::LockConfig cfg;
    if (!RfidLock::LoadProtectedConfig(cfg) || cfg.username.empty() || cfg.password.empty()) {
        AllocCoTaskString(L"RFID credentials not enrolled.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    ULONG authPkg = 0;
    if (!LookupNegotiatePackage(&authPkg)) {
        cfg.Wipe();
        return E_FAIL;
    }

    std::wstring domain = cfg.domain;
    if (domain.empty()) {
        wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = {0};
        DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameW(compName, &compLen)) {
            domain = compName;
        } else {
            domain = L".";
        }
    }

    const size_t domBytes  = domain.size() * sizeof(wchar_t);
    const size_t userBytes = cfg.username.size() * sizeof(wchar_t);
    const size_t passBytes = cfg.password.size() * sizeof(wchar_t);

    const size_t structSize = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
    const size_t totalSize  = structSize + domBytes + userBytes + passBytes + 3 * sizeof(wchar_t);

    BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(totalSize));
    if (!buf) {
        cfg.Wipe();
        return E_OUTOFMEMORY;
    }
    ZeroMemory(buf, totalSize);

    auto* pUnlock = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(buf);
    pUnlock->Logon.MessageType = (m_cpus == CPUS_UNLOCK_WORKSTATION)
        ? KerbWorkstationUnlockLogon
        : KerbInteractiveLogon;

    BYTE* cursor = buf + structSize;

    auto packString = [&](const std::wstring& s, UNICODE_STRING& ustr) {
        size_t bytes = s.size() * sizeof(wchar_t);
        memcpy(cursor, s.data(), bytes);
        ustr.Buffer = reinterpret_cast<PWSTR>(cursor);
        ustr.Length = static_cast<USHORT>(bytes);
        ustr.MaximumLength = static_cast<USHORT>(bytes + sizeof(wchar_t));
        cursor += bytes + sizeof(wchar_t);
    };

    packString(domain, pUnlock->Logon.LogonDomainName);
    packString(cfg.username, pUnlock->Logon.UserName);
    packString(cfg.password, pUnlock->Logon.Password);

    cfg.Wipe();

    pcpcs->ulAuthenticationPackage = authPkg;
    pcpcs->clsidCredentialProvider = RfidLock::CLSID_RfidCredentialProvider;
    pcpcs->cbSerialization = static_cast<ULONG>(totalSize);
    pcpcs->rgbSerialization = buf;

    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

IFACEMETHODIMP RfidCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) {
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (ntsStatus != 0) {
        AllocCoTaskString(L"RFID unlock failed. Check enrolled Windows credentials.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
    }
    return S_OK;
}
