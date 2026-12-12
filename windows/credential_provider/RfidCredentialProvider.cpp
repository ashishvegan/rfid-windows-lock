#include "RfidCredentialProvider.h"
#include "../common/Protocol.h"
#include <string>

extern void DllAddRef();
extern void DllRelease();

static HRESULT AllocFieldDescriptor(
    DWORD dwFieldID,
    CREDENTIAL_PROVIDER_FIELD_TYPE cpft,
    PCWSTR pszLabel,
    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) {

    auto* pfd = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
        CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
    if (!pfd) return E_OUTOFMEMORY;

    pfd->dwFieldID = dwFieldID;
    pfd->cpft = cpft;
    pfd->guidFieldType = GUID_NULL;

    size_t len = wcslen(pszLabel) + 1;
    pfd->pszLabel = static_cast<PWSTR>(CoTaskMemAlloc(len * sizeof(wchar_t)));
    if (!pfd->pszLabel) {
        CoTaskMemFree(pfd);
        return E_OUTOFMEMORY;
    }
    wcscpy_s(pfd->pszLabel, len, pszLabel);
    *ppcpfd = pfd;
    return S_OK;
}

RfidCredentialProvider::RfidCredentialProvider() {
    DllAddRef();
    InitializeCriticalSection(&m_cs);
    m_hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}

RfidCredentialProvider::~RfidCredentialProvider() {
    UnAdvise();
    if (m_pCredential) {
        m_pCredential->Release();
        m_pCredential = nullptr;
    }
    if (m_hStopEvent) {
        CloseHandle(m_hStopEvent);
        m_hStopEvent = nullptr;
    }
    DeleteCriticalSection(&m_cs);
    DllRelease();
}

IFACEMETHODIMP_(ULONG) RfidCredentialProvider::AddRef() {
    return InterlockedIncrement(&m_cRef);
}

IFACEMETHODIMP_(ULONG) RfidCredentialProvider::Release() {
    LONG cRef = InterlockedDecrement(&m_cRef);
    if (cRef == 0) {
        delete this;
    }
    return cRef;
}

IFACEMETHODIMP RfidCredentialProvider::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
        *ppv = static_cast<ICredentialProvider*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP RfidCredentialProvider::SetUsageScenario(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    DWORD) {

    switch (cpus) {
    case CPUS_UNLOCK_WORKSTATION:
    case CPUS_LOGON:
        m_cpus = cpus;
        if (!m_pCredential) {
            m_pCredential = new (std::nothrow) RfidCredential();
            if (!m_pCredential) return E_OUTOFMEMORY;
        }
        m_pCredential->SetUsageScenario(cpus);
        return S_OK;
    default:
        return E_NOTIMPL;
    }
}

IFACEMETHODIMP RfidCredentialProvider::SetSerialization(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) {
    return E_NOTIMPL;
}

IFACEMETHODIMP RfidCredentialProvider::Advise(
    ICredentialProviderEvents* pcpe,
    UINT_PTR upAdviseContext) {

    EnterCriticalSection(&m_cs);
    if (m_pEvents) {
        m_pEvents->Release();
        m_pEvents = nullptr;
    }
    m_pEvents = pcpe;
    if (m_pEvents) {
        m_pEvents->AddRef();
    }
    m_upAdviseContext = upAdviseContext;
    LeaveCriticalSection(&m_cs);

    if (m_pEvents && !m_hThread) {
        ResetEvent(m_hStopEvent);
        m_hThread = CreateThread(nullptr, 0, PipeThreadProc, this, 0, nullptr);
    }
    return S_OK;
}

IFACEMETHODIMP RfidCredentialProvider::UnAdvise() {
    if (m_hStopEvent) {
        SetEvent(m_hStopEvent);
    }
    if (m_hThread) {
        WaitForSingleObject(m_hThread, 2000);
        CloseHandle(m_hThread);
        m_hThread = nullptr;
    }

    EnterCriticalSection(&m_cs);
    if (m_pEvents) {
        m_pEvents->Release();
        m_pEvents = nullptr;
    }
    m_upAdviseContext = 0;
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

IFACEMETHODIMP RfidCredentialProvider::GetFieldDescriptorCount(DWORD* pdwCount) {
    if (!pdwCount) return E_POINTER;
    *pdwCount = RFID_FID_NUM_FIELDS;
    return S_OK;
}

IFACEMETHODIMP RfidCredentialProvider::GetFieldDescriptorAt(
    DWORD dwIndex,
    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) {

    if (!ppcpfd) return E_POINTER;
    *ppcpfd = nullptr;

    if (dwIndex == RFID_FID_TITLE) {
        return AllocFieldDescriptor(RFID_FID_TITLE, CPFT_LARGE_TEXT, L"Title", ppcpfd);
    }
    if (dwIndex == RFID_FID_SUBTEXT) {
        return AllocFieldDescriptor(RFID_FID_SUBTEXT, CPFT_SMALL_TEXT, L"Status", ppcpfd);
    }
    return E_INVALIDARG;
}

IFACEMETHODIMP RfidCredentialProvider::GetCredentialCount(
    DWORD* pdwCount,
    DWORD* pdwDefault,
    BOOL* pbAutoLogonWithDefault) {

    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;

    *pdwCount = m_pCredential ? 1 : 0;

    EnterCriticalSection(&m_cs);
    if (m_unlockTriggered && m_pCredential) {
        *pdwDefault = 0;
        *pbAutoLogonWithDefault = TRUE;
        m_unlockTriggered = false;
    } else {
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
    }
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

IFACEMETHODIMP RfidCredentialProvider::GetCredentialAt(
    DWORD dwIndex,
    ICredentialProviderCredential** ppcpc) {

    if (!ppcpc) return E_POINTER;
    *ppcpc = nullptr;
    if (dwIndex != 0 || !m_pCredential) return E_INVALIDARG;

    return m_pCredential->QueryInterface(IID_ICredentialProviderCredential, reinterpret_cast<void**>(ppcpc));
}

DWORD WINAPI RfidCredentialProvider::PipeThreadProc(LPVOID param) {
    auto* self = static_cast<RfidCredentialProvider*>(param);
    self->RunPipeListener();
    return 0;
}

void RfidCredentialProvider::RunPipeListener() {
    while (WaitForSingleObject(m_hStopEvent, 0) != WAIT_OBJECT_0) {
        HANDLE hPipe = CreateFileW(
            RfidLock::PIPE_NAME,
            GENERIC_READ,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            nullptr);

        if (hPipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(m_hStopEvent, 250);
            continue;
        }

        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        char buf[128] = {0};

        while (WaitForSingleObject(m_hStopEvent, 0) != WAIT_OBJECT_0) {
            ResetEvent(ov.hEvent);
            DWORD bytesRead = 0;
            BOOL ok = ReadFile(hPipe, buf, sizeof(buf) - 1, &bytesRead, &ov);
            if (!ok) {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    HANDLE waits[2] = { m_hStopEvent, ov.hEvent };
                    DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                    if (w == WAIT_OBJECT_0) {
                        CancelIo(hPipe);
                        break;
                    }
                    if (!GetOverlappedResult(hPipe, &ov, &bytesRead, FALSE)) {
                        break;
                    }
                } else {
                    break;
                }
            }

            if (bytesRead == 0) {
                break;
            }

            buf[bytesRead] = '\0';
            std::string cmd(buf);
            if (cmd.find("UNLOCK") != std::string::npos) {
                ICredentialProviderEvents* pEvents = nullptr;
                UINT_PTR ctx = 0;

                EnterCriticalSection(&m_cs);
                m_unlockTriggered = true;
                if (m_pEvents) {
                    pEvents = m_pEvents;
                    pEvents->AddRef();
                    ctx = m_upAdviseContext;
                }
                LeaveCriticalSection(&m_cs);

                if (pEvents) {
                    pEvents->CredentialsChanged(ctx);
                    pEvents->Release();
                }
            }
        }

        if (ov.hEvent) CloseHandle(ov.hEvent);
        CloseHandle(hPipe);
    }
}
