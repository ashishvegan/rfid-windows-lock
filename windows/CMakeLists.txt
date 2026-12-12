cmake_minimum_required(VERSION 3.20)
project(RfidWindowsLock LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_definitions(
    UNICODE
    _UNICODE
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    add_compile_options(/W4 /EHsc /O2)
endif()

# 1. Custom Windows Credential Provider COM DLL
add_library(RfidCredentialProvider SHARED
    credential_provider/DllMain.cpp
    credential_provider/RfidCredentialProvider.cpp
    credential_provider/RfidCredential.cpp
    credential_provider/RfidCredentialProvider.def
)
target_include_directories(RfidCredentialProvider PRIVATE common)
target_link_libraries(RfidCredentialProvider PRIVATE
    credui
    secur32
    shlwapi
    crypt32
    bcrypt
    advapi32
    ole32
)

# 2. Windows Service
add_executable(RfidLockService
    service/main.cpp
    service/SerialPort.cpp
    service/SessionManager.cpp
)
target_include_directories(RfidLockService PRIVATE common service)
target_link_libraries(RfidLockService PRIVATE
    wtsapi32
    crypt32
    bcrypt
    advapi32
)

# 3. Admin CLI (Setup & Card Enrollment)
add_executable(rfid-lock-cli
    cli/main.cpp
    service/SerialPort.cpp
)
target_include_directories(rfid-lock-cli PRIVATE common service)
target_link_libraries(rfid-lock-cli PRIVATE
    crypt32
    bcrypt
    advapi32
)
