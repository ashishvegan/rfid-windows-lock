#pragma once

#include <windows.h>

namespace RfidLock {

bool IsConsoleSessionLocked();
bool LockActiveConsoleSession();

} // namespace RfidLock
