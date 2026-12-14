#pragma once

#include "types.h"

HRESULT WINAPI CoInitialize(LPVOID pvReserved);
HRESULT WINAPI CoCreateGuid(GUID *pguid);
HRESULT WINAPI CoCreateInstance(const GUID *rclsid, LPVOID pUnkOuter, DWORD dwClsContext, const GUID *riid,
								GUEST_PTR *ppv);
HRESULT WINAPI CLSIDFromString(LPCWSTR lpsz, GUID *pclsid);
int WINAPI StringFromGUID2(GUID *guid, LPWSTR buffer, int cbSize);
