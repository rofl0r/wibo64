#pragma once

#include "types.h"

HRESULT WINAPI CoInitialize(LPVOID pvReserved);
void WINAPI CoUninitialize(void);
HRESULT WINAPI CoCreateGuid(GUID *pguid);
HRESULT WINAPI CoCreateInstance(const GUID *rclsid, LPVOID pUnkOuter, DWORD dwClsContext, const GUID *riid,
								GUEST_PTR *ppv);
HRESULT WINAPI CLSIDFromString(LPCWSTR lpsz, GUID *pclsid);
int WINAPI StringFromGUID2(GUID *guid, LPWSTR buffer, int cbSize);

// The IMultiLanguage methods behind CLSID_CMultiLanguage. cl.exe resolves /source-charset names with GetCharsetInfo.
HRESULT WINAPI MLang_QueryInterface(PVOID self, const GUID *riid, GUEST_PTR *ppv);
ULONG WINAPI MLang_AddRef(PVOID self);
ULONG WINAPI MLang_Release(PVOID self);
HRESULT WINAPI MLang_GetCharsetInfo(PVOID self, LPCWSTR charset, PVOID info);
HRESULT WINAPI MLang_Unsupported(PVOID self);
