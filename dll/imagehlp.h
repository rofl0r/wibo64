#pragma once

#include "types.h"

PVOID WINAPI ImageNtHeader(PVOID base);
PVOID WINAPI CheckSumMappedFile(PVOID baseAddress, DWORD fileLength, PDWORD headerSum, PDWORD checksum);
DWORD WINAPI MapFileAndCheckSumA(LPCSTR filename, PDWORD headerSum, PDWORD checksum);
DWORD WINAPI MapFileAndCheckSumW(LPCWSTR filename, PDWORD headerSum, PDWORD checksum);
BOOL WINAPI ImageGetDigestSubtraction(PVOID base, DWORD fileLength, DWORD checksum);
