#include <windows.h>

#include <imagehlp.h>
#include <stdio.h>
#include <string.h>

#include "test_assert.h"

int main(void) {
	HANDLE file = CreateFileA("test_imagehlp.exe", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	// The fixture binary name differs per runtime build dir. Fall back to this process image.
	if (file == INVALID_HANDLE_VALUE) {
		char path[MAX_PATH];
		GetModuleFileNameA(NULL, path, MAX_PATH);
		file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	}
	TEST_CHECK(file != INVALID_HANDLE_VALUE);
	DWORD size = GetFileSize(file, NULL);
	TEST_CHECK(size != INVALID_FILE_SIZE);
	HANDLE mapping = CreateFileMappingA(file, NULL, PAGE_READONLY, 0, 0, NULL);
	TEST_CHECK(mapping != NULL);
	LPVOID base = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
	TEST_CHECK(base != NULL);
	PIMAGE_NT_HEADERS headers = ImageNtHeader(base);
	TEST_CHECK(headers != NULL);
	TEST_CHECK_EQ(0x4550, headers->Signature);
	DWORD headerSum = 0;
	DWORD checksum = 0;
	TEST_CHECK(CheckSumMappedFile(base, size, &headerSum, &checksum) != NULL);
	TEST_CHECK(checksum != 0);
	TEST_CHECK_EQ(checksum, headers->OptionalHeader.CheckSum);
	UnmapViewOfFile(base);
	CloseHandle(mapping);
	CloseHandle(file);
	return 0;
}
