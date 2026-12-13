#include "test_assert.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static char g_original_dir[MAX_PATH];
static char g_fixture_dir[MAX_PATH];

static void setup_fixture(void) {
	DWORD len = GetCurrentDirectoryA(sizeof(g_original_dir), g_original_dir);
	TEST_CHECK(len > 0 && len < sizeof(g_original_dir));
	char temp_path[MAX_PATH];
	DWORD temp_len = GetTempPathA(sizeof(temp_path), temp_path);
	TEST_CHECK(temp_len > 0 && temp_len < sizeof(temp_path));
	UINT unique = GetTempFileNameA(temp_path, "wbo", 0, g_fixture_dir);
	TEST_CHECK(unique != 0);
	TEST_CHECK(DeleteFileA(g_fixture_dir));
	TEST_CHECK(CreateDirectoryA(g_fixture_dir, NULL));
	TEST_CHECK(SetCurrentDirectoryA(g_fixture_dir));
	HANDLE handle = CreateFileA("file.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	TEST_CHECK(handle != INVALID_HANDLE_VALUE);
	DWORD written = 0;
	TEST_CHECK(WriteFile(handle, "abcde", 5, &written, NULL));
	TEST_CHECK_EQ(5, written);
	TEST_CHECK(CloseHandle(handle));
}

static void cleanup_fixture(void) {
	DeleteFileA("file.txt");
	TEST_CHECK(SetCurrentDirectoryA(g_original_dir));
	TEST_CHECK(RemoveDirectoryA(g_fixture_dir));
}

int main(void) {
	setup_fixture();

	HANDLE handle = CreateFileA("file.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	TEST_CHECK(handle != INVALID_HANDLE_VALUE);

	FILE_BASIC_INFO basic;
	memset(&basic, 0xAA, sizeof(basic));
	TEST_CHECK(GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof(basic)));
	TEST_CHECK(basic.FileAttributes != 0xAAAAAAAA);
	TEST_CHECK(basic.CreationTime.u.LowPart != 0xAAAAAAAA || basic.CreationTime.u.HighPart != 0xAAAAAAAA);

	FILE_STANDARD_INFO standard;
	memset(&standard, 0xAA, sizeof(standard));
	TEST_CHECK(GetFileInformationByHandleEx(handle, FileStandardInfo, &standard, sizeof(standard)));
	TEST_CHECK_EQ(5, (int)standard.EndOfFile.QuadPart);
	TEST_CHECK(standard.NumberOfLinks >= 1);
	TEST_CHECK(!standard.Directory);

	FILE_ATTRIBUTE_TAG_INFO tag;
	memset(&tag, 0xAA, sizeof(tag));
	TEST_CHECK(GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof(tag)));
	TEST_CHECK_EQ(0, tag.ReparseTag);

	FILE_ID_INFO id;
	memset(&id, 0xAA, sizeof(id));
	TEST_CHECK(GetFileInformationByHandleEx(handle, FileIdInfo, &id, sizeof(id)));

	LARGE_INTEGER size;
	TEST_CHECK(GetFileSizeEx(handle, &size));
	TEST_CHECK_EQ(5, (int)size.QuadPart);

	SetLastError(0);
	TEST_CHECK(!GetFileInformationByHandleEx(handle, (FILE_INFO_BY_HANDLE_CLASS)999, &basic, sizeof(basic)));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK(!GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, 4));
	TEST_CHECK_EQ(ERROR_BAD_LENGTH, GetLastError());

	TEST_CHECK(CloseHandle(handle));
	cleanup_fixture();
	return 0;
}
