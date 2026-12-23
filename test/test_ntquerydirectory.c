#include <windows.h>

#include "test_assert.h"

typedef LONG NtStatus;
typedef struct {
	USHORT Length;
	USHORT MaximumLength;
	PWSTR Buffer;
} UnicodeString;
typedef struct {
	union {
		NtStatus Status;
		PVOID Pointer;
	} u;
	ULONG_PTR Information;
} IoStatusBlock;
typedef struct {
	ULONG NextEntryOffset;
	ULONG FileIndex;
	LARGE_INTEGER Times[4];
	LARGE_INTEGER EndOfFile;
	LARGE_INTEGER AllocationSize;
	ULONG FileAttributes;
	ULONG FileNameLength;
	WCHAR FileName[1];
} DirectoryInformation;
typedef NtStatus(WINAPI *QueryFn)(HANDLE, HANDLE, PVOID, PVOID, IoStatusBlock *, PVOID, ULONG, int, BOOLEAN,
								  UnicodeString *, BOOLEAN);

enum { kFiles = 40 };

static int countEntries(QueryFn query, HANDLE dir, UnicodeString *filter, ULONGLONG *sizes) {
	LARGE_INTEGER storage[128];
	IoStatusBlock io;
	BOOLEAN restart = TRUE;
	int count = 0;
	*sizes = 0;
	while (query(dir, NULL, NULL, NULL, &io, storage, sizeof(storage), 1, TRUE, filter, restart) == 0) {
		const DirectoryInformation *info = (const DirectoryInformation *)storage;
		TEST_CHECK_EQ(0, info->NextEntryOffset);
		if (info->FileName[0] == 'f') {
			++count;
			*sizes += (ULONGLONG)info->EndOfFile.QuadPart;
		}
		restart = FALSE;
	}
	return count;
}

int main(void) {
	QueryFn query = (QueryFn)(PVOID)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
	WCHAR name[] = L"f07.txt";
	UnicodeString filter;
	char root[MAX_PATH], path[MAX_PATH];
	ULONGLONG sizes = 0;
	HANDLE dir;
	int i;
	filter.Buffer = name;
	filter.Length = sizeof(name) - sizeof(WCHAR);
	filter.MaximumLength = sizeof(name);
	TEST_CHECK(query != NULL);
	TEST_CHECK(GetTempPathA(MAX_PATH, path) != 0);
	sprintf(root, "%swibo_ntquerydir_%lu", path, GetCurrentProcessId());
	TEST_CHECK(CreateDirectoryA(root, NULL));
	for (i = 0; i < kFiles; ++i) {
		DWORD written = 0;
		HANDLE file;
		sprintf(path, "%s\\f%02d.txt", root, i);
		file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
		TEST_CHECK(file != INVALID_HANDLE_VALUE);
		TEST_CHECK(WriteFile(file, path, (DWORD)i, &written, NULL) || i == 0);
		CloseHandle(file);
	}
	dir = CreateFileA(root, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
					  FILE_FLAG_BACKUP_SEMANTICS, NULL);
	TEST_CHECK(dir != INVALID_HANDLE_VALUE);
	TEST_CHECK_EQ(kFiles, countEntries(query, dir, NULL, &sizes));
	TEST_CHECK_EQ(kFiles * (kFiles - 1) / 2, sizes);

	// A restarted scan sees a deletion that happened after the previous scan.
	sprintf(path, "%s\\f00.txt", root);
	TEST_CHECK(DeleteFileA(path));
	TEST_CHECK_EQ(kFiles - 1, countEntries(query, dir, NULL, &sizes));
	CloseHandle(dir);

	// The filter of the first call holds for the whole scan.
	dir = CreateFileA(root, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
					  FILE_FLAG_BACKUP_SEMANTICS, NULL);
	TEST_CHECK(dir != INVALID_HANDLE_VALUE);
	TEST_CHECK_EQ(1, countEntries(query, dir, &filter, &sizes));
	TEST_CHECK_EQ(7, sizes);
	CloseHandle(dir);

	for (i = 1; i < kFiles; ++i) {
		sprintf(path, "%s\\f%02d.txt", root, i);
		TEST_CHECK(DeleteFileA(path));
	}
	TEST_CHECK(RemoveDirectoryA(root));
	return 0;
}
