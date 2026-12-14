#include "test_assert.h"
#include <windows.h>

#ifndef ERROR_SHARING_VIOLATION
#define ERROR_SHARING_VIOLATION 32
#endif

static char gPath[MAX_PATH];

static HANDLE openFlags(DWORD access, DWORD share, DWORD disp) {
	return CreateFileA(gPath, access, share, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
}

int main(void) {
	DWORD len = GetTempPathA(sizeof(gPath), gPath);
	TEST_CHECK(len > 0 && len < sizeof(gPath));
	strcat(gPath, "wibo_share_test.tmp");

	// Share 0 blocks any second open, read or write.
	HANDLE h1 = openFlags(GENERIC_READ | GENERIC_WRITE, 0, CREATE_ALWAYS);
	TEST_CHECK(h1 != INVALID_HANDLE_VALUE);
	SetLastError(0);
	TEST_CHECK(openFlags(GENERIC_READ, 0, OPEN_EXISTING) == INVALID_HANDLE_VALUE);
	TEST_CHECK_EQ(ERROR_SHARING_VIOLATION, (LONG)GetLastError());
	SetLastError(0);
	TEST_CHECK(openFlags(GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING) == INVALID_HANDLE_VALUE);
	TEST_CHECK_EQ(ERROR_SHARING_VIOLATION, (LONG)GetLastError());
	SetLastError(0);
	TEST_CHECK(openFlags(GENERIC_WRITE, 0, OPEN_EXISTING) == INVALID_HANDLE_VALUE);
	TEST_CHECK_EQ(ERROR_SHARING_VIOLATION, (LONG)GetLastError());
	CloseHandle(h1);

	// Read-only first handle sharing read allows a second read, blocks write.
	h1 = openFlags(GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING);
	TEST_CHECK(h1 != INVALID_HANDLE_VALUE);
	HANDLE h2 = openFlags(GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING);
	TEST_CHECK(h2 != INVALID_HANDLE_VALUE);
	CloseHandle(h2);
	SetLastError(0);
	TEST_CHECK(openFlags(GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING) == INVALID_HANDLE_VALUE);
	TEST_CHECK_EQ(ERROR_SHARING_VIOLATION, (LONG)GetLastError());
	CloseHandle(h1);

	// Delete needs FILE_SHARE_DELETE on every open handle.
	h1 = openFlags(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
				   CREATE_ALWAYS);
	TEST_CHECK(h1 != INVALID_HANDLE_VALUE);
	// Wine marks the file delete-pending; the unlink succeeds on Linux either way.
	TEST_CHECK(DeleteFileA(gPath));
	CloseHandle(h1);

	h1 = openFlags(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, CREATE_ALWAYS);
	TEST_CHECK(h1 != INVALID_HANDLE_VALUE);
	SetLastError(0);
	TEST_CHECK(!DeleteFileA(gPath));
	TEST_CHECK_EQ(ERROR_SHARING_VIOLATION, (LONG)GetLastError());
	CloseHandle(h1);
	DeleteFileA(gPath);

	printf("file share ok\n");
	return 0;
}
