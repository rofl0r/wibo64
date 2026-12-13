#include "test_assert.h"

#include <windows.h>

#include <string.h>
#include <wchar.h>

int main(void) {
	char narrow[8];
	WCHAR wide[8];

	SetLastError(0);
	TEST_CHECK_EQ(0, WideCharToMultiByte(CP_ACP, 0, NULL, -1, narrow, sizeof(narrow), NULL, NULL));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, WideCharToMultiByte(CP_ACP, 0, L"x", 0, narrow, sizeof(narrow), NULL, NULL));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, WideCharToMultiByte(CP_ACP, 0, L"x", -1, NULL, sizeof(narrow), NULL, NULL));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	BOOL usedDefault = TRUE;
	TEST_CHECK_EQ(2, WideCharToMultiByte(CP_ACP, 0, L"x", -1, NULL, 0, NULL, &usedDefault));
	TEST_CHECK_EQ(FALSE, usedDefault);

	SetLastError(0);
	TEST_CHECK_EQ(0, MultiByteToWideChar(CP_ACP, 0, NULL, -1, wide, sizeof(wide) / sizeof(wide[0])));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, MultiByteToWideChar(CP_ACP, 0, "x", 0, wide, sizeof(wide) / sizeof(wide[0])));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, MultiByteToWideChar(CP_ACP, 0, "x", -1, NULL, sizeof(wide) / sizeof(wide[0])));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	{
		const WCHAR *words = L"Pelles ISO C Compiler, Version 8.00.170\r\n";
		char out[64];
		memset(out, 'X', sizeof(out));
		SetLastError(0);
		TEST_CHECK_EQ(0, WideCharToMultiByte(65001, 0, words, -1, out, 41, NULL, NULL));
		TEST_CHECK_EQ(ERROR_INSUFFICIENT_BUFFER, GetLastError());
		TEST_CHECK_EQ(0, memcmp(out, "Pelles ISO C Compiler, Version 8.00.170\r\n", 41));
		TEST_CHECK_EQ('X', out[41]);
		memset(out, 'X', sizeof(out));
		SetLastError(0);
		TEST_CHECK_EQ(0, WideCharToMultiByte(65001, 0, words, -1, out, 10, NULL, NULL));
		TEST_CHECK_EQ(ERROR_INSUFFICIENT_BUFFER, GetLastError());
		TEST_CHECK_EQ(0, memcmp(out, "Pelles ISO", 10));
		TEST_CHECK_EQ('X', out[10]);
	}
	{
		WCHAR words[64];
		memset(words, 'X', sizeof(words));
		SetLastError(0);
		TEST_CHECK_EQ(0, MultiByteToWideChar(CP_ACP, 0, "HelloWorld\r\n", -1, words, 5));
		TEST_CHECK_EQ(ERROR_INSUFFICIENT_BUFFER, GetLastError());
		TEST_CHECK_EQ(0, wcsncmp(words, L"Hello", 5));
		TEST_CHECK_EQ(0x5858, words[5]);
	}

	return 0;
}
