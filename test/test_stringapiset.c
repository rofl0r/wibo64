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

	{
		// U+D55C U+AE00, then a surrogate pair, in UTF-8 and code page 949.
		const char utf8[] = "a\xED\x95\x9C\xEA\xB8\x80\xF0\x9F\x98\x80";
		const char korean[] = "a\xC7\xD1\xB1\xDB";
		const WCHAR expected[] = {'a', 0xD55C, 0xAE00, 0xD83D, 0xDE00, 0};
		WCHAR words[16];
		char bytes[16];
		BOOL usedDefault = FALSE;
		TEST_CHECK_EQ(6, MultiByteToWideChar(CP_UTF8, 0, utf8, -1, words, 16));
		TEST_CHECK_EQ(0, memcmp(words, expected, sizeof(expected)));
		TEST_CHECK_EQ(sizeof(utf8), WideCharToMultiByte(CP_UTF8, 0, expected, -1, bytes, 16, NULL, NULL));
		TEST_CHECK_STR_EQ(utf8, bytes);
		TEST_CHECK_EQ(3, MultiByteToWideChar(949, 0, korean, 5, words, 16));
		TEST_CHECK_EQ(0, memcmp(words, expected, 3 * sizeof(WCHAR)));
		TEST_CHECK_EQ(5, WideCharToMultiByte(949, 0, expected, 3, bytes, 16, NULL, &usedDefault));
		TEST_CHECK_EQ(0, memcmp(bytes, korean, 5));
		TEST_CHECK(!usedDefault);
		SetLastError(0);
		TEST_CHECK_EQ(0, MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xC0\x80", 2, words, 16));
		TEST_CHECK_EQ(ERROR_NO_UNICODE_TRANSLATION, GetLastError());
		TEST_CHECK_EQ(1, WideCharToMultiByte(1252, 0, expected + 1, 1, bytes, 16, "#", &usedDefault));
		TEST_CHECK_EQ('#', bytes[0]);
		TEST_CHECK(usedDefault);
	}

	return 0;
}
