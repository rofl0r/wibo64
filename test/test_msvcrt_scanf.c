#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "test_assert.h"

// mingw's stdio.h binds sscanf to its own statically linked implementation, so the msvcrt export is looked up by name.
typedef int(__cdecl *SscanfFn)(const char *, const char *, ...);
typedef int(__cdecl *SwscanfFn)(const wchar_t *, const wchar_t *, ...);

int main(void) {
	HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
	TEST_CHECK(msvcrt != NULL);
	SscanfFn sscanf_ms = (SscanfFn)(void *)GetProcAddress(msvcrt, "sscanf");
	TEST_CHECK(sscanf_ms != NULL);

	int a = 0, b = 0, cc = 0;
	short s = 0;
	char c = 0;
	char word[16] = {0};
	char set[16] = {0};
	double d = 0.0;
	float f = 0.0f;
	int consumed = -1;

	TEST_CHECK_EQ(3, sscanf_ms("10 0x1f -7", "%d %i %d", &a, &b, &cc));
	TEST_CHECK_EQ(10, a);
	TEST_CHECK_EQ(0x1f, b);
	TEST_CHECK_EQ(-7, cc);

	TEST_CHECK_EQ(1, sscanf_ms("ff", "%x", &a));
	TEST_CHECK_EQ(0xff, a);
	TEST_CHECK_EQ(1, sscanf_ms("777", "%o", &a));
	TEST_CHECK_EQ(511, a);

	TEST_CHECK_EQ(2, sscanf_ms("  hello  world", "%15s %15s", word, set));
	TEST_CHECK(strcmp(word, "hello") == 0);
	TEST_CHECK(strcmp(set, "world") == 0);

	TEST_CHECK_EQ(1, sscanf_ms("abc", "%c", &c));
	TEST_CHECK_EQ('a', c);

	TEST_CHECK_EQ(1, sscanf_ms("x=12abc", "x=%hd", &s));
	TEST_CHECK_EQ(12, s);

	TEST_CHECK_EQ(1, sscanf_ms("3.25", "%lf", &d));
	TEST_CHECK(d > 3.24 && d < 3.26);
	TEST_CHECK_EQ(1, sscanf_ms("-1.5e2", "%f", &f));
	TEST_CHECK(f < -149.9f && f > -150.1f);

	TEST_CHECK_EQ(2, sscanf_ms("key=value;", "%[a-z]=%[^;]", word, set));
	TEST_CHECK(strcmp(word, "key") == 0);
	TEST_CHECK(strcmp(set, "value") == 0);

	TEST_CHECK_EQ(2, sscanf_ms("12 34", "%d%n %d", &a, &consumed, &cc));
	TEST_CHECK_EQ(2, consumed);
	TEST_CHECK_EQ(34, cc);

	TEST_CHECK_EQ(1, sscanf_ms("7 8", "%*d %d", &a));
	TEST_CHECK_EQ(8, a);

	TEST_CHECK_EQ(0, sscanf_ms("abc", "%d", &a));
	TEST_CHECK_EQ(EOF, sscanf_ms("", "%d", &a));

	TEST_CHECK_EQ(1, sscanf_ms("1 2", "%d", &a));
	TEST_CHECK_EQ(1, a);

	SwscanfFn swscanf_ms = (SwscanfFn)(void *)GetProcAddress(msvcrt, "swscanf");
	TEST_CHECK(swscanf_ms != NULL);
	wchar_t wword[16] = {0};
	wchar_t wset[16] = {0};

	TEST_CHECK_EQ(3, swscanf_ms(L"10 0x1f -7", L"%d %i %d", &a, &b, &cc));
	TEST_CHECK_EQ(10, a);
	TEST_CHECK_EQ(0x1f, b);
	TEST_CHECK_EQ(-7, cc);

	TEST_CHECK_EQ(2, swscanf_ms(L"  hello  world", L"%15s %15s", wword, wset));
	TEST_CHECK(wcscmp(wword, L"hello") == 0);
	TEST_CHECK(wcscmp(wset, L"world") == 0);

	TEST_CHECK_EQ(1, swscanf_ms(L"ff", L"%x", &a));
	TEST_CHECK_EQ(0xff, a);

	TEST_CHECK_EQ(0, swscanf_ms(L"abc", L"%d", &a));
	TEST_CHECK_EQ(EOF, swscanf_ms(L"", L"%d", &a));

	return 0;
}
