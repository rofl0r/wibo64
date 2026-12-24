#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_assert.h"

extern char *__unDNameEx(char *, const char *, int, void *(*)(size_t), void (*)(void *), void *, unsigned short);

static void check(const char *mangled, const char *expected) {
	char buf[512];
	char *r = __unDNameEx(buf, mangled, sizeof(buf), malloc, free, NULL, 0);
	if (!r || strcmp(r, expected) != 0) {
		TEST_CHECK_MSG(0, "%s -> %s, expected %s", mangled, r ? r : "(null)", expected);
	}
}

int main(void) {
	char longMangled[400];
	char scopes[3][101];
	memset(scopes[0], 'A', 100);
	memset(scopes[1], 'B', 100);
	memset(scopes[2], 'C', 100);
	scopes[0][100] = '\0';
	scopes[1][100] = '\0';
	scopes[2][100] = '\0';
	longMangled[0] = '?';
	memcpy(longMangled + 1, "func@", 5);
	memcpy(longMangled + 6, scopes[0], 100);
	longMangled[106] = '@';
	memcpy(longMangled + 107, scopes[1], 100);
	longMangled[207] = '@';
	memcpy(longMangled + 208, scopes[2], 100);
	strcpy(longMangled + 308, "@@YAHXZ");
	char longExpected[512];
	snprintf(longExpected, sizeof longExpected, "int __cdecl %s::%s::%s::func(void)", scopes[2], scopes[1], scopes[0]);
	check(longMangled, longExpected);
	check("??0exception@@QAE@XZ", "public: __thiscall exception::exception(void)");
	check("??1exception@@UAE@XZ", "public: virtual __thiscall exception::~exception(void)");
	check("?what@exception@@UBEPBDXZ", "public: virtual char const * __thiscall exception::what(void)const ");
	check("?foo@@YAHXZ", "int __cdecl foo(void)");
	check("?bar@Baz@@QAEHH@Z", "public: int __thiscall Baz::bar(int)");
	check("?x@@3HA", "int x");
	check("?y@@3HB", "int const y");
	check("?m@Baz@@0HA", "private: static int Baz::m");
	check("??2@YAPAXI@Z", "void * __cdecl operator new(unsigned int)");
	check("?over@@YAXH@Z", "void __cdecl over(int)");
	check("?over@@YAXD@Z", "void __cdecl over(char)");
	return 0;
}
