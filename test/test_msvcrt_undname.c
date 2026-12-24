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
	longMangled[0] = '?';
	memcpy(longMangled + 1, "func@", 5);
	memset(longMangled + 6, 'A', 100);
	longMangled[106] = '@';
	memset(longMangled + 107, 'B', 100);
	longMangled[207] = '@';
	memset(longMangled + 208, 'C', 100);
	strcpy(longMangled + 308, "@@YAHXZ");
	check(longMangled, longMangled);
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
