/* PE32+ setjmp/longjmp through the msvcrt import (mingw binds its own
   statically linked setjmp, so resolve by name like test_msvcrt_scanf). */
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include "test_assert.h"

typedef int(__cdecl *SetjmpFn)(jmp_buf);
typedef void(__cdecl *LongjmpFn)(jmp_buf, int);

static SetjmpFn setjmp_ms;
static LongjmpFn longjmp_ms;
static jmp_buf jb;
static int g_order;
static int g_seen;

static void note_digit(int d) { g_order = g_order * 10 + d; }

static void deep(void) { longjmp_ms(jb, 7); }

static void mid(void) {
	char buf[64];
	buf[0] = 1;
	deep();
}

static int case_basic(void) {
	int v = setjmp_ms(jb);
	if (v == 0) {
		mid();
		return 99;
	}
	return v;
}

int main(void) {
	HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
	TEST_CHECK(msvcrt != NULL);
	/* PE32+ msvcrt exports _setjmp (not _setjmp3). */
	setjmp_ms = (SetjmpFn)(void *)GetProcAddress(msvcrt, "_setjmp");
	if (!setjmp_ms) {
		setjmp_ms = (SetjmpFn)(void *)GetProcAddress(msvcrt, "_setjmp3");
	}
	longjmp_ms = (LongjmpFn)(void *)GetProcAddress(msvcrt, "longjmp");
	TEST_CHECK(setjmp_ms != NULL);
	TEST_CHECK(longjmp_ms != NULL);

	g_order = 0;
	g_seen = 0;
	TEST_CHECK_EQ(7, case_basic());
	printf("setjmp64 ok\n");
	return 0;
}
