#include <stdio.h>
#include <setjmp.h>
#include <setjmpex.h>
#include <windows.h>
#include "test_assert.h"

static jmp_buf jb;
static int g_order;

static void noteDigit(int d)
{
	g_order = g_order * 10 + d;
}

static void __cdecl finInner(void)
{
	noteDigit(1);
}

static void __cdecl finOuter(void)
{
	noteDigit(2);
}

static void longjmpDeep(void)
{
	longjmp(jb, 7);
}

static void innerFrame(void)
{
	__try {
		longjmpDeep();
	} __finally {
		finInner();
	}
}

static void outerFrame(void)
{
	__try {
		innerFrame();
	} __finally {
		finOuter();
	}
}

int main(void)
{
	int v;

	g_order = 0;
	v = setjmp(jb);
	if (v == 0) {
		outerFrame();
		TEST_FAIL("fallthrough");
	}
	TEST_CHECK_EQ(7, v);
	TEST_CHECK_EQ(12, g_order);
	printf("setjmp eh64 ok\n");
	return 0;
}
