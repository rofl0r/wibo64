#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static jmp_buf jb;
static int deep(void) {
	longjmp(jb, 7);
	return 99;
}

/* The captured esp must be the stack pointer just after _setjmp3 returns, with
   its arguments still on the stack. Landing with the arguments already cleaned
   shifts esp by their size; the pops below then read the wrong slots. RCDLL in
   rc.exe hits exactly this shape. */
static int deep_frame(void) {
	char buf[256];
	int v;
	buf[0] = 3;
	buf[255] = 9;
	v = setjmp(jb);
	if (v == 0) {
		deep();
		return 99;
	}
	if (buf[0] != 3 || buf[255] != 9) {
		return 98;
	}
	return v;
}


/* Order log for cleanups crossed by longjmp. */
static int g_order;

static void note_digit(int d) {
	g_order = g_order * 10 + d;
}

static void longjmp_deep(void) {
	longjmp(jb, 7);
}

static void seh_finally_frame(void) {
	__try {
		longjmp_deep();
	} __finally {
		note_digit(1);
	}
}

static void seh_except_frame(void) {
	__try {
		seh_finally_frame();
	} __except (EXCEPTION_CONTINUE_SEARCH) {
		note_digit(9);
	}
}

static int seh_longjmp_case(void) {
	int v;
	g_order = 0;
	v = setjmp(jb);
	if (v == 0) {
		seh_except_frame();
		return 99;
	}
	if (g_order != 1) {
		return 98;
	}
	return v;
}

int main(void) {
	int v = setjmp(jb);
	if (v == 0) {
		deep();
		return 99;
	}
	if (v != 7) {
		return 1;
	}
	if (deep_frame() != 7) {
		return 2;
	}
	if (seh_longjmp_case() != 7) {
		printf("seh longjmp order=%d\n", g_order);
		return 3;
	}
	printf("setjmp ok\n");
	return 0;
}
