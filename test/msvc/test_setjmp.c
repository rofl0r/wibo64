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


/* Cross-depth: setjmp in this frame, longjmp issued several guest calls
   deeper, each through another import call (qsort comparator round-trips
   through the host). The landing must discard every host frame entered
   after _setjmp3, not just the innermost one. */
static int cmp_ints(const void *a, const void *b) {
	(void)a; (void)b;
	return 0;
}

static void deep2_mid(void) {
	int arr[4];
	arr[0] = 1; arr[1] = 2; arr[2] = 3; arr[3] = 4;
	qsort(arr, 4, sizeof(int), cmp_ints);
}

static int cmp_deep(const void *a, const void *b);
static void deep2(void) {
	/* Longjmp from inside guest code invoked as a host callback: the
	   comparator runs under a host frame (qsort), so the landing link is
	   neither the setjmp link nor the longjmp link. */
	int arr[4];
	arr[0] = 4; arr[1] = 3; arr[2] = 2; arr[3] = 1;
	qsort(arr, 4, sizeof(int), cmp_deep);
	deep2_mid();
	longjmp(jb, 11);
}

static int cmp_deep(const void *a, const void *b) {
	(void)a; (void)b;
	longjmp(jb, 11);
	return 0;
}

static int cross_depth_case(void) {
	int v;
	v = setjmp(jb);
	if (v == 0) {
		deep2();
		return 99;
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
	if (cross_depth_case() != 11) {
		printf("cross-depth longjmp failed\n");
		return 4;
	}
	if (seh_longjmp_case() != 7) {
		printf("seh longjmp order=%d\n", g_order);
		return 3;
	}
	printf("setjmp ok\n");
	return 0;
}
