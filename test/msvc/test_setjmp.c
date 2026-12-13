#include <setjmp.h>
#include <stdio.h>
#include <string.h>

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
	printf("setjmp ok\n");
	return 0;
}
