#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static jmp_buf jb;
static int deep(void) {
	longjmp(jb, 7);
	return 99;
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
	printf("setjmp ok\n");
	return 0;
}
