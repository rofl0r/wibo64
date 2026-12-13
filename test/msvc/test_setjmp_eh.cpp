// Built with the MS 6.0 toolchain with /GX. A longjmp out of a C++ frame must
// run the destructors of the automatic objects it skips, innermost first.
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static jmp_buf jb;
static char g_log[64];
static int g_len;

static void note(char c) {
	g_log[g_len++] = c;
	g_log[g_len] = 0;
}

static void resetLog() {
	g_len = 0;
	g_log[0] = 0;
}

struct Guard {
	char tag;
	Guard(char t) : tag(t) {}
	~Guard() { note(tag); }
};

static void longjmp_deep() {
	longjmp(jb, 7);
}

static void inner() {
	Guard a('a');
	Guard b('b');
	longjmp_deep();
}

static void middle() {
	Guard c('c');
	inner();
}

int main() {
	int failures = 0;
	resetLog();
	int v = setjmp(jb);
	if (v == 0) {
		Guard outer('o');
		middle();
		printf("FAIL longjmp returned normally\n");
		return 1;
	}
	if (v != 7) {
		printf("FAIL longjmp value %d\n", v);
		failures++;
	}
	// The frame that owns jb is still live, so 'outer' must not be destroyed yet.
	// Frames crossed by longjmp are destroyed innermost first: b, a, c.
	if (strcmp(g_log, "bac") != 0) {
		printf("FAIL longjmp destructor order log=\"%s\"\n", g_log);
		failures++;
	}
	{
		// Leaving this scope destroys 'outer' on the normal path.
	}
	printf(failures ? "setjmp eh failed\n" : "setjmp eh ok\n");
	return failures;
}
