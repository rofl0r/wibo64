/* Built with MSVC x64 (/MT) by test/msvc64/run.sh. A __finally in a callee frame must run when an __except in the caller handles a
 * fault raised below it, innermost first. Returns 0 on success. */
#include <windows.h>

static int g_order;

static void raiser(void)
{
	volatile int *bad = NULL;
	*bad = 1;
}

static void oneFinally(void)
{
	__try {
		raiser();
	} __finally {
		g_order = g_order * 10 + 1;
	}
}

static void twoFinally(void)
{
	__try {
		__try {
			raiser();
		} __finally {
			g_order = g_order * 10 + 1;
		}
	} __finally {
		g_order = g_order * 10 + 2;
	}
}

int main(void)
{
	g_order = 0;
	__try {
		oneFinally();
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		g_order = g_order * 10 + 9;
	}
	if (g_order != 19)
		return 1;

	g_order = 0;
	__try {
		twoFinally();
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		g_order = g_order * 10 + 9;
	}
	if (g_order != 129)
		return 2;

	return 0;
}
