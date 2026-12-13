#include "test_assert.h"
#include <string.h>
#include <windows.h>

// Redirected continue after RaiseException (PE32): a vectored handler
// rewrites Eip and returns CONTINUE_EXECUTION. Execution resumes at the
// new Eip; the Raise call never returns to its caller. The trampoline
// returns to main. Wine repeats the VEH dispatch several times before
// the redirect sticks (order shows repeated 1 digits); wibo redirects
// on the first pass. Both hit the trampoline once and finish in main.
// Accept any order of the form 111...18 ending in 8 with tramp set.

static volatile LONG g_order;
static void note(int d) {
	g_order = g_order * 10 + d;
}
static volatile DWORD g_landRip;
volatile LONG g_tramp;

__asm__(".text\n"
		".globl redir_land_tramp32\n"
		"redir_land_tramp32:\n"
		"  movl $0x55, _g_tramp\n"
		"  movl $7, %eax\n"
		"  ret\n");

static LONG WINAPI vehRedir(PEXCEPTION_POINTERS info) {
	note(1);
	info->ContextRecord->Eip = g_landRip;
	return EXCEPTION_CONTINUE_EXECUTION;
}

__attribute__((noinline)) static void raiseSite(void) {
	RaiseException(0x1234, 0, 0, NULL);
	note(9);
}

int main(void) {
	PVOID h = AddVectoredExceptionHandler(1, vehRedir);
	TEST_CHECK(h != NULL);
	__asm__ volatile("movl $redir_land_tramp32, %0" : "=r"(g_landRip));
	raiseSite();
	note(8);
	TEST_CHECK_EQ(0x55, g_tramp);
	TEST_CHECK(g_order >= 18 && g_order % 10 == 8);
	printf("redirect ok\n");
	return 0;
}
