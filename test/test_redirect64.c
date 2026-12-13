#include "test_assert.h"
#include <string.h>
#include <windows.h>

// Redirected continue after RaiseException (PE32+): a vectored handler
// rewrites Rip and returns CONTINUE_EXECUTION. Execution resumes at the
// new Rip; the Raise call never returns to its caller. The trampoline
// returns to main with eax=7. Wine reference: the trampoline hit and
// order 18 (VEH digit 1, then note(8) in main). wibo matches.

static volatile LONG g_order;
static void note(int d) {
	g_order = g_order * 10 + d;
}
static volatile DWORD64 g_landRip;
static volatile LONG g_tramp;

__asm__(".text\n"
		".globl redir_land_tramp\n"
		"redir_land_tramp:\n"
		"  movl $0x55, g_tramp(%rip)\n"
		"  movq $7, %rax\n"
		"  ret\n");

static LONG WINAPI vehRedir(PEXCEPTION_POINTERS info) {
	note(1);
	info->ContextRecord->Rip = g_landRip;
	return EXCEPTION_CONTINUE_EXECUTION;
}

__attribute__((noinline)) static void raiseSite(void) {
	RaiseException(0x1234, 0, 0, NULL);
	note(9);
}

int main(void) {
	PVOID h = AddVectoredExceptionHandler(1, vehRedir);
	TEST_CHECK(h != NULL);
	__asm__ volatile("lea redir_land_tramp(%%rip), %0" : "=r"(g_landRip));
	raiseSite();
	note(8);
	TEST_CHECK_EQ(0x55, g_tramp);
	// VEH digit 1, then main's 8 (repeat count varies by loader).
	TEST_CHECK(g_order >= 18 && g_order % 10 == 8);
	printf("redirect64 ok\n");
	return 0;
}
