#include "test_assert.h"
#include <windows.h>

// Vectored exception handling (PE32): VEH runs before the SEH search, can
// fix the faulting context and continue execution, and continue handlers
// run after a continue. A removed handler no longer runs. RaiseException
// with an unchanged context also resumes through a continuing VEH.

static volatile LONG g_order;
static volatile LONG g_value;

static void note(int d) {
	g_order = g_order * 10 + d;
}

static LONG WINAPI vehFix(PEXCEPTION_POINTERS info) {
	note(1);
	if (info->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
		info->ContextRecord->Eax = (DWORD)(uintptr_t)&g_value;
		return EXCEPTION_CONTINUE_EXECUTION;
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI vehLast(PEXCEPTION_POINTERS info) {
	(void)info;
	note(2);
	return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI vchNote(PEXCEPTION_POINTERS info) {
	(void)info;
	note(3);
	return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG WINAPI vehRaise(PEXCEPTION_POINTERS info) {
	(void)info;
	note(4);
	return EXCEPTION_CONTINUE_EXECUTION;
}

__attribute__((noinline)) static void faultStore(void) {
	__asm__ volatile("xorl %%eax, %%eax\n\t"
					 "movl $7, (%%eax)\n\t"
					 :
					 :
					 : "eax", "memory");
}

int main(void) {
	PVOID hLast = AddVectoredExceptionHandler(0, vehLast);
	PVOID hFix = AddVectoredExceptionHandler(1, vehFix);
	PVOID hCont = AddVectoredContinueHandler(0, vchNote);
	TEST_CHECK(hLast != NULL && hFix != NULL && hCont != NULL);

	// First-handler jumps the queue: vehFix (1) runs and continues, vehLast
	// never runs. Wine does not invoke the continue handler on this path;
	// wibo does. Accept either trailing digit.
	faultStore();
	TEST_CHECK_EQ(7, g_value);
	TEST_CHECK(g_order == 1 || g_order == 13);
	RemoveVectoredContinueHandler(hCont);
	RemoveVectoredExceptionHandler(hFix);
	RemoveVectoredExceptionHandler(hLast);

	// With no VEH left, the same fault would be unhandled. Instead prove the
	// list is empty by a handled raise through a fresh continuing VEH.
	g_order = 0;
	PVOID hRaise = AddVectoredExceptionHandler(0, vehRaise);
	TEST_CHECK(hRaise != NULL);
	RaiseException(0x1234, 0, 0, NULL);
	TEST_CHECK_EQ(4, g_order);
	RemoveVectoredExceptionHandler(hRaise);
	printf("veh ok\n");
	return 0;
}
