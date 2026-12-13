#include "test_assert.h"
#include <windows.h>

// XMM state survives a fault caught by a vectored handler that continues
// execution (PE32+). The faulting instruction is re-executed with the
// context the handler left; volatile XMM registers and MXCSR must match
// the values at the fault. Wine reference: same checks.

static volatile LONG g_value;
static const double kXmmData[2] = {1.25, -0.5};
static volatile LONG g_mxcsrBefore;
static volatile unsigned g_mxcsrValue;

static LONG WINAPI vehFix(PEXCEPTION_POINTERS info) {
	if (info->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
		info->ContextRecord->Rax = (DWORD64)&g_value;
		return EXCEPTION_CONTINUE_EXECUTION;
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

__attribute__((noinline)) static void setXmm(void) {
	__asm__ volatile("movupd %0, %%xmm5\n\t" : : "m"(kXmmData) : "xmm5");
	__asm__ volatile("movl $0x1f80, %0\n\tldmxcsr %0\n\t" : "=m"(g_mxcsrValue));
	__asm__ volatile("stmxcsr %0" : "=m"(g_mxcsrBefore));
	__asm__ volatile("xorl %%eax, %%eax\n\tmovl $7, (%%rax)\n\t" ::: "rax", "memory");
}

__attribute__((noinline)) static int checkXmm(void) {
	unsigned long long lo = 0, hi = 0;
	__asm__ volatile("movq %%xmm5, %0\n\tmovhps %%xmm5, %1" : "=r"(lo), "=m"(hi) : : "xmm5");
	const unsigned long long *want = (const unsigned long long *)kXmmData;
	return lo == want[0] && hi == want[1];
}

__attribute__((noinline)) static unsigned checkMxcsr(void) {
	unsigned v = 0;
	__asm__ volatile("stmxcsr %0" : "=m"(v));
	return v;
}

int main(void) {
	PVOID h = AddVectoredExceptionHandler(0, vehFix);
	TEST_CHECK(h != NULL);
	setXmm();
	TEST_CHECK_EQ(7, g_value);
	TEST_CHECK(checkXmm());
	TEST_CHECK_EQ(g_mxcsrBefore, checkMxcsr());
	printf("xmm64 ok\n");
	return 0;
}
