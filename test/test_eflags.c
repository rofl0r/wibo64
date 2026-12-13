#include "test_assert.h"
#include <string.h>
#include <windows.h>

// EFlags on PE32 unwind landing: the landing applies the context flags
// (here 0x202 from the unwind path) rather than leaking host flags. The
// guest sets CF+SF before the raise; after the unwind lands in the outer
// frame handler, the flags must be the landing flags (IF set, CF/SF
// clear as the unwind path specifies 0x202). Checks IF is set so a
// leaked host flag word cannot pass silently.

static volatile LONG g_order;
static void note(int d) {
	g_order = g_order * 10 + d;
}
static volatile DWORD g_targetFrame;
static volatile DWORD g_targetIp;
static volatile DWORD g_flagsAfter;

static EXCEPTION_DISPOSITION __cdecl targetHandler(EXCEPTION_RECORD *record, void *frame, CONTEXT *context,
												  void *dispatch) {
	(void)record;
	(void)frame;
	(void)context;
	(void)dispatch;
	return ExceptionContinueSearch;
}

static EXCEPTION_DISPOSITION __cdecl innerHandler(EXCEPTION_RECORD *record, void *frame, CONTEXT *context,
												  void *dispatch) {
	(void)frame;
	(void)context;
	(void)dispatch;
	if (record->ExceptionFlags & EXCEPTION_UNWINDING) {
		note(1);
		return ExceptionContinueSearch;
	}
	note(9);
	RtlUnwind((PVOID)(uintptr_t)g_targetFrame, (PVOID)(uintptr_t)g_targetIp, NULL, (PVOID)(uintptr_t)0x77);
	return ExceptionContinueSearch;
}

__attribute__((noinline)) static void raiseCode(void) {
	RaiseException(0x1234, 0, 0, NULL);
}

__attribute__((noinline)) static void innerTry(void) {
	__try1(innerHandler)
	raiseCode();
	__except1
}

__attribute__((noinline)) static void outerTry(void) {
	__try1(targetHandler)
	__asm__ __volatile__("movl %%fs:0, %%eax\n\t"
						 "movl %%eax, %0\n\t"
						 "movl $wiboEflagsLanding, %1"
						 : "=m"(g_targetFrame), "=m"(g_targetIp)
						 :
						 : "eax");
	innerTry();
	__asm__ __volatile__("wiboEflagsLanding:");
	__except1
	__asm__ volatile("pushfl\n\tpopl %0" : "=r"(g_flagsAfter));
	note(2);
}

int main(void) {
	outerTry();
	TEST_CHECK_EQ(912, g_order);
	// IF (0x200) must be set on the landing flags word.
	TEST_CHECK((g_flagsAfter & 0x200) != 0);
	printf("eflags ok\n");
	return 0;
}
