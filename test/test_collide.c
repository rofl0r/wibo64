#include "test_assert.h"
#include <string.h>
#include <windows.h>

// Collided unwind (PE32): a finally handler that calls RtlUnwind to an outer
// frame while an inner unwind is already in progress. The nested unwind wins:
// inner + mid finallies run once (order 12), the nested record carries
// EXCEPTION_COLLIDED_UNWIND, and execution lands at the outer landing (7).
// Shape follows test_unwind_seh32.c: the inner search handler starts the
// first unwind to the mid frame; the mid finally nests to the outer frame.

static volatile LONG g_order;
static volatile LONG g_flags;
static volatile DWORD g_outerFrame;
static volatile DWORD g_outerIp;
static volatile DWORD g_midFrame;
static volatile DWORD g_midIp;

static void note(int d) {
	g_order = g_order * 10 + d;
}

static EXCEPTION_DISPOSITION __cdecl outerHandler(EXCEPTION_RECORD *record, void *frame, CONTEXT *context,
												  void *dispatch) {
	(void)frame;
	(void)context;
	(void)dispatch;
	if (record->ExceptionFlags & EXCEPTION_UNWINDING) {
		note(3);
		if (record->ExceptionFlags & EXCEPTION_COLLIDED_UNWIND) {
			InterlockedOr(&g_flags, 0x40);
		}
	}
	return ExceptionContinueSearch;
}

static EXCEPTION_DISPOSITION __cdecl midHandler(EXCEPTION_RECORD *record, void *frame, CONTEXT *context,
												void *dispatch) {
	(void)frame;
	(void)context;
	(void)dispatch;
	if (record->ExceptionFlags & EXCEPTION_UNWINDING) {
		note(2);
		RtlUnwind((PVOID)(uintptr_t)g_outerFrame, (PVOID)(uintptr_t)g_outerIp, NULL, (PVOID)(uintptr_t)7);
		// Resumed here means the nested unwind wrongly returned.
		InterlockedOr(&g_flags, 0x100);
		return ExceptionContinueSearch;
	}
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
	// First unwind: to the outer frame. The mid finally nests from there.
	RtlUnwind((PVOID)(uintptr_t)g_outerFrame, (PVOID)(uintptr_t)g_outerIp, NULL, (PVOID)(uintptr_t)7);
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

__attribute__((noinline)) static void midTry(void) {
	__try1(midHandler)
	__asm__ __volatile__("movl %%fs:0, %%eax\n\t"
						 "movl %%eax, %0\n\t"
						 "movl $wiboCollideMidLanding, %1"
						 : "=m"(g_midFrame), "=m"(g_midIp)
						 :
						 : "eax");
	innerTry();
	__asm__ __volatile__("wiboCollideMidLanding:");
	__except1
}

__attribute__((noinline)) static void outerTry(void) {
	__try1(outerHandler)
	__asm__ __volatile__("movl %%fs:0, %%eax\n\t"
						 "movl %%eax, %0\n\t"
						 "movl $wiboCollideOuterLanding, %1"
						 : "=m"(g_outerFrame), "=m"(g_outerIp)
						 :
						 : "eax");
	midTry();
	__asm__ __volatile__("wiboCollideOuterLanding:");
	__except1
	note(7);
}

int main(void) {
	outerTry();
	TEST_CHECK_EQ(127, g_order);
	TEST_CHECK_EQ(0, g_flags & 0x100);
	printf("collide32 ok\n");
	return 0;
}
