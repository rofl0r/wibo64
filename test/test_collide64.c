#include "test_assert.h"
#include <stdint.h>
#include <string.h>
#include <windows.h>

// Collided unwind (PE32+): a finally funclet that calls RtlUnwind to an outer
// frame while an unwind is already in progress. The nested unwind wins: the
// inner and mid finallies run once (order 12), execution lands at the outer
// landing once, and the nested call never resumes in the mid funclet.
// Guards are hand-assembled as in test_unwind_seh64.c.

static volatile LONG g_order;
static volatile LONG g_flags;
static volatile LONG g_landings;
static volatile LONG g_midHits;

static void note(int d) {
	g_order = g_order * 10 + d;
}

extern volatile uint64_t guardOuter_frame;
extern volatile uint64_t guardOuter_ip;

LONG executeFilter(EXCEPTION_POINTERS *info, void *frame) {
	(void)frame;
	if (info->ExceptionRecord->ExceptionFlags & EXCEPTION_UNWINDING) {
		if (info->ExceptionRecord->ExceptionFlags & EXCEPTION_COLLIDED_UNWIND) {
			InterlockedOr(&g_flags, 0x40);
		}
		return EXCEPTION_CONTINUE_SEARCH;
	}
	return EXCEPTION_EXECUTE_HANDLER;
}

void finInner(unsigned char abnormal, void *frame) {
	(void)frame;
	if (abnormal) {
		note(1);
	}
}

void finMidCollide(unsigned char abnormal, void *frame) {
	(void)frame;
	if (!abnormal) {
		return;
	}
	note(2);
	InterlockedIncrement(&g_midHits);
	RtlUnwind((PVOID)(uintptr_t)guardOuter_frame, (PVOID)(uintptr_t)guardOuter_ip, NULL, (PVOID)7);
	// Resumed here means the nested unwind wrongly returned.
	InterlockedOr(&g_flags, 0x100);
}

#define DEFINE_GUARD(name, handler, jumpEntry)                                                  \
	__asm__(                                                                                    \
		".text\n"                                                                               \
		".globl " #name "\n"                                                                    \
		#name ":\n"                                                                             \
		"  subq $40, %rsp\n"                                                                    \
		"  movq %rsp, " #name "_frame(%rip)\n"                                                  \
		"  leaq " #name "_landing(%rip), %rax\n"                                                \
		"  movq %rax, " #name "_ip(%rip)\n"                                                     \
		#name "_begin:\n"                                                                       \
		"  call *%rcx\n"                                                                        \
		"  nop\n"                                                                               \
		#name "_end:\n"                                                                         \
		"  addq $40, %rsp\n"                                                                    \
		"  ret\n"                                                                               \
		#name "_landing:\n"                                                                     \
		"  incl g_landings(%rip)\n"                                                             \
		"  addq $40, %rsp\n"                                                                    \
		"  ret\n"                                                                               \
		#name "_func_end:\n"                                                                    \
		".section .xdata,\"dr\"\n"                                                              \
		".p2align 2\n"                                                                          \
		#name "_unwind:\n"                                                                      \
		"  .byte 0x19, 4, 1, 0\n"                                                               \
		"  .byte 4, 0x42, 0, 0\n"                                                               \
		"  .rva __C_specific_handler\n"                                                       \
		"  .long 1\n"                                                                           \
		"  .rva " #name "_begin, " #name "_end, " #handler "\n"                                 \
		"  " jumpEntry "\n"                                                                     \
		".section .pdata,\"dr\"\n"                                                              \
		".p2align 2\n"                                                                          \
		"  .rva " #name ", " #name "_func_end, " #name "_unwind\n"                              \
		".data\n"                                                                               \
		".p2align 3\n"                                                                          \
		".globl " #name "_frame\n"                                                             \
		#name "_frame: .quad 0\n"                                                               \
		".globl " #name "_ip\n"                                                                 \
		#name "_ip: .quad 0\n"                                                                  \
		".text\n")

DEFINE_GUARD(guardOuter, executeFilter, ".rva guardOuter_landing");
DEFINE_GUARD(guardMid, finMidCollide, ".long 0");
DEFINE_GUARD(guardInner, finInner, ".long 0");

LONG_PTR guardOuter(void (*body)(void));
LONG_PTR guardMid(void (*body)(void));
LONG_PTR guardInner(void (*body)(void));

__attribute__((noinline)) static void raiseBody(void) {
	RaiseException(0x1234, 0, 0, NULL);
}

__attribute__((noinline)) static void innerBody(void) {
	guardInner(raiseBody);
}

__attribute__((noinline)) static void midBody(void) {
	guardMid(innerBody);
}

int main(void) {
	guardOuter(midBody);
	TEST_CHECK_EQ(12, g_order);
	TEST_CHECK_EQ(1, g_landings);
	TEST_CHECK_EQ(1, g_midHits);
	TEST_CHECK_EQ(0, g_flags);
	printf("collide64 ok\n");
	return 0;
}
