#include "test_assert.h"
#include <string.h>
#include <windows.h>

// Exit unwind (RtlUnwindEx with a NULL target) from a worker thread: every
// finally scope unwinds innermost first with EXCEPTION_EXIT_UNWIND set, the
// thread then terminates with the return value as its exit code, and control
// never resumes in the unwound frames. Guards are hand-assembled as in
// test_unwind_seh64.c. Results go to globals.

static volatile LONG g_order;
static volatile LONG g_fins;

static void note(int d) {
	g_order = g_order * 10 + d;
}

void fin1(unsigned char abnormal, void *frame) {
	(void)frame;
	if (!abnormal) {
		note(8);
		return;
	}
	note(1);
	InterlockedIncrement(&g_fins);
}

void fin2(unsigned char abnormal, void *frame) {
	(void)frame;
	if (!abnormal) {
		note(8);
		return;
	}
	note(2);
	InterlockedIncrement(&g_fins);
}

#define DEFINE_FINGUARD(name, funclet)                                                                  \
	__asm__(                                                                                            \
		".text\n"                                                                                       \
		".globl " #name "\n"                                                                            \
		#name ":\n"                                                                                     \
		"  subq $40, %rsp\n"                                                                            \
		#name "_begin:\n"                                                                               \
		"  call *%rcx\n"                                                                                \
		"  nop\n"                                                                                       \
		#name "_end:\n"                                                                                 \
		"  movl $1, %ecx\n"                                                                             \
		"  xorl %edx, %edx\n"                                                                           \
		"  call " #funclet "\n"                                                                         \
		"  addq $40, %rsp\n"                                                                            \
		"  ret\n"                                                                                       \
		#name "_func_end:\n"                                                                            \
		".section .xdata,\"dr\"\n"                                                                      \
		".p2align 2\n"                                                                                  \
		#name "_unwind:\n"                                                                              \
		"  .byte 0x19, 4, 1, 0\n"                                                                       \
		"  .byte 4, 0x42, 0, 0\n"                                                                         \
		"  .rva __C_specific_handler\n"                                                                 \
		"  .long 1\n"                                                                                   \
		"  .rva " #name "_begin, " #name "_end, " #funclet "\n"                                          \
		"  .long 0\n"                                                                                   \
		".section .pdata,\"dr\"\n"                                                                      \
		".p2align 2\n"                                                                                  \
		"  .rva " #name ", " #name "_func_end, " #name "_unwind\n"                                      \
		".text\n")

DEFINE_FINGUARD(guardFin1, fin1);
DEFINE_FINGUARD(guardFin2, fin2);

void guardFin1(void (*body)(void));
void guardFin2(void (*body)(void));

static volatile LONG g_flags;

__attribute__((noinline)) static void doExitUnwind(void) {
	CONTEXT ctx;
	EXCEPTION_RECORD rec;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rec, 0, sizeof(rec));
	RtlCaptureContext(&ctx);
	RtlUnwindEx(NULL, NULL, &rec, (PVOID)(uintptr_t)0x2a, &ctx, NULL);
	// Resumed here means the exit unwind wrongly landed in this frame.
	InterlockedOr(&g_flags, 0x100);
}

__attribute__((noinline)) static void inner(void) {
	guardFin1(doExitUnwind);
}

__attribute__((noinline)) static void outer(void) {
	guardFin2(inner);
}

static DWORD WINAPI worker(LPVOID arg) {
	(void)arg;
	outer();
	return 0x99;
}

int main(void) {
	DWORD tid = 0;
	HANDLE h = CreateThread(NULL, 0, worker, NULL, 0, &tid);
	TEST_CHECK(h != NULL);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(h, 10000));
	DWORD code = 0;
	TEST_CHECK(GetExitCodeThread(h, &code));
	TEST_CHECK_EQ(12, g_order);
	TEST_CHECK_EQ(2, g_fins);
	TEST_CHECK_EQ(0, g_flags);
	TEST_CHECK_EQ(0x2a, code);
	printf("exit unwind64 ok\n");
	return 0;
}
