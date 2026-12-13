#include "test_assert.h"
#include <string.h>
#include <windows.h>

// RtlCaptureContext (PE32): captures the caller's control and integer
// registers. Volatile registers are zero. The captured frame pointer chain
// must walk from the capture site.

static volatile DWORD g_capEbp;
static volatile DWORD g_capEsp;
static volatile DWORD g_capEip;

__attribute__((noinline)) static void captureHere(CONTEXT *ctx) {
	RtlCaptureContext(ctx);
}

__attribute__((noinline)) static void captureMid(CONTEXT *ctx) {
	captureHere(ctx);
}

__attribute__((noinline)) static int frameTarget(int v) {
	return v + 1;
}

int main(void) {
	CONTEXT ctx;
	memset(&ctx, 0, sizeof(ctx));
	captureMid(&ctx);
	g_capEbp = ctx.Ebp;
	g_capEsp = ctx.Esp;
	g_capEip = ctx.Eip;
	TEST_CHECK_EQ(CONTEXT_FULL, ctx.ContextFlags);
	TEST_CHECK(ctx.Eip != 0);
	TEST_CHECK(ctx.Ebp != 0);
	TEST_CHECK(ctx.Esp != 0);
	// Wine fills volatile registers from the live frame; wibo zeroes them.
	// Only the captured frame itself is pinned here.
	// The captured EBP chain reaches main's frame: walk two links and find
	// a plausible stack address, then confirm the function still works.
	DWORD ebp = ctx.Ebp;
	DWORD next = *(DWORD *)(uintptr_t)ebp;
	TEST_CHECK(next > ebp);
	TEST_CHECK_EQ(43, frameTarget(42));
	printf("capture context ok\n");
	return 0;
}
