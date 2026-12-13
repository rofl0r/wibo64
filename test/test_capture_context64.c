#include "test_assert.h"
#include <string.h>
#include <windows.h>

// RtlCaptureContext (PE32+): captures the caller's control and integer
// registers. Volatile registers are zero.

__attribute__((noinline)) static void captureHere(CONTEXT *ctx) {
	RtlCaptureContext(ctx);
}

__attribute__((noinline)) static void captureMid(CONTEXT *ctx) {
	captureHere(ctx);
}

int main(void) {
	CONTEXT ctx;
	memset(&ctx, 0, sizeof(ctx));
	captureMid(&ctx);
	TEST_CHECK(ctx.ContextFlags != 0);
	TEST_CHECK(ctx.Rip != 0);
	TEST_CHECK(ctx.Rsp != 0);
	TEST_CHECK(ctx.Rbp != 0);
	TEST_CHECK_EQ(0, ctx.Rax);
	printf("capture context64 ok\n");
	return 0;
}
