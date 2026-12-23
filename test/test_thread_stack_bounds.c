#include <windows.h>

#include "test_assert.h"

// __chkstk trusts StackLimit, so the TIB has to describe the stack that the thread really runs on.
static void checkBounds(void) {
	volatile char marker = 0;
	const NT_TIB *tib = (const NT_TIB *)NtCurrentTeb();
	TEST_CHECK((const char *)&marker < (const char *)tib->StackBase);
	TEST_CHECK((const char *)&marker >= (const char *)tib->StackLimit);
	(void)marker;
}

static DWORD WINAPI threadMain(LPVOID param) {
	// Larger than a page, so the compiler emits a __chkstk call.
	volatile char big[64 * 1024];
	big[0] = 1;
	big[sizeof(big) - 1] = 2;
	checkBounds();
	return (DWORD)(LONG_PTR)param + big[0] + big[sizeof(big) - 1];
}

int main(void) {
	int i;
	checkBounds();
	for (i = 0; i < 16; ++i) {
		DWORD code = 0;
		HANDLE thread = CreateThread(NULL, (i & 1) ? 256 * 1024 : 0, threadMain, (LPVOID)(LONG_PTR)i, 0, NULL);
		TEST_CHECK(thread != NULL);
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, 30000));
		TEST_CHECK(GetExitCodeThread(thread, &code));
		TEST_CHECK_EQ(i + 3, code);
		CloseHandle(thread);
	}
	return 0;
}
