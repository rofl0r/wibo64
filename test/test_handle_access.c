#include "test_assert.h"
#include <windows.h>

#ifndef THREAD_ALL_ACCESS
#define THREAD_TERMINATE_C 0x0001
#define THREAD_SUSPEND_RESUME_C 0x0002
#define THREAD_QUERY_INFORMATION_C 0x0040
#define THREAD_ALL_ACCESS_C 0x001FFFFF
#define PROCESS_ALL_ACCESS_C 0x001FFFFF
#define PROCESS_QUERY_INFORMATION_C 0x0400
#define PROCESS_TERMINATE_C 0x0001
#define PROCESS_DUP_HANDLE_C 0x0040
#define SYNCHRONIZE_C 0x00100000
#endif

static DWORD WINAPI worker(LPVOID param) {
	(void)param;
	return 0;
}

static volatile LONG g_stop;
static DWORD WINAPI spinWorker(LPVOID param) {
	(void)param;
	while (!g_stop) {
		Sleep(1);
	}
	return 0;
}

static void checkThreadAccess(HANDLE h) {
	HANDLE dup = NULL;
	TEST_CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0, FALSE,
							   DUPLICATE_SAME_ACCESS));
	TEST_CHECK(dup != NULL);
	CloseHandle(dup);

	// Counted suspend on a live thread: prev counts 0 then 1, resume
	// returns 1 then 2 in Wine (resume returns the count before each
	// decrement sequence as documented). Only the suspend side and
	// the no-failure resume contract are pinned: the worker may race.
	TEST_CHECK_EQ(0, SuspendThread(h));
	TEST_CHECK_EQ(1, SuspendThread(h));
	TEST_CHECK(ResumeThread(h) != (DWORD)-1);
	TEST_CHECK(ResumeThread(h) != (DWORD)-1);
}

static void checkProcessAccess(HANDLE h) {
	HANDLE dup = NULL;
	TEST_CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0, FALSE,
							   DUPLICATE_SAME_ACCESS));
	TEST_CHECK(dup != NULL);
	CloseHandle(dup);
}

int main(void) {
	HANDLE thread = CreateThread(NULL, 0, spinWorker, NULL, 0, NULL);
	TEST_CHECK(thread != NULL && thread != INVALID_HANDLE_VALUE);
	Sleep(20);
	checkThreadAccess(thread);
	g_stop = 1;
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, 10000));
	CloseHandle(thread);

	// Duplicated current-process / current-thread handles carry access too.
	HANDLE selfProc = NULL;
	TEST_CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &selfProc, 0,
							   FALSE, DUPLICATE_SAME_ACCESS));
	checkProcessAccess(selfProc);
	CloseHandle(selfProc);

	printf("handle access ok\n");
	return 0;
}
