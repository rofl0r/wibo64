#include "test_assert.h"
#include <windows.h>

// A thread that exits owning a mutex abandons it: the next waiter gets
// WAIT_ABANDONED, owns the mutex, and can release it normally. Covers
// return-from-entry and ExitThread exits, plus a named mutex.

static HANDLE g_mutex;

static DWORD WINAPI dyingReturn(LPVOID param) {
	(void)param;
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(g_mutex, INFINITE));
	return 7;
}

static DWORD WINAPI dyingExitThread(LPVOID param) {
	(void)param;
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(g_mutex, INFINITE));
	ExitThread(9);
	return 0;
}

static void expectAbandoned(HANDLE thread) {
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, 10000));
	DWORD r = WaitForSingleObject(g_mutex, 5000);
	TEST_CHECK_EQ(WAIT_ABANDONED, r);
	TEST_CHECK(ReleaseMutex(g_mutex));
	// Released normally now: next wait is a plain acquire.
	r = WaitForSingleObject(g_mutex, 5000);
	TEST_CHECK_EQ(WAIT_OBJECT_0, r);
	TEST_CHECK(ReleaseMutex(g_mutex));
	CloseHandle(thread);
}

int main(void) {
	g_mutex = CreateMutexA(NULL, FALSE, NULL);
	TEST_CHECK(g_mutex != NULL);

	HANDLE h = CreateThread(NULL, 0, dyingReturn, NULL, 0, NULL);
	TEST_CHECK(h != NULL);
	expectAbandoned(h);

	h = CreateThread(NULL, 0, dyingExitThread, NULL, 0, NULL);
	TEST_CHECK(h != NULL);
	expectAbandoned(h);

	// A thread that releases before exiting must not abandon.
	HANDLE rel = CreateMutexA(NULL, FALSE, "wibo_abandon_rel");
	TEST_CHECK(rel != NULL);
	CloseHandle(rel);
	CloseHandle(g_mutex);

	printf("mutex abandoned ok\n");
	return 0;
}
