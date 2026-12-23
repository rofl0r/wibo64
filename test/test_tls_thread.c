#include <windows.h>

#include "test_assert.h"

#ifdef _MSC_VER
#define THREAD_LOCAL __declspec(thread)
#else
#define THREAD_LOCAL __thread
#endif

// Static TLS of the executable itself: every thread starts from the template.
static THREAD_LOCAL int initialized = 1234;
static THREAD_LOCAL int zeroed;

static DWORD WINAPI worker(LPVOID param) {
	int id = (int)(LONG_PTR)param;
	if (initialized != 1234 || zeroed != 0) {
		return 0;
	}
	initialized = id;
	zeroed = -id;
	Sleep(10);
	return initialized == id && zeroed == -id;
}

int main(void) {
	HANDLE threads[8];
	int i;
	initialized = 5;
	zeroed = 6;
	for (i = 0; i < 8; ++i) {
		threads[i] = CreateThread(NULL, 0, worker, (LPVOID)(LONG_PTR)(i + 100), 0, NULL);
		TEST_CHECK(threads[i] != NULL);
	}
	for (i = 0; i < 8; ++i) {
		DWORD code = 0;
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(threads[i], 10000));
		TEST_CHECK(GetExitCodeThread(threads[i], &code));
		TEST_CHECK_EQ(1, code);
		CloseHandle(threads[i]);
	}
	TEST_CHECK_EQ(5, initialized);
	TEST_CHECK_EQ(6, zeroed);
	return 0;
}
