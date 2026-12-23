#include <windows.h>

#include "test_assert.h"

// Bound at run time: old import libraries do not list these functions.
typedef void(WINAPI *InitializeFn)(PVOID);
typedef void(WINAPI *WakeFn)(PVOID);
typedef BOOL(WINAPI *SleepCsFn)(PVOID, CRITICAL_SECTION *, DWORD);
typedef BOOL(WINAPI *SleepSrwFn)(PVOID, PVOID, DWORD, ULONG);
typedef void(WINAPI *SrwFn)(PVOID);

static WakeFn wakeOne, wakeAll;
static SleepCsFn sleepCs;
static CRITICAL_SECTION lock;
static PVOID turnChanged;
static volatile LONG turn;
static volatile LONG started;

enum { kRounds = 2000, kWaiters = 4 };

static DWORD WINAPI pingPong(LPVOID param) {
	LONG self = (LONG)(LONG_PTR)param;
	int i;
	for (i = 0; i < kRounds; ++i) {
		EnterCriticalSection(&lock);
		while (turn != self) {
			// A lost wakeup shows up as a timeout here.
			TEST_CHECK(sleepCs(&turnChanged, &lock, 5000));
		}
		turn = !self;
		wakeOne(&turnChanged);
		LeaveCriticalSection(&lock);
	}
	return 0;
}

static DWORD WINAPI waitForFlag(LPVOID param) {
	(void)param;
	EnterCriticalSection(&lock);
	InterlockedIncrement(&started);
	while (turn != 7) {
		TEST_CHECK(sleepCs(&turnChanged, &lock, 5000));
	}
	LeaveCriticalSection(&lock);
	return 0;
}

int main(void) {
	HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
	InitializeFn initialize = (InitializeFn)(PVOID)GetProcAddress(kernel32, "InitializeConditionVariable");
	SleepSrwFn sleepSrw = (SleepSrwFn)(PVOID)GetProcAddress(kernel32, "SleepConditionVariableSRW");
	SrwFn acquire = (SrwFn)(PVOID)GetProcAddress(kernel32, "AcquireSRWLockExclusive");
	SrwFn release = (SrwFn)(PVOID)GetProcAddress(kernel32, "ReleaseSRWLockExclusive");
	HANDLE threads[kWaiters];
	PVOID srw = NULL;
	int i;
	wakeOne = (WakeFn)(PVOID)GetProcAddress(kernel32, "WakeConditionVariable");
	wakeAll = (WakeFn)(PVOID)GetProcAddress(kernel32, "WakeAllConditionVariable");
	sleepCs = (SleepCsFn)(PVOID)GetProcAddress(kernel32, "SleepConditionVariableCS");
	TEST_CHECK(initialize && wakeOne && wakeAll && sleepCs && sleepSrw && acquire && release);

	InitializeCriticalSection(&lock);
	initialize(&turnChanged);

	// Nobody wakes the variable, so both forms time out and still hold their lock afterwards.
	EnterCriticalSection(&lock);
	SetLastError(0);
	TEST_CHECK(!sleepCs(&turnChanged, &lock, 10));
	TEST_CHECK_EQ(ERROR_TIMEOUT, GetLastError());
	LeaveCriticalSection(&lock);
	acquire(&srw);
	SetLastError(0);
	TEST_CHECK(!sleepSrw(&turnChanged, &srw, 10, 0));
	TEST_CHECK_EQ(ERROR_TIMEOUT, GetLastError());
	release(&srw);

	for (i = 0; i < 2; ++i) {
		threads[i] = CreateThread(NULL, 0, pingPong, (LPVOID)(LONG_PTR)i, 0, NULL);
		TEST_CHECK(threads[i] != NULL);
	}
	for (i = 0; i < 2; ++i) {
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(threads[i], 30000));
		CloseHandle(threads[i]);
	}

	for (i = 0; i < kWaiters; ++i) {
		threads[i] = CreateThread(NULL, 0, waitForFlag, NULL, 0, NULL);
		TEST_CHECK(threads[i] != NULL);
	}
	while (started != kWaiters) {
		Sleep(1);
	}
	EnterCriticalSection(&lock);
	turn = 7;
	LeaveCriticalSection(&lock);
	wakeAll(&turnChanged);
	for (i = 0; i < kWaiters; ++i) {
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(threads[i], 30000));
		CloseHandle(threads[i]);
	}
	return 0;
}
