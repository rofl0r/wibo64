#include <windows.h>

#include "test_assert.h"

// Bound at run time, because the minimum Windows version of some headers hides these functions.
typedef void(CALLBACK *WorkCallback)(PVOID, PVOID, PVOID);
typedef PVOID(WINAPI *CreateFn)(WorkCallback, PVOID, PVOID);
typedef void(WINAPI *WorkFn)(PVOID);
typedef void(WINAPI *WaitFn)(PVOID, BOOL);

static volatile LONG calls;
static HANDLE gate;

static void CALLBACK count(PVOID instance, PVOID context, PVOID work) {
	(void)instance;
	TEST_CHECK(work != NULL);
	InterlockedExchangeAdd(&calls, *(LONG *)context);
}

static void CALLBACK openGate(PVOID instance, PVOID context, PVOID work) {
	(void)instance, (void)context, (void)work;
	SetEvent(gate);
}

static void CALLBACK waitForGate(PVOID instance, PVOID context, PVOID work) {
	(void)instance, (void)context, (void)work;
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(gate, 10000));
	InterlockedIncrement(&calls);
}

int main(void) {
	HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
	CreateFn create = (CreateFn)(PVOID)GetProcAddress(kernel32, "CreateThreadpoolWork");
	WorkFn submit = (WorkFn)(PVOID)GetProcAddress(kernel32, "SubmitThreadpoolWork");
	WorkFn close = (WorkFn)(PVOID)GetProcAddress(kernel32, "CloseThreadpoolWork");
	WaitFn wait = (WaitFn)(PVOID)GetProcAddress(kernel32, "WaitForThreadpoolWorkCallbacks");
	LONG step = 3;
	PVOID work, blocked, opener;
	int round, i;
	TEST_CHECK(create && submit && close && wait);

	// One object may be submitted repeatedly; each submission runs once.
	work = create(count, &step, NULL);
	TEST_CHECK(work != NULL);
	for (round = 1; round <= 50; ++round) {
		for (i = 0; i < 20; ++i) {
			submit(work);
		}
		wait(work, FALSE);
		TEST_CHECK_EQ(round * 20 * 3, calls);
	}
	close(work);

	// A blocked callback must not keep another one from starting.
	calls = 0;
	gate = CreateEventA(NULL, TRUE, FALSE, NULL);
	blocked = create(waitForGate, NULL, NULL);
	opener = create(openGate, NULL, NULL);
	for (i = 0; i < 8; ++i) {
		submit(blocked);
	}
	submit(opener);
	wait(blocked, FALSE);
	TEST_CHECK_EQ(8, calls);
	wait(opener, FALSE);
	close(opener);

	// Closing with submissions outstanding still runs them; cancelling an idle object returns at once.
	wait(blocked, TRUE);
	submit(blocked);
	close(blocked);
	for (i = 0; i < 1000 && calls != 9; ++i) {
		Sleep(5);
	}
	TEST_CHECK_EQ(9, calls);
	CloseHandle(gate);
	return 0;
}
