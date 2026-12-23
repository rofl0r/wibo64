#include <windows.h>

#include "test_assert.h"

// A private heap serves every thread, and a block may be resized or freed by another thread.
enum { kThreads = 8, kBlocks = 200 };

static HANDLE heap;
static unsigned char *blocks[kThreads][kBlocks];

static DWORD WINAPI worker(LPVOID param) {
	int id = (int)(LONG_PTR)param;
	int i;
	for (i = 0; i < kBlocks; ++i) {
		unsigned char *block = (unsigned char *)HeapAlloc(heap, 0, 16 + i);
		if (!block) {
			return 0;
		}
		memset(block, id + 1, 16 + i);
		block = (unsigned char *)HeapReAlloc(heap, 0, block, 500 + i);
		if (!block || block[0] != id + 1 || block[15 + i] != id + 1) {
			return 0;
		}
		blocks[id][i] = block;
	}
	return 1;
}

int main(void) {
	HANDLE threads[kThreads];
	int i, j;
	heap = HeapCreate(0, 0, 0);
	TEST_CHECK(heap != NULL);
	for (i = 0; i < kThreads; ++i) {
		threads[i] = CreateThread(NULL, 0, worker, (LPVOID)(LONG_PTR)i, 0, NULL);
		TEST_CHECK(threads[i] != NULL);
	}
	for (i = 0; i < kThreads; ++i) {
		DWORD code = 0;
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(threads[i], 10000));
		TEST_CHECK(GetExitCodeThread(threads[i], &code));
		TEST_CHECK_EQ(1, code);
		CloseHandle(threads[i]);
	}
	for (i = 0; i < kThreads; ++i) {
		for (j = 0; j < kBlocks; ++j) {
			TEST_CHECK_EQ(i + 1, blocks[i][j][15 + j]);
			TEST_CHECK(HeapFree(heap, 0, blocks[i][j]));
		}
	}
	TEST_CHECK(HeapDestroy(heap));
	return 0;
}
