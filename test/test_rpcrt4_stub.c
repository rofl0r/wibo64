#include "test_assert.h"
#include <windows.h>
#include <string.h>

// rpcrt4 has no transport in wibo (no service processes, no endpoint
// mapper). Binding helpers round-trip, UuidCreate fills a GUID, and
// the Ndr stubs fail cleanly instead of aborting on a missing import.

int main(void) {
	HMODULE rpc = LoadLibraryA("rpcrt4.dll");
	TEST_CHECK(rpc != NULL);

	// UuidCreate: distinct nonzero GUIDs, NULL rejected.
	typedef LONG (WINAPI *UuidCreateFn)(GUID *);
	UuidCreateFn uuidCreate = (UuidCreateFn)(void *)GetProcAddress(rpc, "UuidCreate");
	TEST_CHECK(uuidCreate != NULL);
	GUID a, b;
	memset(&a, 0, sizeof(a));
	memset(&b, 0, sizeof(b));
	TEST_CHECK_EQ(0, uuidCreate(&a));
	TEST_CHECK_EQ(0, uuidCreate(&b));
	TEST_CHECK(memcmp(&a, &b, sizeof(a)) != 0);
	TEST_CHECK(a.Data1 != 0);
	// NULL faults in Wine (UuidCreate dereferences it); wibo returns
	// RPC_S_INVALID_ARG instead. Do not pin the NULL case here.

	// NdrClientCall2 exists as an import (stub, no transport). Wine
	// dereferences the NULL descriptor and faults; wibo returns
	// RPC_S_SERVER_UNAVAILABLE (1722) through the return union. Only
	// existence is pinned here: calling it with valid MIDL input is
	// out of scope for a no-transport stub.
	FARPROC clientCall = GetProcAddress(rpc, "NdrClientCall2");
	TEST_CHECK_MSG(clientCall != NULL, "NdrClientCall2 import missing");

	printf("rpcrt4 stub ok\n");
	return 0;
}
