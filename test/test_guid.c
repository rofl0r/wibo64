#include <windows.h>

#include <string.h>

#include "test_assert.h"

int main(void) {
	GUID guid = {0x00112233, 0x4455, 0x6677, {0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}};
	WCHAR buf[64];
	TEST_CHECK_EQ(39, StringFromGUID2(&guid, buf, 64));
	TEST_CHECK_EQ(0, wcscmp(buf, L"{00112233-4455-6677-8899-AABBCCDDEEFF}"));
	TEST_CHECK_EQ(0, StringFromGUID2(&guid, buf, 4));
	return 0;
}
