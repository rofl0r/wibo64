#include <wchar.h>

#include "test_assert.h"

extern wchar_t *__cdecl _wctime(const long *time);

int main(void) {
	long timestamp = 0;
	wchar_t *result = _wctime(&timestamp);
	TEST_CHECK(result != NULL);

	size_t length = 0;
	while (length < 26 && result[length] != L'\0') {
		length++;
	}
	TEST_CHECK_EQ(25, length);
	TEST_CHECK_EQ(L'\n', result[24]);
	TEST_CHECK_EQ(L'\0', result[25]);
	return 0;
}
