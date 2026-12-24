#include <stdint.h>

#include "test_assert.h"

extern uint16_t *__cdecl _wctime(const uint64_t *time);

int main(void) {
	uint64_t timestamp = 0;
	uint16_t *result = _wctime(&timestamp);
	TEST_CHECK(result != NULL);

	size_t length = 0;
	while (length < 26 && result[length] != '\0') {
		length++;
	}
	TEST_CHECK_EQ(25, length);
	TEST_CHECK_EQ('\n', result[24]);
	TEST_CHECK_EQ('\0', result[25]);
	return 0;
}
