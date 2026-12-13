#include <windows.h>

#include <string.h>

#include "test_assert.h"

int main(void) {
	char text[] = "Hello World 123";
	TEST_CHECK(CharToOemA(text, text));
	TEST_CHECK_STR_EQ("Hello World 123", text);
	TEST_CHECK(OemToCharA(text, text));
	TEST_CHECK_STR_EQ("Hello World 123", text);
	SetFileApisToOEM();
	TEST_CHECK(GetOEMCP() != 0);
	return 0;
}
