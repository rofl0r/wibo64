#include <windows.h>

#include "test_assert.h"

int main(void) {
	TEST_CHECK(IsCharAlphaA('a'));
	TEST_CHECK(!IsCharAlphaA('1'));
	TEST_CHECK(IsCharAlphaW('a'));
	TEST_CHECK(!IsCharAlphaW('1'));
	TEST_CHECK(IsCharUpperA('A'));
	TEST_CHECK(!IsCharUpperA('a'));
	TEST_CHECK(IsCharUpperW('A'));
	TEST_CHECK(!IsCharUpperW('a'));
	TEST_CHECK(IsCharLowerA('a'));
	TEST_CHECK(!IsCharLowerA('A'));
	TEST_CHECK(IsCharLowerW('a'));
	TEST_CHECK(!IsCharLowerW('A'));
	TEST_CHECK(IsCharAlphaNumericA('a'));
	TEST_CHECK(IsCharAlphaNumericA('1'));
	TEST_CHECK(!IsCharAlphaNumericA('!'));
	TEST_CHECK(IsCharAlphaNumericW('a'));
	TEST_CHECK(IsCharAlphaNumericW('1'));
	TEST_CHECK(!IsCharAlphaNumericW('!'));
	return 0;
}
