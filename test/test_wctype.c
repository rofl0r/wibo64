#include <windows.h>

#include <wchar.h>

#include "test_assert.h"

int main(void) {
	TEST_CHECK_EQ(L'A', towupper(L'a'));
	TEST_CHECK_EQ(L'a', towlower(L'A'));
	TEST_CHECK_EQ(L'1', towupper(L'1'));
	TEST_CHECK(iswalpha(L'a'));
	TEST_CHECK(!iswalpha(L'1'));
	TEST_CHECK(iswupper(L'A'));
	TEST_CHECK(iswlower(L'a'));
	TEST_CHECK(iswdigit(L'1'));
	TEST_CHECK(iswspace(L' '));
	TEST_CHECK(iswalnum(L'a'));
	TEST_CHECK(iswprint(L'a'));
	TEST_CHECK(iswxdigit(L'f'));
	TEST_CHECK(iswctype(L'A', _UPPER));
	TEST_CHECK(iswctype(L'a', _ALPHA));
	TEST_CHECK(iswctype(L' ', _SPACE));
	TEST_CHECK(!iswctype(L'a', _UPPER));
	return 0;
}
