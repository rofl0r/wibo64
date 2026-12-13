#include <windows.h>

#include "test_assert.h"

int main(void) {
	// wibo has no console window, as under Wine without a terminal.
	TEST_CHECK_EQ(FALSE, SetConsoleTitleA("hello"));
	TEST_CHECK_EQ(FALSE, SetConsoleTitleW(L"hello"));
	TEST_CHECK_EQ(0, GetConsoleTitleA(NULL, 0));
	TEST_CHECK_EQ(0, GetConsoleTitleW(NULL, 0));
	return 0;
}
