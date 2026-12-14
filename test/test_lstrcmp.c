#include "test_assert.h"
#include <windows.h>
#include <string.h>

// lstrcmp/lstrcmpi use en-US collation (user locale): letters order
// alphabetically ignoring case at primary level, accents secondary,
// case tertiary (lower first). Punctuation is weak. CompareString
// flags follow the same comparator. Expected values from Wine.

static void checkPair(const char *a, const char *b, int want, int wantI) {
	int got = lstrcmpA(a, b);
	int gotI = lstrcmpiA(a, b);
	TEST_CHECK_MSG(got == want && gotI == wantI, "lstrcmpA(%s,%s)=%d/%d want %d/%d", a, b, got, gotI, want, wantI);
}

static void checkPairW(const wchar_t *a, const wchar_t *b, int want, int wantI) {
	int got = lstrcmpW(a, b);
	int gotI = lstrcmpiW(a, b);
	TEST_CHECK_MSG(got == want && gotI == wantI, "lstrcmpW want %d/%d got %d/%d", want, wantI, got, gotI);
}

static void checkCompare(DWORD flags, const char *a, const char *b, int want) {
	int got = CompareStringA(0x409, flags, a, -1, b, -1);
	TEST_CHECK_MSG(got == want, "CompareStringA(flags=%lu,%s,%s)=%d want %d", (unsigned long)flags, a, b, got, want);
}

int main(void) {
	// Primary level is alphabetic, case-insensitive.
	checkPair("a", "B", -1, -1);
	checkPair("B", "a", 1, 1);
	checkPair("apple", "Banana", -1, -1);
	checkPair("Banana", "apple", 1, 1);
	checkPair("Zebra", "apple", 1, 1);
	checkPair("apple", "Zebra", -1, -1);
	checkPair("10", "2", -1, -1);
	checkPair("file10.txt", "file2.txt", -1, -1);
	checkPair("", "a", -1, -1);
	checkPair("a", "", 1, 1);
	checkPair("same", "same", 0, 0);

	// Tertiary case: lower before upper; lstrcmpi folds it away.
	checkPair("a", "A", -1, 0);
	checkPair("A", "a", 1, 0);
	checkPair("aa", "Aa", -1, 0);
	checkPair("Aa", "aa", 1, 0);
	checkPair("AA", "Aa", 1, 0);
	checkPair("apple", "Apple", -1, 0);
	checkPair("Apple", "apple", 1, 0);

	// Punctuation and spaces are weak at primary level.
	checkPair("a-b", "ab", 1, 1);
	checkPair("ab", "a-b", -1, -1);
	checkPair("a-b", "a-c", -1, -1);
	checkPair("a b", "ab", -1, -1);
	checkPair("ab", "a b", 1, 1);
	checkPair("a.b", "ab", -1, -1);
	checkPair(" a", "a", -1, -1);
	checkPair("a ", "a", 1, 1);

	// Accents sort as the base letter, plain before accented.
	checkPair("e", "\xE9", -1, -1);
	checkPair("\xE9", "e", 1, 1);
	checkPair("resume", "r\xE9sum\xE9", -1, -1);

	// Wide variants follow the same collation.
	checkPairW(L"a", L"B", -1, -1);
	checkPairW(L"Apple", L"apple", 1, 0);
	checkPairW(L"\xE9t\xE9", L"ete", 1, 1);

	// CompareString flags map onto the same comparator.
	checkCompare(0, "a-b", "ab", 3);
	checkCompare(0, "A", "a", 3);
	checkCompare(NORM_IGNORECASE, "A", "a", 2);
	checkCompare(NORM_IGNORECASE, "a-b", "ab", 3);
	checkCompare(NORM_IGNORENONSPACE, "\xE9", "e", 2);
	checkCompare(NORM_IGNORESYMBOLS, "a-b", "ab", 2);
	checkCompare(NORM_IGNOREWIDTH, "a-b", "ab", 3);
	checkCompare(SORT_STRINGSORT, "a-b", "ab", 1);

	// NULL handling: Wine treats NULL as "" (NULL first, no error);
	// wibo historically returns 0 with ERROR_INVALID_PARAMETER.
	// Pin the Wine-visible ordering only when it matches: require
	// NULL-first ordering without pinning the error code.
	TEST_CHECK(lstrcmpA(NULL, "x") < 0);
	TEST_CHECK(lstrcmpA("x", NULL) > 0);

	printf("lstrcmp ok\n");
	return 0;
}
