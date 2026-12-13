#include <stdio.h>
#include <string.h>

#include "test_assert.h"

int main(void) {
	FILE *f = fopen("eof_probe.txt", "wb");
	TEST_CHECK(f != NULL);
	TEST_CHECK(fputs("ab", f) >= 0);
	TEST_CHECK_EQ(0, fclose(f));
	f = fopen("eof_probe.txt", "rb");
	TEST_CHECK(f != NULL);
	char buf[16];
	TEST_CHECK(fgets(buf, sizeof(buf), f) != NULL);
	TEST_CHECK_STR_EQ("ab", buf);
	TEST_CHECK(fgets(buf, sizeof(buf), f) == NULL);
	// MSVC feof is a macro over the FILE _flag field. It must see EOF here.
	TEST_CHECK(feof(f) != 0);
	fclose(f);
	remove("eof_probe.txt");
	return 0;
}
