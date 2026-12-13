#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "test_assert.h"

int main(void) {
	FILE *f = fopen("cf_src.txt", "wb");
	TEST_CHECK(f != NULL);
	TEST_CHECK(fputs("data123", f) >= 0);
	TEST_CHECK_EQ(0, fclose(f));
	DeleteFileA("cf_dst.txt");
	DeleteFileA("cf_dstW.txt");
	TEST_CHECK(CopyFileA("cf_src.txt", "cf_dst.txt", TRUE));
	TEST_CHECK(!CopyFileA("cf_src.txt", "cf_dst.txt", TRUE));
	TEST_CHECK_EQ(ERROR_FILE_EXISTS, GetLastError());
	TEST_CHECK(CopyFileA("cf_src.txt", "cf_dst.txt", FALSE));
	TEST_CHECK(!CopyFileA("cf_nope.txt", "cf_dst2.txt", FALSE));
	TEST_CHECK_EQ(ERROR_FILE_NOT_FOUND, GetLastError());
	TEST_CHECK(CopyFileW(L"cf_src.txt", L"cf_dstW.txt", TRUE));
	f = fopen("cf_dst.txt", "rb");
	TEST_CHECK(f != NULL);
	char buf[16] = {0};
	TEST_CHECK(fgets(buf, sizeof(buf), f) != NULL);
	TEST_CHECK_STR_EQ("data123", buf);
	fclose(f);
	DeleteFileA("cf_src.txt");
	DeleteFileA("cf_dst.txt");
	DeleteFileA("cf_dstW.txt");
	return 0;
}
