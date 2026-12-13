#include <windows.h>

#include <string.h>

#include "test_assert.h"

int main(void) {
	EXCEPTION_RECORD record;
	CONTEXT context;
	EXCEPTION_POINTERS pointers;
	memset(&record, 0, sizeof(record));
	memset(&context, 0, sizeof(context));
	pointers.ExceptionRecord = &record;
	pointers.ContextRecord = &context;
	// No filter is installed. The call must continue the search.
	TEST_CHECK_EQ(EXCEPTION_CONTINUE_SEARCH, UnhandledExceptionFilter(&pointers));
	return 0;
}
