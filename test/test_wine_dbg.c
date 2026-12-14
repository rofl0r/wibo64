#include <string.h>
#include <windows.h>

#include "test_assert.h"

// wibo provides the Wine-only __wine_dbg_* ntdll exports (WIBO_WINE_COMPAT,
// on by default) so Wine-built DLLs such as ucrtbase can load. These
// functions do not exist in genuine Microsoft ntdll, so this fixture is
// wibo-only by design and is not run under Wine.

typedef int(__cdecl *GetChannelFlagsFn)(const void *channel);
typedef int(__cdecl *HeaderFn)(const char *channel, const char *name, const char *file, unsigned int line,
                               char *buf, size_t size);
typedef int(__cdecl *OutputFn)(const char *fmt, ...);
typedef char *(__cdecl *StrDupFn)(const char *str);

static FARPROC load_ntdll_proc(const char *name) {
    static HMODULE ntdll;
    if (!ntdll) {
        ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) {
            ntdll = LoadLibraryW(L"ntdll.dll");
        }
    }
    TEST_CHECK(ntdll != NULL);
    FARPROC proc = GetProcAddress(ntdll, name);
    TEST_CHECK_MSG(proc != NULL, "GetProcAddress(ntdll, %s) failed", name);
    return proc;
}

// Wine debug channels are off: header reports -1 (channel disabled), the
// flags query returns 0, and output is a no-op that writes nothing.
static void test_channels_off(void) {
    GetChannelFlagsFn get_flags = (GetChannelFlagsFn)load_ntdll_proc("__wine_dbg_get_channel_flags");
    HeaderFn header = (HeaderFn)load_ntdll_proc("__wine_dbg_header");
    OutputFn output = (OutputFn)load_ntdll_proc("__wine_dbg_output");

    int channel = 0;
    TEST_CHECK_EQ(0, get_flags(&channel));
    TEST_CHECK_EQ(0, get_flags(NULL));

    char buf[64];
    memset(buf, 'x', sizeof(buf));
    TEST_CHECK_EQ(-1, header("msvcrt", "func", "file.c", 42, buf, sizeof(buf)));
    TEST_CHECK_EQ(-1, header(NULL, NULL, NULL, 0, NULL, 0));

    TEST_CHECK_EQ(0, output("hello %d", 42));
}

// __wine_dbg_strdup must really copy into guest memory. Wine's
// msvcrt_init_args keeps the result as the live command-line copy, so a
// stub returning the source pointer (or NULL) would corrupt it.
static void test_strdup_copies(void) {
    StrDupFn wine_strdup = (StrDupFn)load_ntdll_proc("__wine_dbg_strdup");

    char src[32];
    memcpy(src, "live-copy", sizeof("live-copy"));
    char *copy = wine_strdup(src);
    TEST_CHECK(copy != NULL);
    TEST_CHECK(copy != src);
    TEST_CHECK_STR_EQ("live-copy", copy);

    // Mutating the source must not affect the copy.
    memcpy(src, "CHANGED", sizeof("CHANGED"));
    TEST_CHECK_STR_EQ("live-copy", copy);

    char *empty = wine_strdup("");
    TEST_CHECK(empty != NULL);
    TEST_CHECK_STR_EQ("", empty);

    TEST_CHECK(wine_strdup(NULL) == NULL);
}

int main(void) {
    test_channels_off();
    test_strdup_copies();
    return 0;
}
