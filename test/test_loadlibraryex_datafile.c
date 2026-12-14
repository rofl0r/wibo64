#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_assert.h"

// LOAD_LIBRARY_AS_DATAFILE (0x2) and LOAD_LIBRARY_AS_IMAGE_RESOURCE
// (0x20) must map a relocation-free resource DLL read-only so its
// resources are readable, with no DllMain, imports, or TLS. This is the
// clui.dll path cl.exe uses. Build the helper DLL from
// test/datafile_res.rc via Makefile.

#ifndef LOAD_LIBRARY_AS_DATAFILE
#define LOAD_LIBRARY_AS_DATAFILE 0x00000002
#endif
#ifndef LOAD_LIBRARY_AS_IMAGE_RESOURCE
#define LOAD_LIBRARY_AS_IMAGE_RESOURCE 0x00000020
#endif

static void check_strings(HMODULE h, const char *tag) {
    char buf[128];
    int copied = LoadStringA(h, 100, buf, sizeof(buf));
    TEST_CHECK_MSG(copied > 0, "%s LoadStringA(100) failed: %lu", tag, (unsigned long)GetLastError());
    TEST_CHECK_STR_EQ("Resource string 100", buf);

    HRSRC versionInfo = FindResourceA(h, MAKEINTRESOURCEA(1), MAKEINTRESOURCEA(RT_VERSION));
    TEST_CHECK_MSG(versionInfo != NULL, "%s FindResourceA version failed: %lu", tag,
                   (unsigned long)GetLastError());
    TEST_CHECK_MSG(SizeofResource(h, versionInfo) != 0, "%s SizeofResource failed", tag);
}

int main(void) {
    char path[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, path, sizeof(path));
    TEST_CHECK_MSG(len > 0 && len < sizeof(path), "GetModuleFileNameA failed");

    char *slash = strrchr(path, '\\');
    TEST_CHECK(slash != NULL);
    slash[1] = '\0';
    TEST_CHECK_MSG(strlen(path) + strlen("datafile_res.dll") + 1 <= sizeof(path), "path too long");
    strcat(path, "datafile_res.dll");

    // AS_DATAFILE: distinct handle, resources readable, no DllMain.
    HMODULE hData = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    TEST_CHECK_MSG(hData != NULL, "LoadLibraryExA AS_DATAFILE failed: %lu", (unsigned long)GetLastError());
    check_strings(hData, "AS_DATAFILE");
    TEST_CHECK_MSG(GetModuleHandleA("datafile_res.dll") == NULL,
                   "AS_DATAFILE must not register a normal module handle");
    // FreeLibrary must succeed and release the datafile mapping.
    // (wibo keeps datafile mappings for the process lifetime instead;
    // see wibo_freeModule. The fixture only checks the return value.)
    TEST_CHECK_MSG(FreeLibrary(hData), "FreeLibrary(datafile) failed");

    // AS_IMAGE_RESOURCE (the bit cl.exe actually passes, in 0x3c): same.
    HMODULE hImage = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    TEST_CHECK_MSG(hImage != NULL, "LoadLibraryExA AS_IMAGE_RESOURCE failed: %lu",
                   (unsigned long)GetLastError());
    TEST_CHECK_MSG(hImage != hData, "AS_IMAGE_RESOURCE must be a distinct handle");
    check_strings(hImage, "AS_IMAGE_RESOURCE");

    // Normal load still works and gets its own handle.
    HMODULE hNormal = LoadLibraryA(path);
    TEST_CHECK_MSG(hNormal != NULL, "LoadLibraryA failed: %lu", (unsigned long)GetLastError());
    TEST_CHECK_MSG(hNormal != hData && hNormal != hImage, "normal load must be distinct");
    check_strings(hNormal, "normal load");
    TEST_CHECK_MSG(GetModuleHandleA("datafile_res.dll") == hNormal, "normal load must register handle");

    TEST_CHECK_MSG(FreeLibrary(hNormal), "FreeLibrary(normal) failed");
    TEST_CHECK_MSG(GetModuleHandleA("datafile_res.dll") == NULL,
                   "normal module must be gone after FreeLibrary");
    // Datafile handle stays usable after the normal unload under wibo
    // (process-lifetime mapping). Under Wine it was also never freed, so
    // this check holds there too.
    check_strings(hImage, "AS_IMAGE_RESOURCE after normal unload");

    return EXIT_SUCCESS;
}
