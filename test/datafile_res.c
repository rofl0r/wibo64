#include <windows.h>

// Resource-only helper for test_loadlibraryex_datafile. Compiled with
// datafile_res.rc linked in. Exported symbol proves a normal load ran.

__declspec(dllexport) int __stdcall datafile_marker(void) {
    return 4242;
}
