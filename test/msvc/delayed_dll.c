/* Helper DLL for test_delayload.c. Exports are resolved at first call.
 * Attach/detach counts are readable through get_counts so unload tests
 * can observe DllMain runs without a side channel. */
#include <windows.h>

static int g_attach;
static int g_detach;

int __stdcall _DllMainCRTStartup(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
	(void)instance;
	(void)reserved;
	if (reason == DLL_PROCESS_ATTACH) {
		g_attach++;
	} else if (reason == DLL_PROCESS_DETACH) {
		g_detach++;
	}
	return TRUE;
}

__declspec(dllexport) int __stdcall add_numbers(int a, int b)
{
	return a + b;
}

__declspec(dllexport) int __stdcall get_magic(void)
{
	return 12345;
}

__declspec(dllexport) void __stdcall get_counts(int *attach, int *detach)
{
	*attach = g_attach;
	*detach = g_detach;
}
