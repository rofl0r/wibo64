/* Helper DLL for test_delayload64.c. */
#include <windows.h>

static int g_attach;
static int g_detach;

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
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

__declspec(dllexport) int add_numbers(int a, int b)
{
	return a + b;
}

__declspec(dllexport) int get_magic(void)
{
	return 12345;
}

__declspec(dllexport) void get_counts(int *attach, int *detach)
{
	*attach = g_attach;
	*detach = g_detach;
}
