/* Helper DLL for test_delayload.c. Exports are resolved at first call. */
#include <windows.h>

int __stdcall _DllMainCRTStartup(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
	(void)instance;
	(void)reason;
	(void)reserved;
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
