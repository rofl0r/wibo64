/* Built with MSVC x64, linked /DELAYLOAD:delayed64_dll.dll
 * /DELAY:UNLOAD. Snap-load binds every slot up front. Unload resets
 * the slots and frees the library; the next call rebinds into a fresh
 * module copy (counters restart, as unload drops the old image
 * registration in wibo). Returns 0 on success. */
#include <windows.h>

#include <stdio.h>

int add_numbers(int, int);
int get_magic(void);
void get_counts(int *, int *);

int __FUnloadDelayLoadedDLL2(const char *);
int __HrLoadAllImportsForDll(const char *);

int main(void)
{
	if (__HrLoadAllImportsForDll("delayed64_dll.dll") != 0)
		return 1;
	{
		int a = 0, d = 0;
		get_counts(&a, &d);
		if (a != 1 || d != 0)
			return 2;
	}
	if (add_numbers(2, 40) != 42)
		return 3;
	if (get_magic() != 12345)
		return 4;
	if (!__FUnloadDelayLoadedDLL2("delayed64_dll.dll"))
		return 5;
	if (add_numbers(1, 1) != 2)
		return 6;
	{
		int a = 0, d = 0;
		get_counts(&a, &d);
		if (a != 1 || d != 0)
			return 7;
	}
	if (__FUnloadDelayLoadedDLL2("no_such_delay_dll.dll"))
		return 8;
	printf("delayload64 unload ok\n");
	return 0;
}
