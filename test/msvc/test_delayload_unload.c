/* Built with the MS 6.0 toolchain, linked /DELAYLOAD:delayed_dll.dll
 * /DELAY:UNLOAD. Snap-load binds every slot up front. Unload resets the
 * slots and frees the library (DllMain detach runs); the next call
 * rebinds (attach runs again). Returns 0 on success. */
#include <windows.h>

#include <stdio.h>

int __stdcall add_numbers(int, int);
int __stdcall get_magic(void);
void __stdcall get_counts(int *, int *);

int __stdcall __FUnloadDelayLoadedDLL(const char *);
int __stdcall __FUnloadDelayLoadedDLL2(const char *);
int __stdcall __HrLoadAllImportsForDll(const char *);

static int snapAndCheck(int expectAttach)
{
	int hr = __HrLoadAllImportsForDll("delayed_dll.dll");
	int a = 0, d = 0;
	if (hr != 0)
		return hr;
	get_counts(&a, &d);
	if (a != expectAttach || d != expectAttach - 1)
		return 100 + a * 10 + d;
	if (add_numbers(2, 40) != 42)
		return 3;
	if (get_magic() != 12345)
		return 4;
	return 0;
}

int main(void)
{
	int rc = snapAndCheck(1);
	if (rc != 0) {
		printf("snap1 rc=%d\n", rc);
		return 1;
	}
	if (!__FUnloadDelayLoadedDLL2("delayed_dll.dll"))
		return 2;
	/* After unload the next call must rebind cleanly. */
	/* add_numbers slot was reset to its INT value by unload, so this
	 * call goes through the delay helper again and rebinds. The fresh
	 * module copy has zeroed counters; snap-load below checks them
	 * through the reloaded copy. */
	if (add_numbers(1, 1) != 2)
		return 5;
	{
		int a = 0, d = 0;
		get_counts(&a, &d);
		if (a != 1 || d != 0) {
			printf("counts after rebind a=%d d=%d\n", a, d);
			return 6;
		}
	}
	/* Unload again, then snap-load rebinds. */
	if (!__FUnloadDelayLoadedDLL("delayed_dll.dll"))
		return 7;
	rc = snapAndCheck(1);
	if (rc != 0) {
		printf("snap2 rc=%d\n", rc);
		return 8;
	}
	/* Unknown name reports no unload. */
	if (__FUnloadDelayLoadedDLL("no_such_delay_dll.dll"))
		return 9;
	printf("delayload unload ok\n");
	return 0;
}
