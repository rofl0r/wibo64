/* Built with the MS 6.0 toolchain and linked /DELAYLOAD:delayed_dll.dll.
 * The delay-load helper binds each import on first call. Missing DLL or
 * missing export raises the VC++ delay-load exception, catchable here.
 * Returns 0 on success. */
#include <windows.h>

#include <stdio.h>

int __stdcall add_numbers(int, int);
int __stdcall get_magic(void);
int __stdcall no_such_proc(void);

int main(void)
{
	int caught = 0;
	int r = 0;

	__try {
		r = add_numbers(2, 40);
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		caught = 1;
	}
	if (caught || r != 42)
		return 1;

	r = get_magic();
	if (r != 12345)
		return 2;

	caught = 0;
	__try {
		r = no_such_proc();
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		if (GetExceptionCode() != 0xC06D007F)
			return 3;
		caught = 1;
	}
	if (!caught)
		return 4;

	printf("delayload ok\n");
	return 0;
}
