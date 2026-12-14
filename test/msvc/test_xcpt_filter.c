/* Built with the MS 6.0 toolchain. Exercises the CRT filters that turn hardware faults into signal() handler calls:
 * _XcptFilter, __CppXcptFilter and __pxcptinfoptrs. The records are fabricated, so no fault is raised. Returns 0 on
 * success. */
#include <windows.h>

#include <signal.h>
#include <string.h>

int __cdecl _XcptFilter(unsigned long ex, EXCEPTION_POINTERS *ptr);
int __cdecl __CppXcptFilter(unsigned long ex, EXCEPTION_POINTERS *ptr);
void **__cdecl __pxcptinfoptrs(void);

static int g_calls;
static int g_sig;
static int g_sub;
static void *g_info;

static void __cdecl segvHandler(int sig)
{
	g_calls++;
	g_sig = sig;
	g_info = *__pxcptinfoptrs();
}

static void __cdecl fpeHandler(int sig, int sub)
{
	g_calls++;
	g_sig = sig;
	g_sub = sub;
	g_info = *__pxcptinfoptrs();
}

int main(void)
{
	EXCEPTION_RECORD rec;
	EXCEPTION_POINTERS ep;
	int r;

	memset(&rec, 0, sizeof rec);
	memset(&ep, 0, sizeof ep);
	ep.ExceptionRecord = &rec;

	/* A SIGSEGV handler runs with the faulting pointer visible through __pxcptinfoptrs, and the filter continues
	 * execution. The handler slot resets to SIG_DFL, so the next fault is not dispatched. */
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
	r = _XcptFilter(rec.ExceptionCode, &ep);
	if (r != -1 || g_calls != 1 || g_sig != SIGSEGV || g_info != (void *)&ep)
		return 1;
	if (*__pxcptinfoptrs() != NULL)
		return 2;
	r = _XcptFilter(rec.ExceptionCode, &ep);
	if (r != 0 || g_calls != 1)
		return 3;

	/* Floating-point faults pass the _FPE_* subcode to the handler. */
	{
		static const struct {
			DWORD code;
			int sub;
		} fpe[] = {
			{EXCEPTION_FLT_DIVIDE_BY_ZERO, 0x83},
			{EXCEPTION_FLT_OVERFLOW, 0x84},
			{EXCEPTION_FLT_INVALID_OPERATION, 0x81},
		};
		size_t i;
		for (i = 0; i < sizeof fpe / sizeof fpe[0]; i++) {
			signal(SIGFPE, (void (__cdecl *)(int))fpeHandler);
			rec.ExceptionCode = fpe[i].code;
			r = _XcptFilter(rec.ExceptionCode, &ep);
			if (r != -1 || g_sig != SIGFPE || g_sub != fpe[i].sub || g_info != (void *)&ep)
				return 10 + (int)i;
		}
	}

	/* raise(SIGFPE) reports _FPE_EXPLICITGEN. */
	signal(SIGFPE, (void (__cdecl *)(int))fpeHandler);
	if (raise(SIGFPE) != 0 || g_sub != 0x8c)
		return 20;

	/* __CppXcptFilter runs only when its first argument is the C++ code;
	 * any other value continues the search without dispatching. With the
	 * C++ code it defers to _XcptFilter with that same code, which has no
	 * signal table entry, so it never dispatches either. _XcptFilter
	 * itself dispatches on its first argument, ignoring the record code
	 * (verified against genuine MSVC 6.0 and 7.1 binaries; Wine reads the
	 * record instead). With a non-C++ first argument __CppXcptFilter
	 * never dispatches, even when the record code matches. */
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	g_calls = 0;
	rec.ExceptionCode = 0xE06D7363UL;
	if (__CppXcptFilter(0xE06D7363UL, &ep) != 0 || g_calls != 0)
		return 30;
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	g_calls = 0;
	rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
	if (__CppXcptFilter(0xE06D7363UL, &ep) != 0 || g_calls != 0)
		return 31;
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	g_calls = 0;
	if (__CppXcptFilter(EXCEPTION_ACCESS_VIOLATION, &ep) != 0 || g_calls != 0)
		return 32;
	signal(SIGFPE, (void (__cdecl *)(int))fpeHandler);
	g_calls = 0;
	rec.ExceptionCode = EXCEPTION_FLT_DIVIDE_BY_ZERO;
	if (__CppXcptFilter(EXCEPTION_FLT_DIVIDE_BY_ZERO, &ep) != 0 || g_calls != 0)
		return 33;
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	g_calls = 0;
	rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
	if (_XcptFilter(0xE06D7363UL, &ep) != 0 || g_calls != 0)
		return 34;
	/* First argument wins over the record code in both directions. */
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	g_calls = 0;
	rec.ExceptionCode = 0xE06D7363UL;
	if (_XcptFilter(EXCEPTION_ACCESS_VIOLATION, &ep) != -1 || g_calls != 1)
		return 35;

	/* Codes without a handler mapping continue the search. */
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	g_calls = 0;
	rec.ExceptionCode = EXCEPTION_INT_DIVIDE_BY_ZERO;
	if (_XcptFilter(rec.ExceptionCode, &ep) != 0 || g_calls != 0)
		return 40;

	/* A missing record still dispatches on the first argument. */
	ep.ExceptionRecord = NULL;
	signal(SIGSEGV, (void (__cdecl *)(int))segvHandler);
	g_calls = 0;
	if (_XcptFilter(EXCEPTION_ACCESS_VIOLATION, &ep) != -1 || g_calls != 1)
		return 41;
	ep.ExceptionRecord = &rec;

	/* SIG_IGN resumes for every mapped signal: AV, illegal and FP faults
	 * all return -1 (verified against genuine MSVC 6.0 msvcrt.dll and
	 * Wine; see docs/unwinding.md). */
	signal(SIGFPE, SIG_IGN);
	rec.ExceptionCode = EXCEPTION_FLT_DIVIDE_BY_ZERO;
	if (_XcptFilter(rec.ExceptionCode, &ep) != -1)
		return 50;
	signal(SIGSEGV, SIG_IGN);
	rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
	if (_XcptFilter(rec.ExceptionCode, &ep) != -1)
		return 51;
	signal(SIGILL, SIG_IGN);
	rec.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION;
	if (_XcptFilter(EXCEPTION_ILLEGAL_INSTRUCTION, &ep) != -1)
		return 52;

	return 0;
}
