#include "msvcrt.h"

#include "common.h"
#include "context.h"
#include "context64.h"
#include "cutil.h"
#include "files.h"
#include "heap.h"
#include "kernel32/errhandlingapi.h"
#include "kernel32/handleapi.h"
#include "kernel32/internal.h"
#include "kernel32/libloaderapi.h"
#include "kernel32/processthreadsapi.h"
#include "kernel32/synchapi.h"
#include "modules.h"
#include "strutil.h"

#include "msvcrt_trampolines.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <limits.h>
#include <locale.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>


extern char **environ;

// Guest code indexes _iob with the MS FILE size for its ABI (32 bytes on x86, 48 on x64).
#ifdef WIBO_GUEST64
#define MSVCRT_FILE_SIZE 48
#else
#define MSVCRT_FILE_SIZE 32
#endif
#define MSVCRT_IOB_COUNT 32
#define MSVCRT_ONEXIT_MAX 32
// MS setvbuf modes; these differ from glibc's values, so they are mapped
// explicitly.
#define MSVCRT_IOFBF 0x0000
#define MSVCRT_IOLBF 0x0040
#define MSVCRT_IONBF 0x0004

// The MS FILE layout is opaque to guests. Slots 0-2 are stdin/stdout/stderr;
// slots 3+ hold fopen results.
static unsigned char g_iob[MSVCRT_IOB_COUNT * MSVCRT_FILE_SIZE] __attribute__((aligned(16)));
static FILE *g_hostStreams[MSVCRT_IOB_COUNT];
static int g_commode;
static int g_fmode;
static GUEST_PTR g_initenv;
static MSVCRT_PVFV g_onexit[MSVCRT_ONEXIT_MAX];
static size_t g_onexitCount;

// On wibo32 the host errno is thread-local storage above 4 GB, so guests see a
// mirror cell instead. Like POSIX errno, the cell is per thread. Every msvcrt
// entry point copies a guest write into the host errno on entry, and copies the
// host errno back into the cell on exit. Errno changes made by non-msvcrt shims
// only reach the guest after the next msvcrt call.
#ifndef WIBO_GUEST64
static __thread int *t_errnoCell;
static __thread int t_errnoShadow;
// Used only if the per-thread cell cannot be allocated.
static int g_errnoFallback;

static int *errnoCell(void) {
	if (!t_errnoCell) {
		int *cell = wibo_heap_guestMalloc(sizeof *cell);
		if (!cell) {
			return &g_errnoFallback;
		}
		*cell = 0;
		t_errnoCell = cell;
	}
	return t_errnoCell;
}

static int errnoSyncIn(void) {
	int *cell = errnoCell();
	if (*cell != t_errnoShadow) {
		errno = *cell;
	}
	return 0;
}

static void errnoSyncOut(const int *unused) {
	(void)unused;
	int hostErrno = errno;
	int *cell = errnoCell();
	*cell = hostErrno;
	t_errnoShadow = hostErrno;
}

// Called by generated thunks before every guest-to-host shim runs (see errors.h). Refreshing the shadow here
// keeps the exit hook below from mistaking a stale shadow for a shim write.
void wibo_errnoGuestToHost(void) {
	int guestErrno = *errnoCell();
	errno = guestErrno;
	t_errnoShadow = guestErrno;
}

// Called by generated thunks after every guest-to-host shim returns (see errors.h). If the shim
// left errno at the value last synced, the guest's own write to the cell is kept.
void wibo_errnoHostToGuest(void) {
	int hostErrno = errno;
	if (hostErrno == t_errnoShadow) {
		return;
	}
	*errnoCell() = hostErrno;
	t_errnoShadow = hostErrno;
}

// Redefined for this file only so that every msvcrt entry point gets the sync.
#undef HOST_CONTEXT_GUARD
#define HOST_CONTEXT_GUARD() \
	int errnoSync_ __attribute__((cleanup(errnoSyncOut))) = errnoSyncIn()
#endif

// Guest-visible allocations come from the guest heap on wibo32 so that their
// addresses fit in 32 bits.
static void *guestAlloc(size_t size) {
#ifdef WIBO_GUEST64
	return calloc(1, size);
#else
	void *p = wibo_heap_guestMalloc(size);
	if (p) {
		memset(p, 0, size);
	}
	return p;
#endif
}

static void guestFree(void *ptr) {
#ifdef WIBO_GUEST64
	free(ptr);
#else
	wibo_heap_guestFree(ptr);
#endif
}

// Serializes _putenv's host environment change and the shared guest string
// slots. Per-thread slots need no lock.
static pthread_mutex_t g_guestStringMutex = PTHREAD_MUTEX_INITIALIZER;

static char *guestStringCopy(const char *s) {
	size_t n = strlen(s) + 1;
	char *copy = wibo_heap_guestMalloc(n);
	if (copy) {
		memcpy(copy, s, n);
	}
	return copy;
}

#ifndef WIBO_GUEST64
// A slot owns at most one guest copy. Refilling it frees the previous copy, so
// the pointer stays valid until the same slot is refilled. A NULL source leaves
// the slot untouched.
static void refillGuestSlot(char **slot, const char *s) {
	if (!s) {
		return;
	}
	char *copy = guestStringCopy(s);
	if (!copy) {
		return;
	}
	if (*slot) {
		guestFree(*slot);
	}
	*slot = copy;
}

// MS struct lconv: ten string pointers followed by eight chars, with pointers
// as wide as guest pointers.
typedef struct {
	GUEST_PTR strings[10];
	char chars[8];
} MsLconv;
#endif

static long streamIndex(void *stream) {
	uintptr_t base = (uintptr_t)g_iob;
	uintptr_t p = (uintptr_t)stream;
	if (p < base || p >= base + sizeof g_iob || (p - base) % MSVCRT_FILE_SIZE) {
		return -1;
	}
	return (long)((p - base) / MSVCRT_FILE_SIZE);
}

// Guest FILE fields at MS offsets. feof/ferror and fileno are macros in MS
// headers, so guest code reads _flag and _file directly from the slot.
#ifdef WIBO_GUEST64
#define MS_FILE_FLAG_OFF 24
#define MS_FILE_FD_OFF 28
#else
#define MS_FILE_FLAG_OFF 12
#define MS_FILE_FD_OFF 16
#endif
#define MS_IOEOF 0x0010
#define MS_IOERR 0x0020

static FILE *hostStream(void *stream);

static void syncStreamFlags(void *stream) {
	long idx = streamIndex(stream);
	if (idx < 0) {
		return;
	}
	FILE *f = hostStream(stream);
	if (!f) {
		return;
	}
	unsigned char *slot = g_iob + idx * MSVCRT_FILE_SIZE;
	int *flag = (int *)(void *)(slot + MS_FILE_FLAG_OFF);
	int *fd = (int *)(void *)(slot + MS_FILE_FD_OFF);
	*fd = fileno(f);
	if (feof(f)) {
		*flag |= MS_IOEOF;
	}
	if (ferror(f)) {
		*flag |= MS_IOERR;
	}
}

static FILE *hostStream(void *stream) {
	long idx = streamIndex(stream);
	switch (idx) {
	case -1:
		return NULL;
	case 0:
		return stdin;
	case 1:
		return stdout;
	case 2:
		return stderr;
	default:
		return g_hostStreams[idx];
	}
}

typedef struct {
	char *data;
	size_t len;
	size_t cap;
} OutBuf;

static void outAppend(OutBuf *o, const char *s, size_t n) {
	if (o->len + n + 1 > o->cap) {
		size_t cap = o->cap ? o->cap : 128;
		while (cap < o->len + n + 1) {
			cap *= 2;
		}
		o->data = xrealloc(o->data, cap);
		o->cap = cap;
	}
	memcpy(o->data + o->len, s, n);
	o->len += n;
	o->data[o->len] = '\0';
}

// Formats one conversion with a host printf spec; the caller supplies arguments
// matching the spec.
static void appendHost(OutBuf *o, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	char *tmp = xmalloc((size_t)n + 1);
	va_start(ap, fmt);
	vsnprintf(tmp, (size_t)n + 1, fmt, ap);
	va_end(ap);
	outAppend(o, tmp, (size_t)n);
	free(tmp);
}

// Variadic arguments occupy one slot per guest argument: 4 bytes for wibo32
// guests and 8 bytes for wibo64 guests. The host va_list holds one host-word
// slot per guest slot: gentramp widens each slot to 8 bytes on an x86_64 host
// and passes 4-byte slots on an i686 host. printf reads the host va_list that
// the thunk filled; vfprintf reads an MS va_list, a pointer to consecutive
// guest slots.
typedef struct {
	va_list *host;
	const GUEST_PTR *ms;
	// Set for swprintf: %s reads a wide string and %S a narrow one, the reverse of printf.
	int wideFmt;
} ArgSource;

static uint64_t nextArg(ArgSource *src) { return src->host ? va_arg(*src->host, uintptr_t) : *src->ms++; }

// An 8-byte argument (long long, double) takes two slots on wibo32, low word
// first.
static uint64_t nextArg64(ArgSource *src) {
#ifdef WIBO_GUEST64
	return nextArg(src);
#else
	uint64_t lo = nextArg(src);
	uint64_t hi = nextArg(src);
	return lo | hi << 32;
#endif
}

static void appendRepeat(OutBuf *o, char c, size_t count) {
	for (size_t i = 0; i < count; i++) {
		outAppend(o, &c, 1);
	}
}

static void appendPadded(OutBuf *o, const char *s, size_t n, int width, int left) {
	size_t pad = width > 0 && (size_t)width > n ? (size_t)width - n : 0;
	if (!left) {
		appendRepeat(o, ' ', pad);
	}
	outAppend(o, s, n);
	if (left) {
		appendRepeat(o, ' ', pad);
	}
}

static void pushFlag(char *flags, size_t *count, char c) {
	if (*count < 7 && !strchr(flags, c)) {
		flags[(*count)++] = c;
		flags[*count] = '\0';
	}
}

// size is the MS argument width in bytes; the value is truncated to it, then
// widened for the host.
static void emitInteger(OutBuf *o, const char *flags, int width, int prec, char conv, int size, uint64_t raw) {
	char spec[32];
	if (conv == 'd' || conv == 'i') {
		long long v;
		switch (size) {
		case 1:
			v = (signed char)raw;
			break;
		case 2:
			v = (short)raw;
			break;
		case 4:
			v = (int)raw;
			break;
		default:
			v = (long long)raw;
			break;
		}
		snprintf(spec, sizeof spec, "%%%s*.*ll%c", flags, conv);
		appendHost(o, spec, width, prec, v);
		return;
	}
	unsigned long long v;
	switch (size) {
	case 1:
		v = (unsigned char)raw;
		break;
	case 2:
		v = (unsigned short)raw;
		break;
	case 4:
		v = (unsigned int)raw;
		break;
	default:
		v = raw;
		break;
	}
	snprintf(spec, sizeof spec, "%%%s*.*ll%c", flags, conv);
	appendHost(o, spec, width, prec, v);
}

// MS promotes float to double in variadics, so the slot holds the double's bit
// pattern.
static void emitFloat(OutBuf *o, const char *flags, int width, int prec, char conv, uint64_t raw) {
	double d;
	memcpy(&d, &raw, sizeof d);
	char spec[32];
	snprintf(spec, sizeof spec, "%%%s*.*%c", flags, conv);
	appendHost(o, spec, width, prec, d);
}

static void emitChar(OutBuf *o, uint64_t raw, int width, int left) {
	char c = (char)(unsigned char)raw;
	appendPadded(o, &c, 1, width, left);
}

static void emitString(OutBuf *o, uint64_t raw, int wide, int width, int prec, int left) {
	const void *ptr = (const void *)(uintptr_t)raw;
	if (!ptr) {
		ptr = "(null)";
		wide = 0;
	}
	if (!wide) {
		const char *s = ptr;
		size_t n = strnlen(s, prec < 0 ? SIZE_MAX : (size_t)prec);
		appendPadded(o, s, n, width, left);
		return;
	}
	const uint16_t *w = ptr;
	size_t n = 0;
	while ((prec < 0 || (long)n < prec) && w[n]) {
		n++;
	}
	char *narrow = wstr_to_ascii(w, n);
	appendPadded(o, narrow, n, width, left);
	free(narrow);
}

static void emitPointer(OutBuf *o, uint64_t raw) {
	char buf[24];
	const int digits = (int)sizeof(GUEST_PTR) * 2;
	snprintf(buf, sizeof buf, "%0*llX", digits, (unsigned long long)raw);
	outAppend(o, buf, (size_t)digits);
}

static void storeCount(uint64_t ptr, int size, size_t count) {
	if (!ptr) {
		return;
	}
	void *p = (void *)(uintptr_t)ptr;
	switch (size) {
	case 1:
		*(signed char *)p = (signed char)count;
		break;
	case 2:
		*(short *)p = (short)count;
		break;
	case 4:
		*(int *)p = (int)count;
		break;
	default:
		*(long long *)p = (long long)count;
		break;
	}
}

static int parseDecimal(const char **p) {
	int v = 0;
	while (isdigit((unsigned char)**p)) {
		int d = **p - '0';
		if (v <= (INT_MAX - d) / 10) {
			v = v * 10 + d;
		}
		(*p)++;
	}
	return v;
}

// Implements MS printf conversions over guest argument slots. Wide-string input
// is narrowed to its low bytes.
static void formatMs(OutBuf *o, LPCSTR fmt, ArgSource *src) {
	const char *p = fmt;
	while (*p) {
		const char *run = strchr(p, '%');
		outAppend(o, p, run ? (size_t)(run - p) : strlen(p));
		if (!run) {
			break;
		}
		const char *spec = run;
		p = run + 1;
		if (*p == '%') {
			outAppend(o, "%", 1);
			p++;
			continue;
		}

		char flags[8] = {0};
		size_t flagCount = 0;
		while (*p && strchr("-+ #0", *p)) {
			pushFlag(flags, &flagCount, *p);
			p++;
		}
		int left = strchr(flags, '-') != NULL;

		int width = -1;
		if (*p == '*') {
			p++;
			width = (int)nextArg(src);
			if (width < 0) {
				width = width == INT_MIN ? INT_MAX : -width;
				pushFlag(flags, &flagCount, '-');
				left = 1;
			}
		} else if (isdigit((unsigned char)*p)) {
			width = parseDecimal(&p);
		}

		int prec = -1;
		if (*p == '.') {
			p++;
			if (*p == '*') {
				p++;
				prec = (int)nextArg(src);
			} else {
				prec = parseDecimal(&p);
			}
			if (prec < 0) {
				prec = -1;
			}
		}

		// size: 1 = hh, 2 = h, 4 = default/l/I32, 8 = ll/I64/z/j/t/I. A bare 'l'
		// marks wide characters and strings.
		int size = 4;
		int wide = 0;
		if (p[0] == 'h' && p[1] == 'h') {
			size = 1;
			p += 2;
		} else if (p[0] == 'h') {
			size = 2;
			p++;
		} else if (p[0] == 'l' && p[1] == 'l') {
			size = 8;
			p += 2;
		} else if (p[0] == 'l') {
			wide = 1;
			p++;
		} else if (p[0] == 'I' && p[1] == '6' && p[2] == '4') {
			size = 8;
			p += 3;
		} else if (p[0] == 'I' && p[1] == '3' && p[2] == '2') {
			p += 3;
		} else if (p[0] == 'I' || p[0] == 'j' || p[0] == 'z' || p[0] == 't') {
			size = 8;
			p++;
		} else if (p[0] == 'w' || p[0] == 'L') {
			p++;
		}

		char conv = *p;
		if (!conv) {
			// MS CRT drops an incomplete conversion at the end of the
			// format. LINK pools format strings so one format can end
			// in a bare '%': "%s Directory\n%" then NUL.
			break;
		}
		p++;
		switch (conv) {
		case 'd':
		case 'i':
		case 'u':
		case 'x':
		case 'X':
		case 'o':
			emitInteger(o, flags, width < 0 ? 0 : width, prec, conv, size, size == 8 ? nextArg64(src) : nextArg(src));
			break;
		case 'c':
		case 'C':
			emitChar(o, nextArg(src), width, left);
			break;
		case 's':
			emitString(o, nextArg(src), src->wideFmt ? size == 4 : wide, width, prec, left);
			break;
		case 'S':
			emitString(o, nextArg(src), src->wideFmt ? 0 : 1, width, prec, left);
			break;
		case 'p':
			emitPointer(o, nextArg(src));
			break;
		case 'n':
			storeCount(nextArg(src), size, o->len);
			break;
		case 'f':
		case 'F':
		case 'e':
		case 'E':
		case 'g':
		case 'G':
		case 'a':
		case 'A':
			emitFloat(o, flags, width < 0 ? 0 : width, prec, conv, nextArg64(src));
			break;
		default:
			outAppend(o, spec, (size_t)(p - spec));
			break;
		}
	}
}

static int printToStream(FILE *f, LPCSTR fmt, ArgSource *src) {
	OutBuf o = {0};
	formatMs(&o, fmt, src);
	int n = (int)o.len;
	if (o.len && fwrite(o.data, 1, o.len, f) != o.len) {
		n = -1;
	}
	free(o.data);
	return n;
}

// MS ctype bits. Only the C locale is implemented.
enum {
	kCtypeUpper = 0x0001,
	kCtypeLower = 0x0002,
	kCtypeDigit = 0x0004,
	kCtypeSpace = 0x0008,
	kCtypePunct = 0x0010,
	kCtypeControl = 0x0020,
	kCtypeBlank = 0x0040,
	kCtypeHex = 0x0080,
	kCtypeAlpha = 0x0100,
};

static GUEST_PTR g_pctype;
static unsigned short *g_pctypeTable;
static unsigned char g_mbctype[257];
static int g_mbCurMax = 1;
static int g_adjustFdiv;
// Low word of GetVersion() (see dll/kernel32/sysinfoapi.c): major in the low byte, minor in the high byte.
static unsigned int g_osver = 6 | (2 << 8);
// Zeroed stand-in for the MS type_info vtable. The import stub is a thunk, so only the address is ever stored
// (TypeDescriptor.pVFTable); nothing reads through it.
static uint32_t g_typeInfoVftable[4];
static int g_mbcp;
static int g_doserrno;

// _pctype points one element into a 257-entry table so that index -1 (EOF) is valid, as in the MS CRT.
static void initCtypeTable(void) {
	if (g_pctypeTable) {
		return;
	}
	unsigned short *table = guestAlloc(257 * sizeof(unsigned short));
	for (int c = 0; c < 256; c++) {
		unsigned short bits = 0;
		if (isupper(c)) {
			bits |= kCtypeUpper;
		}
		if (islower(c)) {
			bits |= kCtypeLower;
		}
		if (isdigit(c)) {
			bits |= kCtypeDigit;
		}
		if (isspace(c)) {
			bits |= kCtypeSpace;
		}
		if (ispunct(c)) {
			bits |= kCtypePunct;
		}
		if (iscntrl(c)) {
			bits |= kCtypeControl;
		}
		if (c == ' ' || c == '\t') {
			bits |= kCtypeBlank;
		}
		if (isxdigit(c)) {
			bits |= kCtypeHex;
		}
		if (isalpha(c)) {
			bits |= kCtypeAlpha;
		}
		table[c + 1] = bits;
	}
	g_pctypeTable = table + 1;
	g_pctype = toGuestPtr(g_pctypeTable);
}

static void *ehPrologAddress(void);

static void *msvcrtDataByName(const char *name) {
	if (strcmp(name, "_commode") == 0) {
		return &g_commode;
	}
	if (strcmp(name, "_fmode") == 0) {
		return &g_fmode;
	}
	if (strcmp(name, "__initenv") == 0) {
		return &g_initenv;
	}
	if (strcmp(name, "_iob") == 0) {
		return g_iob;
	}
	if (strcmp(name, "_pctype") == 0) {
		initCtypeTable();
		return &g_pctype;
	}
	if (strcmp(name, "_mbctype") == 0) {
		return g_mbctype;
	}
	if (strcmp(name, "__mb_cur_max") == 0) {
		return &g_mbCurMax;
	}
	if (strcmp(name, "_adjust_fdiv") == 0) {
		return &g_adjustFdiv;
	}
	if (strcmp(name, "_osver") == 0) {
		return &g_osver;
	}
	if (strcmp(name, "??_7type_info@@6B@") == 0) {
		return g_typeInfoVftable;
	}
	if (strcmp(name, "_EH_prolog") == 0) {
		return ehPrologAddress();
	}
	return NULL;
}

// VC6 __EH_prolog as a guest-code stub in an executable guest page. Contract (from CL /O1 output and
// Wine's _EH_prolog): EAX holds the handler stub. On return EBP is the entry stack pointer (the return
// slot), [EBP] holds the caller's saved EBP, the registration {prev, handler, trylevel} sits at
// EBP-12 with ESP = EBP-12, fs:[0] points at it, and only EAX is clobbered. The R-4 saved-esp slot is
// the caller's first push after the return. The return address is copied below the registration
// because the saved EBP overwrites its slot.
static void *ehPrologAddress(void) {
#if defined(WIBO_GUEST64)
	return NULL;
#else
	static void *cached;
	if (cached) {
		return cached;
	}
	static const unsigned char kCode[] = {
		0x55,			  // push ebp
		0x89, 0xE5,		  // mov ebp, esp
		0x83, 0xC5, 0x04,	  // add ebp, 4
		0xFF, 0x75, 0x00,	  // push dword ptr [ebp] (return address)
		0x50,			  // push eax (handler)
		0x8B, 0x45, 0xF8,	  // mov eax, [ebp-8] (return copy)
		0x89, 0x45, 0xF0,	  // mov [ebp-16], eax (return slot)
		0x8B, 0x45, 0xF4,	  // mov eax, [ebp-12] (handler)
		0x89, 0x45, 0xF8,	  // mov [ebp-8], eax
		0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, // mov eax, fs:[0]
		0x89, 0x45, 0xF4,	  // mov [ebp-12], eax (prev)
		0x8B, 0x45, 0xFC,	  // mov eax, [ebp-4] (saved ebp)
		0x89, 0x45, 0x00,	  // mov [ebp], eax
		0xC7, 0x45, 0xFC, 0xFF, 0xFF, 0xFF, 0xFF, // mov dword ptr [ebp-4], -1 (trylevel)
		0x8D, 0x45, 0xF4,	  // lea eax, [ebp-12]
		0x64, 0xA3, 0x00, 0x00, 0x00, 0x00, // mov fs:[0], eax
		0xFF, 0x75, 0xF0,	  // push dword ptr [ebp-16]
		0x33, 0xC0,		  // xor eax, eax
		0xC3};			  // ret
	size_t size = 0x1000;
	unsigned char *page = NULL;
	if (wibo_heap_virtualAlloc((void **)&page, &size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE,
							   MEM_PRIVATE) != VmStatus_Success || !page) {
		return NULL;
	}
	memcpy(page, kCode, sizeof kCode);
	cached = page;
	return cached;
#endif
}

static void *msvcrtResolveByName(const char *name) {
	if (strcmp(name, "??2@YAPAXI@Z") == 0)
		return msvcrtThunkByName("operator_new");
	if (strcmp(name, "??3@YAXPAX@Z") == 0)
		return msvcrtThunkByName("operator_delete");
	// type_info members. The thiscall thunks marshal ECX into the first SysV argument.
	if (strcmp(name, "?name@type_info@@QBEPBDXZ") == 0)
		return msvcrtThunkByName("typeInfoName");
	if (strcmp(name, "?raw_name@type_info@@QBEPBDXZ") == 0)
		return msvcrtThunkByName("typeInfoRawName");
	if (strcmp(name, "??8type_info@@QBEHABV0@@Z") == 0)
		return msvcrtThunkByName("typeInfoEqual");
	if (strcmp(name, "??9type_info@@QBEHABV0@@Z") == 0)
		return msvcrtThunkByName("typeInfoNotEqual");
	if (strcmp(name, "?before@type_info@@QBEHABV1@@Z") == 0)
		return msvcrtThunkByName("typeInfoBefore");
	if (strcmp(name, "__RTDynamicCast") == 0)
		return msvcrtThunkByName("__RTDynamicCast");
	if (strcmp(name, "___CxxLongjmpUnwind@4") == 0)
		return msvcrtThunkByName("__CxxLongjmpUnwind");
	void *data = msvcrtDataByName(name);
	return data ? data : msvcrtThunkByName(name);
}

static void runOnexitTable(void) {
	while (g_onexitCount) {
		MSVCRT_PVFV fn = g_onexit[--g_onexitCount];
		call_MSVCRT_PVFV(fn);
	}
	fflush(NULL);
}

void *CDECL msvcrt_malloc(SIZE_T size) {
	HOST_CONTEXT_GUARD();
	return guestAlloc(size + 4);
}

void *CDECL msvcrt_calloc(SIZE_T count, SIZE_T size) {
	HOST_CONTEXT_GUARD();
	if (size && count > (SIZE_T)-5 / size) {
		return NULL;
	}
	return guestAlloc(count * size + 4);
}

void CDECL msvcrt_free(void *ptr) {
	HOST_CONTEXT_GUARD();
	guestFree(ptr);
}

void *CDECL msvcrt_operator_new(ULONG size) {
	return msvcrt_malloc(size);
}

void CDECL msvcrt_operator_delete(void *ptr) {
	msvcrt_free(ptr);
}

void *CDECL msvcrt_memcpy(void *dest, const void *src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memcpy(dest, src, count);
}

void *CDECL msvcrt_memset(void *dest, int ch, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memset(dest, ch, count);
}

int CDECL msvcrt_memcmp(const void *buf1, const void *buf2, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memcmp(buf1, buf2, count);
}

static int memicmpImpl(const void *buf1, const void *buf2, SIZE_T count) {
	const unsigned char *a = buf1;
	const unsigned char *b = buf2;
	for (SIZE_T i = 0; i < count; i++) {
		int ca = tolower(a[i]);
		int cb = tolower(b[i]);
		if (ca != cb) {
			return ca - cb;
		}
	}
	return 0;
}

int CDECL msvcrt__memicmp(const void *buf1, const void *buf2, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memicmpImpl(buf1, buf2, count);
}

int CDECL msvcrt_memicmp(const void *buf1, const void *buf2, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memicmpImpl(buf1, buf2, count);
}

static int qsortAdapter(const void *a, const void *b, void *compare) {
	return call_MSVCRT_COMPARE_FN((MSVCRT_COMPARE_FN)compare, a, b);
}

void CDECL msvcrt_qsort(void *base, SIZE_T num, SIZE_T width, MSVCRT_COMPARE_FN compare) {
	HOST_CONTEXT_GUARD();
	qsort_r(base, num, width, qsortAdapter, (void *)compare);
}

SIZE_T CDECL msvcrt_strlen(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	return strlen(str);
}

int CDECL msvcrt_strcmp(LPCSTR a, LPCSTR b) {
	HOST_CONTEXT_GUARD();
	return strcmp(a, b);
}

int CDECL msvcrt_strncmp(LPCSTR a, LPCSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncmp(a, b, count);
}

// The MS CRT names for case-insensitive compares: the underscore forms and the
// deprecated aliases are separate exports with the same behaviour.
int CDECL msvcrt__stricmp(LPCSTR a, LPCSTR b) {
	HOST_CONTEXT_GUARD();
	return strcasecmp(a, b);
}

int CDECL msvcrt_stricmp(LPCSTR a, LPCSTR b) {
	HOST_CONTEXT_GUARD();
	return strcasecmp(a, b);
}

int CDECL msvcrt_strcmpi(LPCSTR a, LPCSTR b) {
	HOST_CONTEXT_GUARD();
	return strcasecmp(a, b);
}

int CDECL msvcrt__strcmpi(LPCSTR a, LPCSTR b) {
	HOST_CONTEXT_GUARD();
	return strcasecmp(a, b);
}

int CDECL msvcrt__strnicmp(LPCSTR a, LPCSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncasecmp(a, b, count);
}

int CDECL msvcrt_strnicmp(LPCSTR a, LPCSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncasecmp(a, b, count);
}

LPSTR CDECL msvcrt_strcpy(LPSTR dest, LPCSTR src) {
	HOST_CONTEXT_GUARD();
	return strcpy(dest, src);
}

LPSTR CDECL msvcrt_strncpy(LPSTR dest, LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncpy(dest, src, count);
}

LPSTR CDECL msvcrt_strcat(LPSTR dest, LPCSTR src) {
	HOST_CONTEXT_GUARD();
	return strcat(dest, src);
}

LPSTR CDECL msvcrt_strchr(LPCSTR str, int ch) {
	HOST_CONTEXT_GUARD();
	return strchr(str, ch);
}

LPSTR CDECL msvcrt_strrchr(LPCSTR str, int ch) {
	HOST_CONTEXT_GUARD();
	return strrchr(str, ch);
}

// The copy is owned by the guest and released with free(), so it comes from the
// same allocator as malloc().
static LPSTR duplicateGuestString(LPCSTR str) {
	if (!str) {
		errno = EINVAL;
		return NULL;
	}
	SIZE_T n = strlen(str) + 1;
	char *copy = guestAlloc(n);
	if (!copy) {
		errno = ENOMEM;
		return NULL;
	}
	memcpy(copy, str, n);
	return copy;
}

LPSTR CDECL msvcrt__strdup(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	return duplicateGuestString(str);
}

LPSTR CDECL msvcrt_strdup(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	return duplicateGuestString(str);
}

// In-place case conversion on the guest buffer. Returns the same pointer, as the MS CRT does.
LPSTR CDECL msvcrt__strlwr(LPSTR str) {
	HOST_CONTEXT_GUARD();
	if (!str) {
		return NULL;
	}
	for (LPSTR p = str; *p; p++) {
		*p = (char)tolower((unsigned char)*p);
	}
	return str;
}

LPSTR CDECL msvcrt__strupr(LPSTR str) {
	HOST_CONTEXT_GUARD();
	if (!str) {
		return NULL;
	}
	for (LPSTR p = str; *p; p++) {
		*p = (char)toupper((unsigned char)*p);
	}
	return str;
}

// The MS CRT long is 32 bits on both guest widths, so the host's 64-bit result is clamped to that range.
static LONG strtolClamped(const char *str, char **end, int base, bool *overflow) {
	long long value = strtoll(str, end, base);
	*overflow = value > INT32_MAX || value < INT32_MIN;
	if (value > INT32_MAX) {
		return INT32_MAX;
	}
	if (value < INT32_MIN) {
		return INT32_MIN;
	}
	return (LONG)value;
}

// atoi and atol do not set errno, so the host's ERANGE from strtoll is discarded here.
int CDECL msvcrt_atoi(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	int savedErrno = errno;
	bool overflow;
	LONG value = strtolClamped(str, NULL, 10, &overflow);
	errno = savedErrno;
	return value;
}

LONG CDECL msvcrt_atol(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	int savedErrno = errno;
	bool overflow;
	LONG value = strtolClamped(str, NULL, 10, &overflow);
	errno = savedErrno;
	return value;
}

LONG CDECL msvcrt_strtol(LPCSTR str, GUEST_PTR *end, int base) {
	HOST_CONTEXT_GUARD();
	char *localEnd = NULL;
	bool overflow;
	LONG value = strtolClamped(str, &localEnd, base, &overflow);
	if (overflow) {
		errno = ERANGE;
	}
	if (end) {
		*end = toGuestPtr(localEnd);
	}
	return value;
}

long long CDECL msvcrt__strtoi64(LPCSTR str, GUEST_PTR *end, int base) {
	HOST_CONTEXT_GUARD();
	char *localEnd = NULL;
	long long value = strtoll(str, &localEnd, base);
	if (end) {
		*end = toGuestPtr(localEnd);
	}
	return value;
}

unsigned long long CDECL msvcrt__strtoui64(LPCSTR str, GUEST_PTR *end, int base) {
	HOST_CONTEXT_GUARD();
	char *localEnd = NULL;
	unsigned long long value = strtoull(str, &localEnd, base);
	if (end) {
		*end = toGuestPtr(localEnd);
	}
	return value;
}

long long CDECL msvcrt__wcstoi64(const uint16_t *str, GUEST_PTR *end, int base) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	char *localEnd = NULL;
	long long value = strtoll(narrow, &localEnd, base);
	if (end) {
		*end = toGuestPtr(str + (narrow ? (size_t)(localEnd - narrow) : 0));
	}
	free(narrow);
	return value;
}

unsigned long long CDECL msvcrt__wcstoui64(const uint16_t *str, GUEST_PTR *end, int base) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	char *localEnd = NULL;
	unsigned long long value = strtoull(narrow, &localEnd, base);
	if (end) {
		*end = toGuestPtr(str + (narrow ? (size_t)(localEnd - narrow) : 0));
	}
	free(narrow);
	return value;
}

// Radix 10 writes a minus sign for negative values. Other radices use the bit pattern, as the MS CRT does.
static char *formatInteger(unsigned long long mag, bool negative, LPSTR buffer, int radix) {
	if (radix < 2 || radix > 36) {
		errno = EINVAL;
		return NULL;
	}
	char digits[66];
	int n = 0;
	do {
		int d = (int)(mag % radix);
		digits[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
		mag /= radix;
	} while (mag);
	char *out = buffer;
	if (negative) {
		*out++ = '-';
	}
	while (n) {
		*out++ = digits[--n];
	}
	*out = '\0';
	return buffer;
}

char *CDECL msvcrt__itoa(int value, LPSTR buffer, int radix) {
	HOST_CONTEXT_GUARD();
	if (value < 0 && radix == 10) {
		return formatInteger(-(long long)value, true, buffer, radix);
	}
	return formatInteger((unsigned int)value, false, buffer, radix);
}

// *_s variants: return 0 on success. NULL buffer, zero size, or a radix
// outside 2..36 returns EINVAL and sets errno. A buffer too small for the
// result returns ERANGE, sets errno, and leaves buffer[0] as NUL.
static int itoaSResult(char *tmp, LPSTR buffer, SIZE_T size) {
	size_t len = strlen(tmp);
	if (len + 1 > size) {
		if (buffer && size > 0) {
			buffer[0] = '\0';
		}
		errno = ERANGE;
		return ERANGE;
	}
	memcpy(buffer, tmp, len + 1);
	return 0;
}

static int checkItoaSArgs(LPSTR buffer, SIZE_T size, int radix) {
	if (!buffer || size == 0 || radix < 2 || radix > 36) {
		errno = EINVAL;
		return EINVAL;
	}
	return 0;
}

int CDECL msvcrt__itoa_s(int value, LPSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs(buffer, size, radix);
	if (rc) {
		return rc;
	}
	char tmp[34];
	msvcrt__itoa(value, tmp, radix);
	return itoaSResult(tmp, buffer, size);
}

int CDECL msvcrt__ltoa_s(LONG value, LPSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs(buffer, size, radix);
	if (rc) {
		return rc;
	}
	char tmp[34];
	msvcrt__ltoa(value, tmp, radix);
	return itoaSResult(tmp, buffer, size);
}

int CDECL msvcrt__i64toa_s(long long value, LPSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs(buffer, size, radix);
	if (rc) {
		return rc;
	}
	char tmp[66];
	msvcrt__i64toa(value, tmp, radix);
	return itoaSResult(tmp, buffer, size);
}

int CDECL msvcrt__ui64toa_s(unsigned long long value, LPSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs(buffer, size, radix);
	if (rc) {
		return rc;
	}
	char tmp[66];
	msvcrt__ui64toa(value, tmp, radix);
	return itoaSResult(tmp, buffer, size);
}

char *CDECL msvcrt__ltoa(LONG value, LPSTR buffer, int radix) {
	HOST_CONTEXT_GUARD();
	if (value < 0 && radix == 10) {
		return formatInteger(-(long long)value, true, buffer, radix);
	}
	return formatInteger((uint32_t)value, false, buffer, radix);
}

LPSTR CDECL msvcrt_strerror(int errnum) {
	HOST_CONTEXT_GUARD();
#ifdef WIBO_GUEST64
	return strerror(errnum);
#else
	static __thread char *t_text;
	refillGuestSlot(&t_text, strerror(errnum));
	return t_text;
#endif
}

LPSTR CDECL msvcrt__strerror(int errnum) {
	return msvcrt_strerror(errnum);
}

// MS wchar_t is 16-bit. Convert the narrow strerror text into a guest
// wide string in a thread-local guest slot, as the narrow path does.
PWSTR CDECL msvcrt__wcserror(int errnum) {
	HOST_CONTEXT_GUARD();
#ifdef WIBO_GUEST64
	static __thread PWSTR t_text;
#else
	static __thread PWSTR t_text;
#endif
	const char *narrow = strerror(errnum);
	size_t len = strlen(narrow) + 1;
	PWSTR out = t_text;
	if (!out) {
		out = guestAlloc(len * sizeof(uint16_t));
	} else {
		// Reuse the slot; guestAlloc growth is unnecessary for short texts
		// but keep it simple and correct by reallocating when too small.
		// Track capacity in a thread-local alongside.
		static __thread size_t t_cap;
		if (len * sizeof(uint16_t) > t_cap) {
			// Leak the old slot; error strings are short and calls rare.
			out = guestAlloc(len * sizeof(uint16_t));
			t_cap = len * sizeof(uint16_t);
		}
	}
	if (!out) {
		return NULL;
	}
	for (size_t i = 0; i < len; i++) {
		out[i] = (uint16_t)(unsigned char)narrow[i];
	}
	t_text = out;
#ifdef WIBO_GUEST64
	// Guest and host addresses match; t_text already holds the guest ptr
	// value in the low bits. Return the host pointer directly.
	return out;
#else
	return out;
#endif
}

PWSTR CDECL msvcrt___wcserror(int errnum) {
	return msvcrt__wcserror(errnum);
}

int CDECL msvcrt_tolower(int ch) {
	HOST_CONTEXT_GUARD();
	return tolower(ch);
}

// Matches GetCurrentProcessId, which also reports the host pid.
int CDECL msvcrt__getpid(void) {
	HOST_CONTEXT_GUARD();
	return (int)getpid();
}

// MS wchar_t is 16-bit, so the host wide-string routines (32-bit wchar_t)
// cannot be reused.
SIZE_T CDECL msvcrt_wcslen(LPCWSTR str) {
	HOST_CONTEXT_GUARD();
	SIZE_T n = 0;
	while (str[n]) {
		n++;
	}
	return n;
}

LPWSTR CDECL msvcrt_wcschr(LPCWSTR str, int ch) {
	HOST_CONTEXT_GUARD();
	for (;; str++) {
		if (*str == (WCHAR)ch) {
			return (LPWSTR)str;
		}
		if (!*str) {
			return NULL;
		}
	}
}

LPWSTR CDECL msvcrt_wcsstr(LPCWSTR str, LPCWSTR sub) {
	HOST_CONTEXT_GUARD();
	if (!*sub) {
		return (LPWSTR)str;
	}
	for (; *str; str++) {
		size_t i = 0;
		while (sub[i] && str[i] == sub[i]) {
			i++;
		}
		if (!sub[i]) {
			return (LPWSTR)(str);
		}
	}
	return NULL;
}

LPWSTR CDECL msvcrt_wcspbrk(LPCWSTR str, LPCWSTR set) {
	HOST_CONTEXT_GUARD();
	for (; *str; str++) {
		for (size_t i = 0; set[i]; i++) {
			if (*str == set[i]) {
				return (LPWSTR)str;
			}
		}
	}
	return NULL;
}

SIZE_T CDECL msvcrt_wcsspn(LPCWSTR str, LPCWSTR set) {
	HOST_CONTEXT_GUARD();
	size_t n = 0;
	while (str[n]) {
		size_t i = 0;
		while (set[i] && str[n] != set[i]) {
			i++;
		}
		if (!set[i]) {
			break;
		}
		n++;
	}
	return n;
}

SIZE_T CDECL msvcrt_wcscspn(LPCWSTR str, LPCWSTR set) {
	HOST_CONTEXT_GUARD();
	size_t n = 0;
	while (str[n]) {
		size_t i = 0;
		while (set[i] && str[n] != set[i]) {
			i++;
		}
		if (set[i]) {
			break;
		}
		n++;
	}
	return n;
}

LPWSTR CDECL msvcrt_wcstok(LPWSTR str, LPCWSTR delim) {
	HOST_CONTEXT_GUARD();
	static __thread LPWSTR next;
	if (!str) {
		str = next;
	}
	if (!str || !*str) {
		next = NULL;
		return NULL;
	}
	while (*str && msvcrt_wcschr(delim, *str)) {
		str++;
	}
	if (!*str) {
		next = NULL;
		return NULL;
	}
	LPWSTR start = str;
	while (*str && !msvcrt_wcschr(delim, *str)) {
		str++;
	}
	if (*str) {
		*str++ = 0;
		next = str;
	} else {
		next = NULL;
	}
	return start;
}

void *CDECL msvcrt_wmemcpy(void *dest, const void *src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memcpy(dest, src, count * sizeof(WCHAR));
}

void *CDECL msvcrt_wmemmove(void *dest, const void *src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memmove(dest, src, count * sizeof(WCHAR));
}

void *CDECL msvcrt_wmemchr(const void *buf, int ch, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	const WCHAR *w = (const WCHAR *)buf;
	for (SIZE_T i = 0; i < count; i++) {
		if (w[i] == (WCHAR)ch) {
			return (void *)(w + i);
		}
	}
	return NULL;
}

int CDECL msvcrt_wmemcmp(const void *a, const void *b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	const WCHAR *wa = (const WCHAR *)a;
	const WCHAR *wb = (const WCHAR *)b;
	for (SIZE_T i = 0; i < count; i++) {
		if (wa[i] != wb[i]) {
			return (int)wa[i] - (int)wb[i];
		}
	}
	return 0;
}

void *CDECL msvcrt_wmemset(void *dst, int ch, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	WCHAR *w = (WCHAR *)dst;
	for (SIZE_T i = 0; i < count; i++) {
		w[i] = (WCHAR)ch;
	}
	return dst;
}

double CDECL msvcrt_wcstod(LPCWSTR str, LPWSTR *end) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	char *narrowEnd = NULL;
	double v = strtod(narrow, &narrowEnd);
	if (end) {
		*end = (LPWSTR)(str + (narrowEnd - narrow));
	}
	free(narrow);
	return v;
}

int CDECL msvcrt_wcscmp(LPCWSTR a, LPCWSTR b) {
	HOST_CONTEXT_GUARD();
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return (int)*a - (int)*b;
}

int CDECL msvcrt_wcsncmp(LPCWSTR a, LPCWSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	for (SIZE_T i = 0; i < count; i++) {
		if (a[i] != b[i] || !a[i]) {
			return (int)a[i] - (int)b[i];
		}
	}
	return 0;
}

LPWSTR CDECL msvcrt_wcsrchr(LPCWSTR str, WCHAR ch) {
	HOST_CONTEXT_GUARD();
	LPCWSTR last = NULL;
	for (; *str; str++) {
		if (*str == ch) {
			last = str;
		}
	}
	if (ch == 0) {
		last = str;
	}
	return (LPWSTR)last;
}

static LPWSTR duplicateGuestWideString(LPCWSTR str) {
	if (!str) {
		errno = EINVAL;
		return NULL;
	}
	SIZE_T n = 0;
	while (str[n]) {
		n++;
	}
	n++;
	WCHAR *copy = guestAlloc(n * sizeof(WCHAR));
	if (!copy) {
		errno = ENOMEM;
		return NULL;
	}
	memcpy(copy, str, n * sizeof(WCHAR));
	return copy;
}

LPWSTR CDECL msvcrt__wcsdup(LPCWSTR str) {
	HOST_CONTEXT_GUARD();
	return duplicateGuestWideString(str);
}

LPWSTR CDECL msvcrt_wcsdup(LPCWSTR str) {
	HOST_CONTEXT_GUARD();
	return duplicateGuestWideString(str);
}

LPWSTR CDECL msvcrt__wcsupr(LPWSTR str) {
	HOST_CONTEXT_GUARD();
	if (!str) {
		errno = EINVAL;
		return NULL;
	}
	for (LPWSTR p = str; *p; p++) {
		*p = (WCHAR)towupper((wint_t)*p);
	}
	return str;
}

LPWSTR CDECL msvcrt__wcslwr(LPWSTR str) {
	HOST_CONTEXT_GUARD();
	if (!str) {
		errno = EINVAL;
		return NULL;
	}
	for (LPWSTR p = str; *p; p++) {
		*p = (WCHAR)towlower((wint_t)*p);
	}
	return str;
}

static int wideCaseCompare(LPCWSTR a, LPCWSTR b) {
	for (;; a++, b++) {
		WCHAR ca = (WCHAR)towlower(*a);
		WCHAR cb = (WCHAR)towlower(*b);
		if (ca != cb || !ca) {
			return (int)ca - (int)cb;
		}
	}
}

int CDECL msvcrt__wcsicmp(LPCWSTR a, LPCWSTR b) {
	HOST_CONTEXT_GUARD();
	return wideCaseCompare(a, b);
}

int CDECL msvcrt_wcsicmp(LPCWSTR a, LPCWSTR b) {
	HOST_CONTEXT_GUARD();
	return wideCaseCompare(a, b);
}

void *CDECL msvcrt___iob_func(void) {
	HOST_CONTEXT_GUARD();
	return g_iob;
}

void *CDECL msvcrt___p__iob(void) {
	HOST_CONTEXT_GUARD();
	return g_iob;
}

int *CDECL msvcrt___p__commode(void) {
	HOST_CONTEXT_GUARD();
	return &g_commode;
}

int *CDECL msvcrt___p__fmode(void) {
	HOST_CONTEXT_GUARD();
	return &g_fmode;
}

int CDECL_VARARG msvcrt_fprintf(void *stream, LPCSTR format, ...) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		return -1;
	}
	va_list ap;
	va_start(ap, format);
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = printToStream(f, format, &src);
	va_end(ap);
	return n;
}

int CDECL msvcrt_vfprintf(void *stream, LPCSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		return -1;
	}
	ArgSource src = {.host = NULL, .ms = ap};
	return printToStream(f, format, &src);
}

// UCRT entry points used by the MSVC inline stdio headers. MSVC 14.29 objects
// expand printf/fprintf to __stdio_common_vfprintf(options, stream, format,
// NULL locale, ap) and stdout to __acrt_iob_func(1). Options select legacy
// formatting quirks and the locale argument is C-locale only in wibo, so both
// are ignored. The stream is a wibo FILE slot; an out-of-range index yields NULL.
int CDECL msvcrt___stdio_common_vfprintf(unsigned long long options, void *stream, LPCSTR format, void *locale, void *ap) {
	HOST_CONTEXT_GUARD();
	(void)options;
	(void)locale;
	FILE *f = hostStream(stream);
	if (!f) {
		return -1;
	}
	ArgSource src = {.host = NULL, .ms = ap};
	return printToStream(f, format, &src);
}

void *CDECL msvcrt___acrt_iob_func(unsigned index) {
	HOST_CONTEXT_GUARD();
	if (index >= MSVCRT_IOB_COUNT) {
		return NULL;
	}
	return g_iob + index * MSVCRT_FILE_SIZE;
}

int CDECL_VARARG msvcrt_printf(LPCSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = printToStream(stdout, format, &src);
	va_end(ap);
	return n;
}

int CDECL msvcrt_vprintf(LPCSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	return printToStream(stdout, format, &src);
}

// Wide stream output formats like swprintf: the format is narrowed for parsing
// and string arguments stay wide. The narrowed result goes to the host stream.
static int wideFormatBounded(LPWSTR buf, size_t count, LPCWSTR format, ArgSource *src);

static int widePrintToStream(FILE *f, LPCWSTR format, ArgSource *src) {
	char *narrowFmt = wstr_to_ascii(format, SIZE_MAX);
	src->wideFmt = 1;
	int n = printToStream(f, narrowFmt, src);
	free(narrowFmt);
	return n;
}

int CDECL_VARARG msvcrt_wprintf(LPCWSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = widePrintToStream(stdout, format, &src);
	va_end(ap);
	return n;
}

int CDECL msvcrt_vwprintf(LPCWSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	return widePrintToStream(stdout, format, &src);
}

int CDECL_VARARG msvcrt_fwprintf(void *stream, LPCWSTR format, ...) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		return -1;
	}
	va_list ap;
	va_start(ap, format);
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = widePrintToStream(f, format, &src);
	va_end(ap);
	return n;
}

int CDECL msvcrt_vfwprintf(void *stream, LPCWSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		return -1;
	}
	ArgSource src = {.host = NULL, .ms = ap};
	return widePrintToStream(f, format, &src);
}

int CDECL msvcrt_vswprintf(LPWSTR buf, LPCWSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	return wideFormatBounded(buf, SIZE_MAX, format, &src);
}

// Formats into a NUL-terminated guest buffer. Returns the character count.
static int formatToGuest(char *dst, LPCSTR fmt, ArgSource *src) {
	OutBuf o = {0};
	formatMs(&o, fmt, src);
	int n = (int)o.len;
	memcpy(dst, o.data, o.len + 1);
	free(o.data);
	return n;
}

// MS _snprintf semantics: a result that fits is NUL-terminated; a truncated
// result writes exactly count bytes with no terminator and returns -1.
static int formatBounded(char *dst, SIZE_T count, LPCSTR fmt, ArgSource *src) {
	OutBuf o = {0};
	formatMs(&o, fmt, src);
	int ret;
	if (o.len < count) {
		memcpy(dst, o.data, o.len + 1);
		ret = (int)o.len;
	} else {
		if (count) {
			memcpy(dst, o.data, count);
		}
		ret = -1;
	}
	free(o.data);
	return ret;
}

int CDECL_VARARG msvcrt_sprintf(LPSTR buf, LPCSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = formatToGuest(buf, format, &src);
	va_end(ap);
	return n;
}

int CDECL msvcrt_vsprintf(LPSTR buf, LPCSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	return formatToGuest(buf, format, &src);
}

// The format is narrowed for parsing and the narrow result is widened into the
// guest buffer, so non-ASCII wide characters lose their high bytes. Follows
// formatBounded's _snwprintf semantics: a truncated result writes count
// characters with no terminator and returns -1.
static int wideFormatBounded(LPWSTR buf, size_t count, LPCWSTR format, ArgSource *src) {
	char *narrowFmt = wstr_to_ascii(format, SIZE_MAX);
	OutBuf o = {0};
	src->wideFmt = 1;
	formatMs(&o, narrowFmt, src);
	free(narrowFmt);
	int ret;
	size_t n;
	if (o.len < count) {
		n = o.len;
		ret = (int)o.len;
	} else {
		n = count;
		ret = -1;
	}
	for (size_t i = 0; i < n; i++) {
		buf[i] = (unsigned char)o.data[i];
	}
	if (o.len < count) {
		buf[o.len] = 0;
	}
	free(o.data);
	return ret;
}

static int swprintfHost(LPWSTR buf, LPCWSTR format, va_list *ap) {
	ArgSource src = {.host = ap, .ms = NULL};
	return wideFormatBounded(buf, SIZE_MAX, format, &src);
}

int CDECL msvcrt__vsnwprintf(LPWSTR buf, SIZE_T count, LPCWSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	return wideFormatBounded(buf, count, format, &src);
}

int CDECL_VARARG msvcrt_swprintf(LPWSTR buf, LPCWSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	int n = swprintfHost(buf, format, &ap);
	va_end(ap);
	return n;
}

int CDECL_VARARG msvcrt__swprintf(LPWSTR buf, LPCWSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	int n = swprintfHost(buf, format, &ap);
	va_end(ap);
	return n;
}

// scanf reads either a guest string (pos indexes it) or a host FILE. pos counts
// consumed characters, which is what %n stores.
typedef struct {
	const char *s;
	const WCHAR *ws;
	FILE *f;
	size_t pos;
	int wide;
} ScanIn;

static int scanPeek(ScanIn *in) {
	if (in->f) {
		int c = getc(in->f);
		if (c != EOF) {
			ungetc(c, in->f);
		}
		return c;
	}
	if (in->ws) {
		return in->ws[in->pos] ? in->ws[in->pos] & 0xFF : EOF;
	}
	return in->s[in->pos] ? (unsigned char)in->s[in->pos] : EOF;
}

static int scanGet(ScanIn *in) {
	int c = in->f ? getc(in->f) : scanPeek(in);
	if (c != EOF) {
		in->pos++;
	}
	return c;
}

static void scanSkipSpace(ScanIn *in) {
	int c;
	while ((c = scanPeek(in)) != EOF && isspace(c)) {
		scanGet(in);
	}
}

static bool scanDigitOk(int c, int base) {
	switch (base) {
	case 8:
		return c >= '0' && c <= '7';
	case 10:
		return isdigit(c);
	case 16:
		return isxdigit(c);
	default:
		return false;
	}
}

// Appends the next input character to buf if it is one of chars.
static bool scanTakeOneOf(ScanIn *in, char *buf, size_t *n, size_t limit, const char *chars) {
	int c = scanPeek(in);
	if (*n < limit && c != EOF && strchr(chars, c)) {
		buf[(*n)++] = (char)scanGet(in);
		return true;
	}
	return false;
}

static size_t scanTakeDecimal(ScanIn *in, char *buf, size_t *n, size_t limit) {
	size_t count = 0;
	int c;
	while (*n < limit && (c = scanPeek(in)) != EOF && isdigit(c)) {
		buf[(*n)++] = (char)scanGet(in);
		count++;
	}
	return count;
}

// Stores the low `bytes` of value; the guest is little-endian, so this is the value's natural width.
static void storeScanned(uint64_t target, uint64_t value, size_t bytes) {
	if (target) {
		memcpy((void *)(uintptr_t)target, &value, bytes);
	}
}

// MS scanf semantics: input failure before the first conversion returns EOF;
// a matching failure returns the count assigned so far.
static int scanCore(ScanIn *in, LPCSTR fmt, ArgSource *src) {
	int assigned = 0;
	int attempted = 0;
	for (const char *p = fmt; *p; p++) {
		if (isspace((unsigned char)*p)) {
			scanSkipSpace(in);
			continue;
		}
		if (*p != '%') {
			int c = scanPeek(in);
			if (c == EOF) {
				return attempted ? assigned : EOF;
			}
			if (c != (unsigned char)*p) {
				return assigned;
			}
			scanGet(in);
			continue;
		}
		p++;
		if (*p == '%') {
			int c = scanPeek(in);
			if (c == EOF) {
				return attempted ? assigned : EOF;
			}
			if (c != '%') {
				return assigned;
			}
			scanGet(in);
			continue;
		}
		bool suppress = *p == '*';
		if (suppress) {
			p++;
		}
		int width = 0;
		while (isdigit((unsigned char)*p)) {
			width = width * 10 + (*p++ - '0');
		}
		size_t bytes = 4;
		bool dbl = false;
		switch (*p) {
		case 'h':
			bytes = 2;
			p++;
			if (*p == 'h') {
				bytes = 1;
				p++;
			}
			break;
		case 'l':
			dbl = true;
			p++;
			if (*p == 'l') {
				bytes = 8;
				p++;
			}
			break;
		case 'L':
			dbl = true;
			bytes = 8;
			p++;
			break;
		case 'I':
			if (p[1] == '6' && p[2] == '4') {
				bytes = 8;
				dbl = true;
				p += 3;
			} else if (p[1] == '3' && p[2] == '2') {
				p += 3;
			}
			break;
		}
		char conv = *p;
		if (!conv) {
			return assigned;
		}
		bool wideStr = in->wide && conv != 'S';
		if (bytes == 2 && (conv == 's' || conv == 'c')) {
			wideStr = in->wide;
		}
		if (conv == 'n') {
			if (!suppress) {
				storeScanned(nextArg(src), in->pos, bytes);
			}
			continue;
		}
		attempted++;
		if (conv != 'c' && conv != '[') {
			scanSkipSpace(in);
		}
		int c = scanPeek(in);
		if (c == EOF) {
			return attempted == 1 ? EOF : assigned;
		}
		switch (conv) {
		case 'd':
		case 'i':
		case 'u':
		case 'x':
		case 'X':
		case 'o':
		case 'p': {
			int base = conv == 'i' ? 0 : conv == 'o' ? 8 : (conv == 'x' || conv == 'X' || conv == 'p') ? 16 : 10;
			if (conv == 'p') {
				bytes = sizeof(GUEST_PTR);
			}
			size_t limit = width > 0 && width < 63 ? (size_t)width : 63;
			char buf[64];
			size_t n = 0;
			bool any = false;
			if (c == '+' || c == '-') {
				scanTakeOneOf(in, buf, &n, limit, "+-");
				c = scanPeek(in);
			}
			if (c == '0') {
				buf[n++] = (char)scanGet(in);
				any = true;
				c = scanPeek(in);
				if ((base == 0 || base == 16) && (c == 'x' || c == 'X') && n < limit) {
					base = 16;
					buf[n++] = (char)scanGet(in);
					c = scanPeek(in);
				} else if (base == 0) {
					base = 8;
				}
			}
			if (base == 0) {
				base = 10;
			}
			while (n < limit && c != EOF && scanDigitOk(c, base)) {
				buf[n++] = (char)scanGet(in);
				any = true;
				c = scanPeek(in);
			}
			if (!any) {
				return assigned;
			}
			buf[n] = '\0';
			if (!suppress) {
				uint64_t target = nextArg(src);
				uint64_t value = (conv == 'd' || conv == 'i') ? (uint64_t)strtoll(buf, NULL, base)
														  : (uint64_t)strtoull(buf, NULL, base);
				storeScanned(target, value, bytes);
				assigned++;
			}
			break;
		}
		case 'c': {
			int w = width > 0 ? width : 1;
			uint64_t target = suppress ? 0 : nextArg(src);
			for (int i = 0; i < w; i++) {
				int ch = scanGet(in);
				if (ch == EOF) {
					break;
				}
				if (target) {
					if (wideStr) {
						((WCHAR *)(uintptr_t)target)[i] = (WCHAR)ch;
					} else {
						((char *)(uintptr_t)target)[i] = (char)ch;
					}
				}
			}
			if (!suppress) {
				assigned++;
			}
			break;
		}
		case 's': {
			uint64_t target = suppress ? 0 : nextArg(src);
			size_t limit = width > 0 ? (size_t)width : SIZE_MAX;
			size_t i = 0;
			int ch;
			while (i < limit && (ch = scanPeek(in)) != EOF && !isspace(ch)) {
				scanGet(in);
				if (target) {
					if (wideStr) {
						((WCHAR *)(uintptr_t)target)[i] = (WCHAR)ch;
					} else {
						((char *)(uintptr_t)target)[i] = (char)ch;
					}
				}
				i++;
			}
			if (target) {
				if (wideStr) {
					((WCHAR *)(uintptr_t)target)[i] = 0;
				} else {
					((char *)(uintptr_t)target)[i] = '\0';
				}
			}
			if (!suppress) {
				assigned++;
			}
			break;
		}
		case '[': {
			bool set[256] = {false};
			bool negate = false;
			p++;
			if (*p == '^') {
				negate = true;
				p++;
			}
			if (*p == ']') {
				set[(unsigned char)']'] = true;
				p++;
			}
			while (*p && *p != ']') {
				unsigned char lo = (unsigned char)*p++;
				if (p[0] == '-' && p[1] && p[1] != ']') {
					unsigned char hi = (unsigned char)p[1];
					for (int ch = lo; ch <= hi; ch++) {
						set[ch] = true;
					}
					p += 2;
				} else {
					set[lo] = true;
				}
			}
			if (!*p) {
				return assigned;
			}
			uint64_t target = suppress ? 0 : nextArg(src);
			size_t limit = width > 0 ? (size_t)width : SIZE_MAX;
			size_t i = 0;
			int ch;
			while (i < limit && (ch = scanPeek(in)) != EOF && set[ch] != negate) {
				scanGet(in);
				if (target) {
					if (wideStr) {
						((WCHAR *)(uintptr_t)target)[i] = (WCHAR)ch;
					} else {
						((char *)(uintptr_t)target)[i] = (char)ch;
					}
				}
				i++;
			}
			if (i == 0) {
				return assigned;
			}
			if (target) {
				if (wideStr) {
					((WCHAR *)(uintptr_t)target)[i] = 0;
				} else {
					((char *)(uintptr_t)target)[i] = '\0';
				}
			}
			if (!suppress) {
				assigned++;
			}
			break;
		}
		case 'e':
		case 'E':
		case 'f':
		case 'F':
		case 'g':
		case 'G':
		case 'a': {
			char buf[128];
			size_t n = 0;
			size_t limit = width > 0 && width < 127 ? (size_t)width : 127;
			scanTakeOneOf(in, buf, &n, limit, "+-");
			size_t digits = scanTakeDecimal(in, buf, &n, limit);
			if (scanTakeOneOf(in, buf, &n, limit, ".")) {
				digits += scanTakeDecimal(in, buf, &n, limit);
			}
			if (!digits) {
				return assigned;
			}
			if (scanTakeOneOf(in, buf, &n, limit, "eE")) {
				scanTakeOneOf(in, buf, &n, limit, "+-");
				scanTakeDecimal(in, buf, &n, limit);
			}
			buf[n] = '\0';
			if (!suppress) {
				uint64_t target = nextArg(src);
				if (target) {
					double d = strtod(buf, NULL);
					if (dbl) {
						memcpy((void *)(uintptr_t)target, &d, sizeof d);
					} else {
						float f = (float)d;
						memcpy((void *)(uintptr_t)target, &f, sizeof f);
					}
				}
				assigned++;
			}
			break;
		}
		default:
			return assigned;
		}
	}
	return assigned;
}

int CDECL_VARARG msvcrt_sscanf(LPCSTR str, LPCSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	ScanIn in = {.s = str, .f = NULL, .pos = 0};
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = scanCore(&in, format, &src);
	va_end(ap);
	return n;
}

int CDECL msvcrt_vsscanf(LPCSTR str, LPCSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ScanIn in = {.s = str, .f = NULL, .pos = 0};
	ArgSource src = {.host = NULL, .ms = ap};
	return scanCore(&in, format, &src);
}

int CDECL_VARARG msvcrt_swscanf(LPCWSTR str, LPCWSTR format, ...) {
	HOST_CONTEXT_GUARD();
	char *narrowFmt = wstr_to_ascii(format, SIZE_MAX);
	va_list ap;
	va_start(ap, format);
	ScanIn in = {.s = NULL, .ws = str, .f = NULL, .pos = 0, .wide = 1};
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = scanCore(&in, narrowFmt, &src);
	va_end(ap);
	free(narrowFmt);
	return n;
}

int CDECL msvcrt_vswscanf(LPCWSTR str, LPCWSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	char *narrowFmt = wstr_to_ascii(format, SIZE_MAX);
	ScanIn in = {.s = NULL, .ws = str, .f = NULL, .pos = 0, .wide = 1};
	ArgSource src = {.host = NULL, .ms = ap};
	int n = scanCore(&in, narrowFmt, &src);
	free(narrowFmt);
	return n;
}

int CDECL_VARARG msvcrt_fwscanf(void *stream, LPCWSTR format, ...) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		errno = EINVAL;
		return EOF;
	}
	char *narrowFmt = wstr_to_ascii(format, SIZE_MAX);
	va_list ap;
	va_start(ap, format);
	ScanIn in = {.s = NULL, .f = f, .pos = 0, .wide = 1};
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = scanCore(&in, narrowFmt, &src);
	va_end(ap);
	free(narrowFmt);
	return n;
}

int CDECL_VARARG msvcrt_wscanf(LPCWSTR format, ...) {
	HOST_CONTEXT_GUARD();
	char *narrowFmt = wstr_to_ascii(format, SIZE_MAX);
	va_list ap;
	va_start(ap, format);
	ScanIn in = {.s = NULL, .f = stdin, .pos = 0, .wide = 1};
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = scanCore(&in, narrowFmt, &src);
	va_end(ap);
	free(narrowFmt);
	return n;
}

int CDECL_VARARG msvcrt_scanf(LPCSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	ScanIn in = {.s = NULL, .f = stdin, .pos = 0};
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = scanCore(&in, format, &src);
	va_end(ap);
	return n;
}

int CDECL_VARARG msvcrt_fscanf(void *stream, LPCSTR format, ...) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		errno = EINVAL;
		return EOF;
	}
	va_list ap;
	va_start(ap, format);
	ScanIn in = {.s = NULL, .f = f, .pos = 0};
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = scanCore(&in, format, &src);
	va_end(ap);
	return n;
}

int CDECL_VARARG msvcrt__snprintf(LPSTR buf, SIZE_T count, LPCSTR format, ...) {
	HOST_CONTEXT_GUARD();
	va_list ap;
	va_start(ap, format);
	ArgSource src = {.host = &ap, .ms = NULL};
	int n = formatBounded(buf, count, format, &src);
	va_end(ap);
	return n;
}

int CDECL msvcrt__vsnprintf(LPSTR buf, SIZE_T count, LPCSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	return formatBounded(buf, count, format, &src);
}

// Maps an MS fopen mode to a host mode. Text/binary, encoding, and commit flags
// have no effect on Linux.
static int hostOpenMode(LPCSTR mode, char out[5]) {
	char base = mode[0];
	if (base != 'r' && base != 'w' && base != 'a') {
		return 0;
	}
	int plus = 0;
	int excl = 0;
	for (const char *p = mode + 1; *p && *p != ','; p++) {
		if (*p == '+') {
			plus = 1;
		} else if (*p == 'x') {
			excl = 1;
		}
	}
	char *w = out;
	*w++ = base;
	if (excl && base == 'w') {
		*w++ = 'x';
	}
	if (plus) {
		*w++ = '+';
	}
	*w = '\0';
	return 1;
}

void *CDECL msvcrt_fopen(LPCSTR filename, LPCSTR mode) {
	HOST_CONTEXT_GUARD();
	char hostMode[5];
	if (!filename || !mode || !hostOpenMode(mode, hostMode)) {
		errno = EINVAL;
		return NULL;
	}
	size_t idx = 3;
	while (idx < MSVCRT_IOB_COUNT && g_hostStreams[idx]) {
		idx++;
	}
	if (idx == MSVCRT_IOB_COUNT) {
		errno = EMFILE;
		return NULL;
	}
	char *path = files_pathFromWindows(filename);
	FILE *f = fopen(path, hostMode);
	free(path);
	if (!f) {
		return NULL;
	}
	g_hostStreams[idx] = f;
	return g_iob + idx * MSVCRT_FILE_SIZE;
}

// Share flags are not enforced; the host file is opened as plain fopen would.
void *CDECL msvcrt__fsopen(LPCSTR filename, LPCSTR mode, int shflag) {
	HOST_CONTEXT_GUARD();
	(void)shflag;
	return msvcrt_fopen(filename, mode);
}

// Reopens into the existing stream slot. The host closes the old FILE even when the
// reopen fails, so the slot is cleared in that case.
void *CDECL msvcrt_freopen(LPCSTR filename, LPCSTR mode, void *stream) {
	HOST_CONTEXT_GUARD();
	char hostMode[5];
	long idx = streamIndex(stream);
	FILE *f = hostStream(stream);
	if (!filename || !mode || !f || !hostOpenMode(mode, hostMode)) {
		errno = EINVAL;
		return NULL;
	}
	char *path = files_pathFromWindows(filename);
	FILE *reopened = freopen(path, hostMode, f);
	free(path);
	if (idx >= 3) {
		g_hostStreams[idx] = reopened;
	}
	return reopened ? stream : NULL;
}

// The standard streams are never closed; fclose only flushes them.
int CDECL msvcrt_fclose(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		errno = EINVAL;
		return EOF;
	}
	long idx = streamIndex(stream);
	if (idx < 3) {
		return fflush(f);
	}
	g_hostStreams[idx] = NULL;
	return fclose(f);
}

int CDECL msvcrt_fflush(void *stream) {
	HOST_CONTEXT_GUARD();
	if (!stream) {
		return fflush(NULL);
	}
	FILE *f = hostStream(stream);
	if (!f) {
		errno = EINVAL;
		return EOF;
	}
	return fflush(f);
}

SIZE_T CDECL msvcrt_fread(void *buf, SIZE_T size, SIZE_T count, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	size_t n = f ? fread(buf, size, count, f) : 0;
	if (f) syncStreamFlags(stream);
	return n;
}

LPSTR CDECL msvcrt_fgets(LPSTR buf, int n, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	char *rc = f ? fgets(buf, n, f) : NULL;
	if (f) syncStreamFlags(stream);
	return rc;
}

int CDECL msvcrt_fputs(LPCSTR str, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? fputs(str, f) : EOF;
}

// Wide character IO narrows through the host byte stream, widened per byte.
int CDECL msvcrt_fgetwc(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		return EOF;
	}
	int c = fgetc(f);
	syncStreamFlags(stream);
	return c == EOF ? EOF : (unsigned char)c;
}

int CDECL msvcrt_getwc(void *stream) { return msvcrt_fgetwc(stream); }

int CDECL msvcrt_getwchar(void) {
	HOST_CONTEXT_GUARD();
	int c = fgetc(stdin);
	return c == EOF ? EOF : (unsigned char)c;
}

int CDECL msvcrt_fputwc(int ch, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		return EOF;
	}
	return fputc(ch & 0xFF, f) == EOF ? EOF : (ch & 0xFFFF);
}

int CDECL msvcrt_putwc(int ch, void *stream) { return msvcrt_fputwc(ch, stream); }

int CDECL msvcrt_putwchar(int ch) {
	HOST_CONTEXT_GUARD();
	return fputc(ch & 0xFF, stdout) == EOF ? EOF : (ch & 0xFFFF);
}

int CDECL msvcrt_ungetwc(int ch, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		return EOF;
	}
	return ungetc(ch & 0xFF, f) == EOF ? EOF : (ch & 0xFFFF);
}

LPWSTR CDECL msvcrt_fgetws(LPWSTR buf, int n, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f || !buf || n <= 0) {
		return NULL;
	}
	int i = 0;
	while (i < n - 1) {
		int c = fgetc(f);
		if (c == EOF) {
			break;
		}
		buf[i++] = (uint16_t)(unsigned char)c;
		if (c == '\n') {
			break;
		}
	}
	if (i == 0) {
		return NULL;
	}
	buf[i] = 0;
	return buf;
}

int CDECL msvcrt_fputws(LPCWSTR buf, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f || !buf) {
		return EOF;
	}
	for (size_t i = 0; buf[i]; i++) {
		if (fputc(buf[i] & 0xFF, f) == EOF) {
			return EOF;
		}
	}
	return 0;
}

int CDECL msvcrt_putws(LPCWSTR buf) {
	HOST_CONTEXT_GUARD();
	if (!buf) {
		return EOF;
	}
	for (size_t i = 0; buf[i]; i++) {
		if (fputc(buf[i] & 0xFF, stdout) == EOF) {
			return EOF;
		}
	}
	return fputc('\n', stdout) == EOF ? EOF : 0;
}

int CDECL msvcrt_fgetc(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	int c = f ? fgetc(f) : EOF;
	if (f) syncStreamFlags(stream);
	return c;
}

int CDECL msvcrt_getc(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	int c = f ? fgetc(f) : EOF;
	if (f) syncStreamFlags(stream);
	return c;
}

int CDECL msvcrt_ungetc(int ch, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? ungetc(ch, f) : EOF;
}

// The MS offset and origin are 32-bit; the high bits of the 64-bit slot are not
// meaningful.
int CDECL msvcrt_fseek(void *stream, LONG offset, int origin) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	int rc = f ? fseek(f, (long)offset, origin) : -1;
	if (f) syncStreamFlags(stream);
	return rc;
}

LONG CDECL msvcrt_ftell(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? (LONG)ftell(f) : -1;
}

void CDECL msvcrt_rewind(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (f) {
		rewind(f);
		syncStreamFlags(stream);
	}
}

int CDECL msvcrt_feof(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? feof(f) : 0;
}

int CDECL msvcrt_ferror(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? ferror(f) : 0;
}

void CDECL msvcrt_clearerr(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (f) {
		clearerr(f);
		// clearerr drops EOF/ERR from the guest flag word as well.
		long idx = streamIndex(stream);
		if (idx >= 0) {
			int *flag = (int *)(void *)(g_iob + idx * MSVCRT_FILE_SIZE + MS_FILE_FLAG_OFF);
			*flag &= ~(MS_IOEOF | MS_IOERR);
		}
	}
}

int CDECL msvcrt_fputc(int ch, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? fputc(ch, f) : EOF;
}

SIZE_T CDECL msvcrt_fwrite(const void *buf, SIZE_T size, SIZE_T count, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? fwrite(buf, size, count, f) : 0;
}

int CDECL msvcrt_getchar(void) {
	HOST_CONTEXT_GUARD();
	return fgetc(stdin);
}

int CDECL msvcrt_putchar(int ch) {
	HOST_CONTEXT_GUARD();
	return fputc(ch, stdout);
}

int CDECL msvcrt_putc(int ch, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? fputc(ch, f) : EOF;
}

// MS getc/putc macros keep _cnt negative, so every character goes through these.
int CDECL msvcrt__filbuf(void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	int c = f ? fgetc(f) : EOF;
	if (f) syncStreamFlags(stream);
	return c;
}

int CDECL msvcrt__flsbuf(int ch, void *stream) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	return f ? fputc(ch, f) : EOF;
}

int CDECL msvcrt_remove(LPCSTR path) {
	HOST_CONTEXT_GUARD();
	char *host = files_pathFromWindows(path);
	int ret = remove(host);
	free(host);
	return ret;
}

// POSIX rename replaces an existing target; MS rename fails with EEXIST.
int CDECL msvcrt_rename(LPCSTR oldName, LPCSTR newName) {
	HOST_CONTEXT_GUARD();
	char *from = files_pathFromWindows(oldName);
	char *to = files_pathFromWindows(newName);
	int ret;
	if (access(to, F_OK) == 0) {
		errno = EEXIST;
		ret = -1;
	} else {
		ret = rename(from, to);
	}
	free(from);
	free(to);
	return ret;
}

// Returns the number of streams closed, or EOF if any close failed.
int CDECL msvcrt__fcloseall(void) {
	HOST_CONTEXT_GUARD();
	int count = 0;
	int ret = 0;
	for (size_t idx = 3; idx < MSVCRT_IOB_COUNT; idx++) {
		if (g_hostStreams[idx]) {
			if (fclose(g_hostStreams[idx]) == 0) {
				count++;
			} else {
				ret = EOF;
			}
			g_hostStreams[idx] = NULL;
		}
	}
	fflush(NULL);
	return ret == EOF ? EOF : count;
}

// Returns the number of open streams, including the three standard ones.
int CDECL msvcrt__flushall(void) {
	HOST_CONTEXT_GUARD();
	int count = 3;
	for (size_t idx = 3; idx < MSVCRT_IOB_COUNT; idx++) {
		if (g_hostStreams[idx]) {
			count++;
		}
	}
	fflush(NULL);
	return count;
}

int CDECL msvcrt_puts(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	return puts(str);
}

// exit runs the _onexit table, flushes host stdio, and exits without the MS
// atexit cleanup.
void CDECL msvcrt_exit(int code) {
	HOST_CONTEXT_GUARD();
	runOnexitTable();
	kernel32_exitInternal((DWORD)code);
}

void CDECL msvcrt__cexit(void) {
	HOST_CONTEXT_GUARD();
	fflush(NULL);
}

void CDECL msvcrt__amsg_exit(int code) {
	HOST_CONTEXT_GUARD();
	fprintf(stderr, "runtime error R%d\n", code);
	fflush(NULL);
	kernel32_exitInternal(255);
}

// MS CRT signal numbers differ from the host's, so the host numbering is never
// used.
static const int kMsSignals[] = {2, 4, 8, 11, 15, 21, 22};
#define MSVCRT_SIGNAL_COUNT (sizeof(kMsSignals) / sizeof(kMsSignals[0]))
#define MSVCRT_SIG_ABRT 22
#define MSVCRT_SIG_DFL ((MSVCRT_SIGHANDLER)NULL)
#define MSVCRT_SIG_IGN ((MSVCRT_SIGHANDLER)1)
#define MSVCRT_SIG_ILL 4
#define MSVCRT_SIG_FPE 8
#define MSVCRT_SIG_SEGV 11
// _FPE_* subcodes from the MS FLOAT.H, passed to SIGFPE handlers.
#define MSVCRT_FPE_INVALID 0x81
#define MSVCRT_FPE_DENORMAL 0x82
#define MSVCRT_FPE_ZERODIVIDE 0x83
#define MSVCRT_FPE_OVERFLOW 0x84
#define MSVCRT_FPE_UNDERFLOW 0x85
#define MSVCRT_FPE_INEXACT 0x86
#define MSVCRT_FPE_STACKOVERFLOW 0x8a
#define MSVCRT_FPE_EXPLICITGEN 0x8c

static MSVCRT_SIGHANDLER g_sigHandlers[MSVCRT_SIGNAL_COUNT];

static int sigSlot(int sig) {
	for (size_t i = 0; i < MSVCRT_SIGNAL_COUNT; i++) {
		if (kMsSignals[i] == sig) {
			return (int)i;
		}
	}
	return -1;
}

// The default action (and the post-handler behaviour of abort) terminates with
// status 3, like the MS CRT.
_Noreturn static void terminateDefault(void) {
	fflush(NULL);
	kernel32_exitInternal(3);
}

// Handlers are reset to SIG_DFL before being invoked, as the MS CRT does, so a
// handler that re-raises terminates. SIGFPE handlers also receive the _FPE_*
// subcode.
static void invokeHandler(int slot, int sig, int subcode) {
	MSVCRT_SIGHANDLER handler = g_sigHandlers[slot];
	g_sigHandlers[slot] = MSVCRT_SIG_DFL;
	if (sig == MSVCRT_SIG_FPE) {
		call_MSVCRT_FPE_HANDLER((MSVCRT_FPE_HANDLER)(void *)handler, sig, subcode);
	} else {
		call_MSVCRT_SIGHANDLER(handler, sig);
	}
}

void CDECL msvcrt_abort(void) {
	HOST_CONTEXT_GUARD();
	int slot = sigSlot(MSVCRT_SIG_ABRT);
	MSVCRT_SIGHANDLER handler = g_sigHandlers[slot];
	if (handler != MSVCRT_SIG_DFL && handler != MSVCRT_SIG_IGN) {
		invokeHandler(slot, MSVCRT_SIG_ABRT, 0);
	}
	terminateDefault();
}

int CDECL msvcrt_raise(int sig) {
	HOST_CONTEXT_GUARD();
	int slot = sigSlot(sig);
	if (slot < 0) {
		errno = EINVAL;
		return -1;
	}
	MSVCRT_SIGHANDLER handler = g_sigHandlers[slot];
	if (handler == MSVCRT_SIG_IGN) {
		return 0;
	}
	if (handler == MSVCRT_SIG_DFL) {
		terminateDefault();
	}
	invokeHandler(slot, sig, sig == MSVCRT_SIG_FPE ? MSVCRT_FPE_EXPLICITGEN : 0);
	return 0;
}

void *CDECL msvcrt__onexit(MSVCRT_PVFV fn) {
	HOST_CONTEXT_GUARD();
	if (g_onexitCount >= MSVCRT_ONEXIT_MAX) {
		return NULL;
	}
	g_onexit[g_onexitCount++] = fn;
	return (void *)fn;
}

void *CDECL msvcrt___dllonexit(MSVCRT_PVFV fn, void *pbegin, void *pend) {
	HOST_CONTEXT_GUARD();
	(void)pbegin;
	(void)pend;
	return msvcrt__onexit(fn);
}

int CDECL msvcrt_atexit(MSVCRT_PVFV fn) {
	HOST_CONTEXT_GUARD();
	if (g_onexitCount >= MSVCRT_ONEXIT_MAX) {
		return -1;
	}
	g_onexit[g_onexitCount++] = fn;
	return 0;
}

#ifndef WIBO_GUEST64
// One node per variable name seen by getenv. The value copy is replaced only
// when the host value changes, so an unchanged variable keeps its pointer.
typedef struct GuestEnvNode {
	struct GuestEnvNode *next;
	char *name;
	char *value;
} GuestEnvNode;

static GuestEnvNode *g_guestEnv;

// Caller holds g_guestStringMutex.
static char *guestEnvValue(const char *name) {
	const char *host = getenv(name);
	if (!host) {
		return NULL;
	}
	for (GuestEnvNode *n = g_guestEnv; n; n = n->next) {
		if (strcmp(n->name, name) == 0) {
			if (strcmp(n->value, host) != 0) {
				refillGuestSlot(&n->value, host);
			}
			return n->value;
		}
	}
	GuestEnvNode *node = calloc(1, sizeof *node);
	if (!node) {
		return NULL;
	}
	size_t nameLen = strlen(name) + 1;
	node->name = malloc(nameLen);
	node->value = guestStringCopy(host);
	if (!node->name || !node->value) {
		free(node->name);
		if (node->value) {
			guestFree(node->value);
		}
		free(node);
		return NULL;
	}
	memcpy(node->name, name, nameLen);
	node->next = g_guestEnv;
	g_guestEnv = node;
	return node->value;
}
#endif

LPSTR CDECL msvcrt_getenv(LPCSTR name) {
	HOST_CONTEXT_GUARD();
#ifdef WIBO_GUEST64
	return getenv(name);
#else
	pthread_mutex_lock(&g_guestStringMutex);
	char *value = guestEnvValue(name);
	pthread_mutex_unlock(&g_guestStringMutex);
	return value;
#endif
}

// Like the MS CRT, an empty value removes the variable. The host environment is
// the only store, so getenv and kernel32 environment calls see the change.
static int putenvImpl(const char *envstring) {
	const char *eq = envstring ? strchr(envstring, '=') : NULL;
	if (!eq || eq == envstring) {
		errno = EINVAL;
		return -1;
	}
	size_t nameLen = (size_t)(eq - envstring);
	char *name = malloc(nameLen + 1);
	if (!name) {
		errno = ENOMEM;
		return -1;
	}
	memcpy(name, envstring, nameLen);
	name[nameLen] = '\0';
	pthread_mutex_lock(&g_guestStringMutex);
	int rc = eq[1] ? setenv(name, eq + 1, 1) : unsetenv(name);
	pthread_mutex_unlock(&g_guestStringMutex);
	free(name);
	return rc == 0 ? 0 : -1;
}

int CDECL msvcrt__putenv(LPCSTR envstring) {
	HOST_CONTEXT_GUARD();
	return putenvImpl(envstring);
}

int CDECL msvcrt__wputenv(LPCWSTR envstring) {
	HOST_CONTEXT_GUARD();
	if (!envstring) {
		errno = EINVAL;
		return -1;
	}
	char *narrow = wideStringToString(envstring, -1);
	int rc = putenvImpl(narrow);
	free(narrow);
	return rc;
}

// Unlike _putenv, the name and value are separate arguments, so an empty value
// deletes the variable instead of being parsed out of "NAME=".
int CDECL msvcrt__putenv_s(LPCSTR name, LPCSTR value) {
	HOST_CONTEXT_GUARD();
	if (!name || !value || name[0] == '\0' || strchr(name, '=')) {
		errno = EINVAL;
		return EINVAL;
	}
	pthread_mutex_lock(&g_guestStringMutex);
	int rc = value[0] ? setenv(name, value, 1) : unsetenv(name);
	int err = rc == 0 ? 0 : errno;
	pthread_mutex_unlock(&g_guestStringMutex);
	if (err != 0) {
		errno = err;
	}
	return err;
}

// Returns the required size through retLen even when the buffer is too small,
// so callers can query first with a NULL buffer and len 0.
int CDECL msvcrt_getenv_s(SIZE_T *retLen, LPSTR buffer, SIZE_T len, LPCSTR name) {
	HOST_CONTEXT_GUARD();
	if (!retLen || !name || (buffer && len == 0) || (!buffer && len != 0)) {
		errno = EINVAL;
		return EINVAL;
	}
	*retLen = 0;
	if (buffer) {
		buffer[0] = '\0';
	}
	int rc = 0;
	pthread_mutex_lock(&g_guestStringMutex);
	const char *value = getenv(name);
	if (value) {
		SIZE_T need = strlen(value) + 1;
		*retLen = need;
		if (len >= need) {
			memcpy(buffer, value, need);
		} else if (len != 0) {
			rc = ERANGE;
		}
	}
	pthread_mutex_unlock(&g_guestStringMutex);
	if (rc != 0) {
		errno = rc;
	}
	return rc;
}

// Guest-visible _wgetenv results, one per name. A copy is replaced only when
// the converted host value changes; the previous copy is freed then, so a
// pointer from before a change is no longer valid.
typedef struct GuestWEnvNode {
	struct GuestWEnvNode *next;
	char *name;
	WCHAR *value;
} GuestWEnvNode;

static GuestWEnvNode *g_guestWEnv;

// Caller holds g_guestStringMutex.
static WCHAR *guestWEnvValue(const char *name) {
	const char *host = getenv(name);
	if (!host) {
		return NULL;
	}
	uint16_t *wide = stringToWideString(host, SIZE_MAX);
	size_t units = wstrlen(wide) + 1;
	GuestWEnvNode *node = NULL;
	for (GuestWEnvNode *n = g_guestWEnv; n; n = n->next) {
		if (strcmp(n->name, name) == 0) {
			node = n;
			break;
		}
	}
	if (!node) {
		node = calloc(1, sizeof *node);
		if (node) {
			size_t nameLen = strlen(name) + 1;
			node->name = malloc(nameLen);
			if (node->name) {
				memcpy(node->name, name, nameLen);
				node->next = g_guestWEnv;
				g_guestWEnv = node;
			} else {
				free(node);
				node = NULL;
			}
		}
	}
	if (node && (!node->value || wstrlen(node->value) + 1 != units ||
				 memcmp(node->value, wide, units * sizeof(uint16_t)) != 0)) {
		WCHAR *copy = guestAlloc(units * sizeof(WCHAR));
		if (copy) {
			memcpy(copy, wide, units * sizeof(uint16_t));
			if (node->value) {
				guestFree(node->value);
			}
			node->value = copy;
		}
	}
	free(wide);
	return node ? node->value : NULL;
}

LPWSTR CDECL msvcrt__wgetenv(LPCWSTR name) {
	HOST_CONTEXT_GUARD();
	if (!name) {
		errno = EINVAL;
		return NULL;
	}
	char *narrowName = wideStringToString(name, -1);
	pthread_mutex_lock(&g_guestStringMutex);
	WCHAR *value = guestWEnvValue(narrowName);
	pthread_mutex_unlock(&g_guestStringMutex);
	free(narrowName);
	return value;
}

// Sizes and the buffer are in UTF-16 units. The value is converted the same
// way as the other wide strings in this file: one byte per unit.
int CDECL msvcrt__wgetenv_s(SIZE_T *retLen, LPWSTR buffer, SIZE_T len, LPCWSTR name) {
	HOST_CONTEXT_GUARD();
	if (!retLen || !name || (buffer && len == 0) || (!buffer && len != 0)) {
		errno = EINVAL;
		return EINVAL;
	}
	*retLen = 0;
	if (buffer) {
		buffer[0] = 0;
	}
	char *narrowName = wideStringToString(name, -1);
	int rc = 0;
	pthread_mutex_lock(&g_guestStringMutex);
	const char *value = getenv(narrowName);
	if (value) {
		uint16_t *wide = stringToWideString(value, SIZE_MAX);
		SIZE_T need = strlen(value) + 1;
		*retLen = need;
		if (len >= need) {
			memcpy(buffer, wide, need * sizeof(uint16_t));
		} else if (len != 0) {
			rc = ERANGE;
		}
		free(wide);
	}
	pthread_mutex_unlock(&g_guestStringMutex);
	free(narrowName);
	if (rc != 0) {
		errno = rc;
	}
	return rc;
}

// Like _putenv_s, an empty value deletes the variable. Names and values are
// converted one byte per unit, as in _wgetenv_s.
int CDECL msvcrt__wputenv_s(LPCWSTR name, LPCWSTR value) {
	HOST_CONTEXT_GUARD();
	if (!name || !value) {
		errno = EINVAL;
		return EINVAL;
	}
	char *narrowName = wideStringToString(name, -1);
	char *narrowValue = wideStringToString(value, -1);
	int err = 0;
	if (narrowName[0] == '\0' || strchr(narrowName, '=')) {
		err = EINVAL;
	} else {
		pthread_mutex_lock(&g_guestStringMutex);
		int rc = narrowValue[0] ? setenv(narrowName, narrowValue, 1) : unsetenv(narrowName);
		if (rc != 0) {
			err = errno;
		}
		pthread_mutex_unlock(&g_guestStringMutex);
	}
	free(narrowName);
	free(narrowValue);
	if (err != 0) {
		errno = err;
	}
	return err;
}

int CDECL msvcrt_setvbuf(void *stream, LPSTR buf, int mode, SIZE_T size) {
	HOST_CONTEXT_GUARD();
	FILE *f = hostStream(stream);
	if (!f) {
		errno = EINVAL;
		return -1;
	}
	int hostMode;
	switch (mode) {
	case MSVCRT_IOFBF:
		hostMode = _IOFBF;
		break;
	case MSVCRT_IOLBF:
		hostMode = _IOLBF;
		break;
	case MSVCRT_IONBF:
		hostMode = _IONBF;
		break;
	default:
		errno = EINVAL;
		return -1;
	}
	return setvbuf(f, buf, hostMode, size);
}

// The table holds guest function pointers in guest slots, so its entries are
// GUEST_PTR wide.
void CDECL msvcrt__initterm(GUEST_PTR *begin, GUEST_PTR *end) {
	HOST_CONTEXT_GUARD();
	for (GUEST_PTR *fn = begin; fn < end; fn++) {
		if (*fn) {
			call_MSVCRT_PVFV((MSVCRT_PVFV)fromGuestPtr(*fn));
		}
	}
}

// argv and envp are read by the guest, so on wibo32 the arrays and their
// strings are copied into the guest heap.
static GUEST_PTR guestStringArray(char **items) {
#ifdef WIBO_GUEST64
	return toGuestPtr(items);
#else
	size_t count = 0;
	while (items[count]) {
		count++;
	}
	GUEST_PTR *out = guestAlloc((count + 1) * sizeof *out);
	if (!out) {
		return GUEST_NULL;
	}
	for (size_t i = 0; i < count; i++) {
		out[i] = toGuestPtr(guestStringCopy(items[i]));
	}
	return toGuestPtr(out);
#endif
}

// Guest-visible copies of argv[0] and the environment. Filled on first use so
// the __p_ accessors work whether or not __getmainargs has run.
static GUEST_PTR g_pgmptr;
static bool g_guestEnvReady;

static void ensureGuestEnv(void) {
	if (g_guestEnvReady) {
		return;
	}
	g_guestEnvReady = true;
	g_initenv = guestStringArray(environ);
	g_pgmptr = toGuestPtr(guestStringCopy(wibo_argc > 0 ? wibo_argv[0] : ""));
}

int CDECL msvcrt___getmainargs(int *argc, GUEST_PTR *argv, GUEST_PTR *envp, int doWildCard, void *startInfo) {
	HOST_CONTEXT_GUARD();
	(void)doWildCard;
	(void)startInfo;
	ensureGuestEnv();
	*argc = wibo_argc;
	*argv = guestStringArray(wibo_argv);
	*envp = g_initenv;
	return 0;
}

GUEST_PTR *CDECL msvcrt___p___initenv(void) {
	HOST_CONTEXT_GUARD();
	ensureGuestEnv();
	return &g_initenv;
}

GUEST_PTR *CDECL msvcrt___p__environ(void) {
	HOST_CONTEXT_GUARD();
	ensureGuestEnv();
	return &g_initenv;
}

GUEST_PTR *CDECL msvcrt___p__pgmptr(void) {
	HOST_CONTEXT_GUARD();
	ensureGuestEnv();
	return &g_pgmptr;
}

// The app type, locks, and the usermatherr handler are only consulted by
// MS-specific runtime code we do not provide.
void CDECL msvcrt___set_app_type(int type) {
	HOST_CONTEXT_GUARD();
	(void)type;
}

void CDECL msvcrt__lock(int locknum) {
	HOST_CONTEXT_GUARD();
	(void)locknum;
}

void CDECL msvcrt__unlock(int locknum) {
	HOST_CONTEXT_GUARD();
	(void)locknum;
}

void CDECL msvcrt___setusermatherr(void *handler) {
	HOST_CONTEXT_GUARD();
	(void)handler;
}

// Win64 guests get real scope-table dispatch. Other builds have no guest SEH, so the search always continues.
#if defined(WIBO_GUEST64)
typedef struct {
	uint32_t BeginAddress;
	uint32_t EndAddress;
	uint32_t HandlerAddress;
	uint32_t JumpTarget;
} WiboScopeRecord;

typedef struct {
	uint32_t Count;
	WiboScopeRecord ScopeRecord[];
} WiboScopeTable;

typedef struct {
	EXCEPTION_RECORD *ExceptionRecord;
	WiboWin64Context *ContextRecord;
} WiboExceptionPointers;

typedef int32_t(__attribute__((ms_abi)) * WiboExceptionFilter)(WiboExceptionPointers *, uint64_t);

typedef void(__attribute__((ms_abi)) * WiboTerminationHandler)(uint8_t, uint64_t);

// Search pass: the first __except scope covering pc decides. A filter's CONTINUE_EXECUTION resumes in place, and
// EXECUTE_HANDLER asks the dispatcher to unwind to that scope's JumpTarget (recorded in dispatch->TargetIp).
// Unwind pass: __finally scopes covering pc run innermost first. The __except scope the search pass chose ends the
// walk on the target frame, where the dispatcher lands.
static WiboExceptionDisposition cSpecificHandler(EXCEPTION_RECORD *record, uint64_t frame, WiboWin64Context *context,
												 WiboDispatcherContext *dispatch) {
	const WiboScopeTable *table = dispatch->HandlerData;
	uint64_t base = dispatch->ImageBase;
	uint64_t pc = dispatch->ControlPc;
	bool unwinding = (record->ExceptionFlags & EXCEPTION_UNWINDING) != 0;
	bool targetFrame = (record->ExceptionFlags & EXCEPTION_TARGET_UNWIND) != 0;
	for (uint32_t i = 0; i < table->Count; i++) {
		const WiboScopeRecord *scope = &table->ScopeRecord[i];
		if (pc < base + scope->BeginAddress || pc >= base + scope->EndAddress) {
			continue;
		}
		if (unwinding) {
			if (!scope->JumpTarget) {
				WiboTerminationHandler finallyBlock = (WiboTerminationHandler)(uintptr_t)(base + scope->HandlerAddress);
				// Normal exits run the finally inline, so every call made by the unwinder is abnormal.
				finallyBlock(1, frame);
			} else if (targetFrame && base + scope->JumpTarget == dispatch->TargetIp) {
				return WiboExceptionContinueSearch;
			}
			continue;
		}
		if (!scope->JumpTarget) {
			continue;
		}
		if (scope->HandlerAddress != EXCEPTION_EXECUTE_HANDLER) {
			WiboExceptionPointers ptrs = {record, context};
			WiboExceptionFilter filter = (WiboExceptionFilter)(uintptr_t)(base + scope->HandlerAddress);
			LONG result = filter(&ptrs, frame);
			if (result == EXCEPTION_CONTINUE_SEARCH) {
				continue;
			}
			if (result == EXCEPTION_CONTINUE_EXECUTION) {
				return WiboExceptionContinueExecution;
			}
		}
		dispatch->TargetIp = base + scope->JumpTarget;
		return WiboExceptionUnwindTo;
	}
	return WiboExceptionContinueSearch;
}
#endif

int CDECL msvcrt___C_specific_handler(void *record, void *frame, void *context, void *dispatch) {
	HOST_CONTEXT_GUARD();
#if defined(WIBO_GUEST64)
	return cSpecificHandler(record, (uint64_t)(uintptr_t)frame, context, dispatch);
#else
	(void)record;
	(void)frame;
	(void)context;
	(void)dispatch;
	return 1;
#endif
}

#if !defined(WIBO_GUEST64)
// The EH3 registration R, as MSVC's __try/__except code links it into fs:[0]: {prev, handler, scopetable, trylevel}.
// Filters, __except bodies and __finally bodies run with EBP = R + 16. The compiler's __$SEHRec$ block sits below R:
// R-8 holds the esp that a landing restores, and R-4 holds the EXCEPTION_POINTERS* that filters read.
enum {
	kEh3EbpBias = 16,
	kEh3ScopeTableOffset = 8,
	kEh3TryLevelOffset = 12,
	kEh3SavedEspOffset = -8,
	kEh3ExceptionPointersOffset = -4,
};

// Scope table entries are indexed by trylevel. A FilterFunc of 0 marks a __finally scope.
typedef struct {
	int32_t EnclosingLevel;
	uint32_t FilterFunc;
	uint32_t HandlerFunc;
} WiboEh3ScopeEntry;

// Runs the __finally scopes from the current trylevel outward, stopping before stopLevel. Each finally runs with
// trylevel at its own enclosing scope, so a fault inside it searches outward from there.
static void eh3RunFinallies(const WiboEh3ScopeEntry *table, int32_t *tryLevel, uint32_t ebp, int32_t stopLevel) {
	for (int32_t level = *tryLevel; level != stopLevel; level = table[level].EnclosingLevel) {
		if (table[level].FilterFunc) {
			continue;
		}
		*tryLevel = table[level].EnclosingLevel;
		call_MSVCRT_FRAME_FN((MSVCRT_FRAME_FN)(uintptr_t)table[level].HandlerFunc, ebp);
	}
}

static const WiboEh3ScopeEntry *eh3ScopeTable(uint32_t frame) {
	return (const WiboEh3ScopeEntry *)(uintptr_t)*(const uint32_t *)(uintptr_t)(frame + kEh3ScopeTableOffset);
}

// Search pass: trylevel is followed outward until a filter returns EXCEPTION_EXECUTE_HANDLER. A filter returning
// EXCEPTION_CONTINUE_EXECUTION resumes in place. The unwind then runs the __finally scopes between trylevel and the
// matched scope, and the landing is returned as a context change.
// Unwind pass: a frame below the target is abandoned, so all of its __finally scopes run. The target's own finallies
// run in the search pass above, so the target frame is left alone.
static int eh3Handler(EXCEPTION_RECORD *record, uint32_t frame, CONTEXT *ctx) {
	int32_t *tryLevel = (int32_t *)(uintptr_t)(frame + kEh3TryLevelOffset);
	uint32_t ebp = frame + kEh3EbpBias;
	if (record->ExceptionFlags & EXCEPTION_UNWINDING) {
		if (!(record->ExceptionFlags & EXCEPTION_TARGET_UNWIND)) {
			eh3RunFinallies(eh3ScopeTable(frame), tryLevel, ebp, -1);
			*tryLevel = -1;
		}
		return ExceptionContinueSearch;
	}
	const WiboEh3ScopeEntry *table = eh3ScopeTable(frame);
	*(GUEST_PTR *)(uintptr_t)(frame + kEh3ExceptionPointersOffset) = kernel32_guestExceptionPointers(record);

	int32_t start = *tryLevel;
	int32_t target = -1;
	for (int32_t level = start; level != -1; level = table[level].EnclosingLevel) {
		if (!table[level].FilterFunc) {
			continue;
		}
		LONG result = call_MSVCRT_FRAME_FN((MSVCRT_FRAME_FN)(uintptr_t)table[level].FilterFunc, ebp);
		if (result == EXCEPTION_CONTINUE_EXECUTION) {
			return ExceptionContinueExecution;
		}
		if (result == EXCEPTION_EXECUTE_HANDLER) {
			target = level;
			break;
		}
	}
	if (target < 0) {
		return ExceptionContinueSearch;
	}

	// Frames the landing skips unwind first, innermost first, so their finallies run before the target's own scopes.
	kernel32_unwindBelow(record, frame);
	eh3RunFinallies(table, tryLevel, ebp, target);

	*tryLevel = table[target].EnclosingLevel;
	ctx->Eip = table[target].HandlerFunc;
	ctx->Ebp = ebp;
	ctx->Esp = *(const uint32_t *)(uintptr_t)(frame + kEh3SavedEspOffset);
	// Frames above this registration are abandoned by the landing.
	currentThreadTeb->Tib.ExceptionList = frame;
	return ExceptionContinueExecution;
}
#endif

int CDECL msvcrt__except_handler3(void *record, void *frame, void *context, void *dispatch) {
	HOST_CONTEXT_GUARD();
#if defined(WIBO_GUEST64)
	(void)record;
	(void)frame;
	(void)context;
	(void)dispatch;
	return ExceptionContinueSearch;
#else
	(void)dispatch;
	if (!context) {
		return ExceptionContinueSearch;
	}
	return eh3Handler(record, (uint32_t)(uintptr_t)frame, context);
#endif
}

// MSVC C++ EH (VC6 layout, /Od and /O1 via __EH_prolog). The magic values are shared by both guest widths.
static const uint32_t kCxxMagic = 0x19930520u;
static const uint32_t kCxxExceptionCode = 0xE06D7363u;

#if !defined(WIBO_GUEST64)
// A C++ frame's registration R is {prev, handler, trylevel}, where the handler slot holds a stub
// `mov eax,FuncInfo; jmp __CxxFrameHandler`. Its funclets run with EBP = R + 12.
// The layout and the landing rules are in docs/unwinding.md.
enum {
	kCxxEbpBias = 12,
	kCxxTryLevelOffset = 8,
	kCxxSavedEspOffset = -4,
	kCxxHandlerReference = 0x8,
	kCxxMaxChain = 1 << 16,
};

typedef struct {
	uint32_t magic;
	int32_t maxState;
	uint32_t unwindTable;
	uint32_t nTryBlocks;
	uint32_t tryBlockTable;
	uint32_t nIpMapEntries;
	uint32_t ipMap;
	uint32_t ehFlags;
} WiboCxxFuncInfo;

typedef struct {
	int32_t toState;
	uint32_t action;
} WiboCxxUnwindEntry;

typedef struct {
	int32_t tryLow;
	int32_t tryHigh;
	int32_t catchHigh;
	int32_t nCatches;
	uint32_t handlerArray;
} WiboCxxTryBlock;

typedef struct {
	uint32_t adjectives;
	uint32_t pType;
	int32_t dispCatchObj;
	uint32_t handler;
} WiboCxxHandlerType;

typedef struct {
	uint32_t properties;
	uint32_t pType;
	int32_t pmdThis;
	int32_t pmdVBase;
	int32_t pmdDisp;
	int32_t sizeOrOffset;
	uint32_t copyFunction;
} WiboCxxCatchableType;

typedef struct {
	int32_t count;
	uint32_t types[];
} WiboCxxCatchableTypeArray;

typedef struct {
	uint32_t attributes;
	uint32_t pmfnUnwind;
	uint32_t pForwardCompat;
	uint32_t pCatchableTypeArray;
} WiboCxxThrowInfo;

// The exception being handled, for a bare `throw;`.
static __thread uint32_t tlsCxxObject;
static __thread uint32_t tlsCxxThrowInfo;

typedef struct {
	uint32_t frame;
	const WiboCxxFuncInfo *fi;
	const WiboCxxTryBlock *tryBlock;
	const WiboCxxHandlerType *handler;
	const WiboCxxCatchableType *catchable; // NULL for catch (...)
} WiboCxxCatch;

// Returns the FuncInfo of a C++ frame, or NULL for a frame whose handler is not one of these stubs.
static const WiboCxxFuncInfo *cxxFuncInfo(uint32_t frame) {
	uint32_t stub = *(const uint32_t *)(uintptr_t)(frame + 4);
	if (!stub) {
		return NULL;
	}
	const uint8_t *code = (const uint8_t *)(uintptr_t)stub;
	if (code[0] != 0xB8 || code[5] != 0xE9) {
		return NULL;
	}
	const WiboCxxFuncInfo *fi = (const WiboCxxFuncInfo *)(uintptr_t)*(const uint32_t *)(uintptr_t)(stub + 1);
	if (fi->magic != kCxxMagic) {
		return NULL;
	}
	// The IP-to-state map is reserved (NYI) on i386: ehdata.h defines
	// IptoStateMapEntry only for x64/ARM, and no CL 6/7 i386 output checked
	// (/Od /O1 /O2 /Ox, several try/guard shapes) ever sets nIpMapEntries.
	// On x64 the handler (who runs this code for PE32 guests only) is the
	// guest's own __CxxFrameHandler3/4, which reads the map as state(pc).
	// If a future shape does set the field, the trylevel alone cannot be
	// trusted; refuse here, where both the search and the unwind start,
	// rather than silently skip or repeat destructors.
	if (fi->nIpMapEntries) {
		fprintf(stderr, "wibo: C++ function with an IP-to-state map is not supported on i386\n");
		abort();
	}
	return fi;
}

// Runs the destructor actions of the states in [low, high], innermost first. Each action sets trylevel to its
// toState before it runs, so trylevel ends at the first state outside the range (the enclosing scope).
static void cxxRunActions(uint32_t frame, const WiboCxxFuncInfo *fi, int32_t low, int32_t high) {
	int32_t *tryLevel = (int32_t *)(uintptr_t)(frame + kCxxTryLevelOffset);
	const WiboCxxUnwindEntry *unwind = (const WiboCxxUnwindEntry *)(uintptr_t)fi->unwindTable;
	uint32_t ebp = frame + kCxxEbpBias;
	// A well-formed table visits each state once; the bound stops a corrupt one.
	for (int32_t steps = 0; steps <= fi->maxState; ++steps) {
		int32_t state = *tryLevel;
		if (state < low || state > high || state > fi->maxState) {
			break;
		}
		WiboCxxUnwindEntry entry = unwind[state];
		*tryLevel = entry.toState;
		if (entry.action) {
			call_MSVCRT_FRAME_FN((MSVCRT_FRAME_FN)(uintptr_t)entry.action, ebp);
		}
	}
}

// catch (...) has no TypeDescriptor and matches anything. Otherwise the match is by type name, which is the only
// identity the catch table and the throw's CatchableType array share.
static bool cxxHandlerMatches(const WiboCxxHandlerType *handler, const WiboCxxThrowInfo *ti,
							  const WiboCxxCatchableType **match) {
	*match = NULL;
	if (!handler->pType) {
		return true;
	}
	const char *want = (const char *)(uintptr_t)(handler->pType + 8);
	const WiboCxxCatchableTypeArray *array =
		(const WiboCxxCatchableTypeArray *)(uintptr_t)ti->pCatchableTypeArray;
	for (int32_t i = 0; i < array->count; ++i) {
		const WiboCxxCatchableType *candidate = (const WiboCxxCatchableType *)(uintptr_t)array->types[i];
		const char *have = (const char *)(uintptr_t)(candidate->pType + 8);
		if (strcmp(want, have) == 0) {
			*match = candidate;
			return true;
		}
	}
	return false;
}

// Search pass: walks the registration chain from the innermost frame and takes the first try block that covers the
// frame's trylevel and has a matching catch. Inner try blocks come first in each table.
static bool cxxFindCatch(const WiboCxxThrowInfo *ti, WiboCxxCatch *found) {
	uint32_t frame = (uint32_t)currentThreadTeb->Tib.ExceptionList;
	for (int32_t depth = 0; frame != 0 && frame != 0xFFFFFFFFu && depth < kCxxMaxChain; ++depth) {
		const WiboCxxFuncInfo *fi = cxxFuncInfo(frame);
		if (fi) {
			int32_t state = *(const int32_t *)(uintptr_t)(frame + kCxxTryLevelOffset);
			const WiboCxxTryBlock *tryBlocks = (const WiboCxxTryBlock *)(uintptr_t)fi->tryBlockTable;
			for (uint32_t i = 0; i < fi->nTryBlocks; ++i) {
				const WiboCxxTryBlock *tryBlock = &tryBlocks[i];
				if (state < tryBlock->tryLow || state > tryBlock->tryHigh) {
					continue;
				}
				const WiboCxxHandlerType *handlers = (const WiboCxxHandlerType *)(uintptr_t)tryBlock->handlerArray;
				for (int32_t j = 0; j < tryBlock->nCatches; ++j) {
					const WiboCxxCatchableType *catchable;
					if (cxxHandlerMatches(&handlers[j], ti, &catchable)) {
						found->frame = frame;
						found->fi = fi;
						found->tryBlock = tryBlock;
						found->handler = &handlers[j];
						found->catchable = catchable;
						return true;
					}
				}
			}
		}
		frame = *(const uint32_t *)(uintptr_t)frame;
	}
	return false;
}

typedef struct {
	uint32_t object;
	WiboCxxCatch catchInfo;
} WiboCxxLanding;

// Applies the PMD in ct to an object pointer. pmdVBase is the offset of the vbptr in the complete
// object and pmdDisp the vbtable byte offset of the virtual base; pmdVBase == -1 means no virtual step.
static uint32_t cxxAdjustPointer(const WiboCxxCatchableType *ct, uint32_t obj) {
	uint32_t adjusted = obj + (uint32_t)ct->pmdThis;
	if (ct->pmdVBase >= 0) {
		uint32_t vbtableAddr = *(const uint32_t *)(uintptr_t)(obj + (uint32_t)ct->pmdVBase);
		adjusted += *(const int32_t *)(uintptr_t)(vbtableAddr + (uint32_t)ct->pmdDisp);
	}
	return adjusted;
}

// Runs as the unwind hook, once the frames below the target have unwound. The object is copied before the
// destructors run, since it may live in a frame that they reuse. The catch funclet returns the EIP to resume at.
static uint32_t cxxEnterCatch(void *arg) {
	const WiboCxxLanding *landing = arg;
	const WiboCxxCatch *c = &landing->catchInfo;
	uint32_t frame = c->frame;
	uint32_t ebp = frame + kCxxEbpBias;
	const WiboCxxHandlerType *handler = c->handler;

	// The catch copy is delivered after the try-range destructors run: their funclets reuse stack slots
	// below EBP, including the catch variable slot. Adjusted/snapshotted values are computed first because
	// the exception object may live in a frame those destructors overwrite.
	uint32_t dst = 0;
	uint32_t adjusted = landing->object;
	uint32_t adjustedPointee = 0;
	void *snapshot = NULL;
	// A pointer catch is one whose handler type name starts with ".P" (".PAUBase@@", ".PAX"); simple
	// types such as double (".N") carry properties bit 0 as well but are copied by value, not adjusted.
	bool pointerCatch = false;
	if (handler->pType) {
		const char *handlerName = (const char *)(uintptr_t)(handler->pType + 8);
		pointerCatch = handlerName[0] == '.' && handlerName[1] == 'P';
	}
	if (c->catchable && handler->dispCatchObj) {
		dst = ebp + (uint32_t)handler->dispCatchObj;
		adjusted = cxxAdjustPointer(c->catchable, landing->object);
		if (!(handler->adjectives & kCxxHandlerReference) && !pointerCatch) {
			snapshot = guestAlloc((size_t)c->catchable->sizeOrOffset ? (size_t)c->catchable->sizeOrOffset : 1);
			if (snapshot) {
				memcpy(snapshot, (const void *)(uintptr_t)adjusted, (size_t)c->catchable->sizeOrOffset);
			}
		} else if (pointerCatch) {
			uint32_t pointee = *(const uint32_t *)(uintptr_t)landing->object;
			adjustedPointee = pointee ? cxxAdjustPointer(c->catchable, pointee) : pointee;
		}
	}
	cxxRunActions(frame, c->fi, c->tryBlock->tryLow, c->tryBlock->tryHigh);
	if (c->catchable && handler->dispCatchObj) {
		if (handler->adjectives & kCxxHandlerReference) {
			*(uint32_t *)(uintptr_t)dst = adjusted;
		} else if (pointerCatch) {
			// Pointer catch: the thrown value is a pointer into the object, so the PMD moves the pointee
			// and the adjusted pointer is what gets copied.
			*(uint32_t *)(uintptr_t)dst = adjustedPointee;
		} else if (c->catchable->copyFunction) {
			call_MSVCRT_THIS_FN((MSVCRT_THIS_FN)(uintptr_t)c->catchable->copyFunction, dst,
								snapshot ? snapshot : (const void *)(uintptr_t)adjusted);
		} else {
			memcpy((void *)(uintptr_t)dst, snapshot ? snapshot : (const void *)(uintptr_t)adjusted,
				   (size_t)c->catchable->sizeOrOffset);
		}
		if (snapshot) {
			guestFree(snapshot);
		}
	}
	currentThreadTeb->Tib.ExceptionList = frame;
	return (uint32_t)call_MSVCRT_FRAME_FN((MSVCRT_FRAME_FN)(uintptr_t)handler->handler, ebp);
}
#endif

int CDECL msvcrt___CxxFrameHandler(void *record, void *frame, void *context, void *dispatch) {
	HOST_CONTEXT_GUARD();
#if defined(WIBO_GUEST64)
	(void)record;
	(void)frame;
	(void)context;
	(void)dispatch;
	return ExceptionContinueSearch;
#else
	(void)context;
	(void)dispatch;
	// Frames below the target only unwind. The search was already done by _CxxThrowException.
	if (!(((const EXCEPTION_RECORD *)record)->ExceptionFlags & EXCEPTION_UNWINDING)) {
		return ExceptionContinueSearch;
	}
	uint32_t r = (uint32_t)(uintptr_t)frame;
	const WiboCxxFuncInfo *fi = cxxFuncInfo(r);
	if (fi) {
		cxxRunActions(r, fi, 0, fi->maxState);
	}
	return ExceptionContinueSearch;
#endif
}

void WINAPI msvcrt__CxxThrowException(void *object, void *throwInfo) {
	HOST_CONTEXT_GUARD();
#if defined(WIBO_GUEST64)
	(void)object;
	(void)throwInfo;
	ULONG_PTR args[3] = {kCxxMagic, 0, 0};
	RaiseException(kCxxExceptionCode, EXCEPTION_NONCONTINUABLE, 3, args);
	abort();
#else
	uint32_t obj = (uint32_t)(uintptr_t)object;
	uint32_t ti = (uint32_t)(uintptr_t)throwInfo;
	if (!ti) {
		obj = tlsCxxObject;
		ti = tlsCxxThrowInfo;
		if (!ti) {
			fprintf(stderr, "wibo: throw; with no exception being handled\n");
			abort();
		}
	}
	tlsCxxObject = obj;
	tlsCxxThrowInfo = ti;

	WiboCxxLanding landing;
	landing.object = obj;
	if (cxxFindCatch((const WiboCxxThrowInfo *)(uintptr_t)ti, &landing.catchInfo)) {
		uint32_t landingEsp = *(const uint32_t *)(uintptr_t)(landing.catchInfo.frame + kCxxSavedEspOffset);
		EXCEPTION_RECORD record;
		memset(&record, 0, sizeof(record));
		record.ExceptionCode = kCxxExceptionCode;
		// /O1 catch funclets read this record from R-8 and take the catch path only when flags == 1.
		record.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
		record.NumberParameters = 3;
		record.ExceptionInformation[0] = kCxxMagic;
		record.ExceptionInformation[1] = obj;
		record.ExceptionInformation[2] = ti;
		kernel32_unwindToHook(landingEsp, landing.catchInfo.frame, &record, cxxEnterCatch, &landing);
		abort();
	}
	ULONG_PTR args[3] = {kCxxMagic, obj, ti};
	RaiseException(kCxxExceptionCode, EXCEPTION_NONCONTINUABLE, 3, args);
	abort();
#endif
}

// Minimal MSVC demangler subset. See msvcrt.c __unDName wrapper for fallback.
typedef struct {
	const char *p;
	char nameBuf[10][128];
	int nameCount;
	bool failed;
} DemangleState;

static void demAppend(char *dst, size_t cap, const char *s) {
	size_t len = strlen(dst);
	size_t n = strlen(s);
	if (len + n + 1 > cap) {
		return;
	}
	memcpy(dst + len, s, n + 1);
}

static bool demParseName(DemangleState *st, char *dst, size_t cap) {
	char c = *st->p;
	if (c >= '0' && c <= '9') {
		int idx = c - '0';
		st->p++;
		if (idx >= st->nameCount) {
			st->failed = true;
			return false;
		}
		snprintf(dst, cap, "%s", st->nameBuf[idx]);
		return true;
	}
	if (!c || c == '@' || c == '?') {
		st->failed = true;
		return false;
	}
	size_t n = 0;
	while (*st->p && *st->p != '@') {
		if (n + 1 >= cap) {
			st->failed = true;
			return false;
		}
		dst[n++] = *st->p++;
	}
	dst[n] = 0;
	if (n == 0) {
		st->failed = true;
		return false;
	}
	if (st->nameCount < 10) {
		if (n >= sizeof st->nameBuf[0]) {
			st->failed = true;
			return false;
		}
		memcpy(st->nameBuf[st->nameCount], dst, n + 1);
		st->nameCount++;
	}
	return true;
}

static bool demType(DemangleState *st, char *dst, size_t dstCap);

static char demNext(DemangleState *st) {
	char c = *st->p;
	if (!c) {
		st->failed = true;
		return 0;
	}
	st->p++;
	return c;
}

static const char *demBasicType(char c) {
	switch (c) {
	case 'X':
		return "void";
	case 'D':
		return "char";
	case 'E':
		return "unsigned char";
	case 'F':
		return "short";
	case 'G':
		return "unsigned short";
	case 'H':
		return "int";
	case 'I':
		return "unsigned int";
	case 'J':
		return "long";
	case 'K':
		return "unsigned long";
	case 'M':
		return "float";
	case 'N':
		return "double";
	case 'O':
		return "long double";
	case 'C':
		return "signed char";
	case '_':
		return NULL;
	default:
		return NULL;
	}
}

static bool demQualName(DemangleState *st, char *dst, size_t cap) {
	// Parses name@scope@@ (scope may be empty). Writes innermost-first qualified text? MS order is name@scope: demangled "scope::name".
	char first[128];
	if (!demParseName(st, first, sizeof first)) {
		return false;
	}
	if (*st->p != '@') {
		st->failed = true;
		return false;
	}
	st->p++;
	dst[0] = 0;
	// Collect scopes.
	char scopes[8][128];
	int scopeCount = 0;
	while (*st->p != '@') {
		if (!*st->p || scopeCount >= 8 || !demParseName(st, scopes[scopeCount], sizeof scopes[0])) {
			st->failed = true;
			return false;
		}
		scopeCount++;
		if (*st->p != '@') {
			st->failed = true;
			return false;
		}
		st->p++;
	}
	st->p++;
	size_t needed = strlen(first);
	for (int i = 0; i < scopeCount; i++) {
		size_t scopeLength = strlen(scopes[i]);
		if (needed >= cap || scopeLength > cap - needed - 1 || 2 > cap - needed - 1 - scopeLength) {
			st->failed = true;
			return false;
		}
		needed += scopeLength + 2;
	}
	for (int i = scopeCount - 1; i >= 0; i--) {
		demAppend(dst, cap, scopes[i]);
		demAppend(dst, cap, "::");
	}
	demAppend(dst, cap, first);
	return !st->failed;
}

static bool demType(DemangleState *st, char *dst, size_t dstCap) {
	char c = *st->p;
	if (!c) {
		st->failed = true;
		return false;
	}
	if (c >= '1' && c <= '9') {
		// Back reference handled by caller for params; here treat digit as cached type index from name table is wrong domain. Fail.
		st->failed = true;
		return false;
	}
	st->p++;
	const char *basic = demBasicType(c);
	if (basic) {
		snprintf(dst, dstCap, "%s", basic);
		return true;
	}
	if (c == '_') {
		char c2 = demNext(st);
		const char *t = NULL;
		switch (c2) {
		case 'N':
			t = "bool";
			break;
		case 'J':
			t = "__int64";
			break;
		case 'K':
			t = "unsigned __int64";
			break;
		case 'W':
			t = "wchar_t";
			break;
		case 'U':
			t = "unsigned";
			break;
		default:
			st->failed = true;
			return false;
		}
		snprintf(dst, dstCap, "%s", t);
		return true;
	}
	if (c == 'P' || c == 'Q' || c == 'R' || c == 'S') {
		// Pointer: cv char encodes pointee const/volatile: A=none B=const C=volatile D=const volatile (for Pointee). Then pointee type.
		// Q/R/S encode pointer's own cv in some encodings; treat first cv char uniformly.
		char cv = demNext(st);
		char inner[256];
		if (!demType(st, inner, sizeof inner)) {
			return false;
		}
		const char *cvText = cv == 'B' ? " const" : cv == 'C' ? " volatile" : cv == 'D' ? " const volatile" : "";
		if (cv != 'A' && cv != 'B' && cv != 'C' && cv != 'D') {
			st->failed = true;
			return false;
		}
		// 64-bit pointers carry __ptr64 in MSVC7 x86 output for P (PEBD pattern: P E B D)
		if (cv == 'E') {
			// __ptr64 form: next char is pointee cv.
			char cv2 = demNext(st);
			const char *cvText2 = cv2 == 'B' ? " const" : cv2 == 'C' ? " volatile" : cv2 == 'D' ? " const volatile" : "";
			snprintf(dst, dstCap, "%s%s * __ptr64", inner, cvText2);
			return !st->failed;
		}
		snprintf(dst, dstCap, "%s%s *", inner, cvText);
		if (c == 'Q') {
			demAppend(dst, dstCap, " const");
		}
		return !st->failed;
	}
	if (c == 'A' || c == 'B') {
		// Reference: A=&, B=const&
		char inner[256];
		if (!demType(st, inner, sizeof inner)) {
			return false;
		}
		snprintf(dst, dstCap, "%s%s %s", inner, c == 'B' ? " const" : "", "&");
		return true;
	}
	if (c == 'U' || c == 'V' || c == 'W' || c == 'T') {
		const char *kw = c == 'U' ? "struct " : c == 'V' ? "class " : c == 'W' ? "union " : "union ";
		char qual[256];
		if (!demQualName(st, qual, sizeof qual)) {
			return false;
		}
		snprintf(dst, dstCap, "%s%s", kw, qual);
		return true;
	}
	if (c == 'Y') {
		// Array or enum in some contexts; unsupported.
		st->failed = true;
		return false;
	}
	st->failed = true;
	return false;
}

static const char *demCallingConv(char c) {
	switch (c) {
	case 'A':
		return "__cdecl";
	case 'B':
		return "__cdecl";
	case 'C':
		return "__pascal";
	case 'E':
		return "__thiscall";
	case 'G':
		return "__stdcall";
	case 'I':
		return "__fastcall";
	default:
		return NULL;
	}
}

static bool demangleSymbol(const char *mangled, char *out, size_t cap) {
	DemangleState st = {0};
	st.p = mangled;
	out[0] = 0;
	if (st.p[0] != '?') {
		return false;
	}
	st.p++;
	bool isCtor = false;
	bool isDtor = false;
	bool isVftable = false;
	bool isOperatorNew = false;
	char name[1024];
	name[0] = 0;
	if (st.p[0] == '?') {
		st.p++;
		char code = demNext(&st);
		if (code == '0' || code == '1') {
			isCtor = code == '0';
			isDtor = code == '1';
			if (!demQualName(&st, name, sizeof name)) {
				return false;
			}
		} else if (code == '2') {
			isOperatorNew = true;
			snprintf(name, sizeof name, "operator new");
			if (st.p[0] != '@') {
				return false;
			}
			st.p++;
		} else if (code == '_') {
			char c2 = demNext(&st);
			if (c2 == '7') {
				isVftable = true;
				char qual[256];
				if (!demQualName(&st, qual, sizeof qual)) {
					return false;
				}
				snprintf(out, cap, "const %s::`vftable'", qual);
				return true;
			}
			return false;
		} else {
			return false;
		}
	} else {
		if (!demQualName(&st, name, sizeof name)) {
			return false;
		}
	}
	if (isVftable) {
		return true;
	}
	// Data?
	char first = *st.p;
	if (first >= '0' && first <= '4') {
		st.p++;
		int storage = first - '0';
		if (isCtor || isDtor || isOperatorNew) {
			return false;
		}
		char type[256];
		if (!demType(&st, type, sizeof type)) {
			return false;
		}
		// Optional cv suffix char for data (A/B/C/D): B=const.
		bool isConst = false;
		if (*st.p == 'A' || *st.p == 'B' || *st.p == 'C' || *st.p == 'D') {
			isConst = *st.p == 'B' || *st.p == 'D';
			st.p++;
		}
		if (*st.p) {
			return false;
		}
		const char *access = storage == 0 ? "private: " : storage == 1 ? "protected: " : storage == 2 ? "public: " : "";
		const char *statik = storage <= 2 ? "static " : "";
		snprintf(out, cap, "%s%s%s %s%s", access, statik, type, isConst ? "const " : "", name);
		if (isConst) {
			// Wine form is "int const y": type then const then name. Rebuild.
			snprintf(out, cap, "%s%s%s const %s", access, statik, type, name);
		}
		return true;
	}
	// Function.
	bool isVirtual = false;
	bool isStatic = false;
	const char *access = NULL;
	bool isMember = true;
	char thisQual = 0;
	if (first == 'Y') {
		st.p++;
		isMember = false;
	} else if ((first >= 'A' && first <= 'X')) {
		st.p++;
		int group = (first - 'A') / 4;
		int variant = (first - 'A') % 4;
		access = group == 0 ? "private" : group == 1 ? "protected" : group == 2 ? "public" : "public";
		if (group == 3) {
			// M-P protected virtual block starts at M (offset 12 -> group 3 in /4 is wrong for M-P/Q-X split).
			access = "protected";
		}
		if (first >= 'Q') {
			access = "public";
		}
		isVirtual = first >= 'E' && ((first - 'A') % 8) >= 4;
		isStatic = variant == 1;
		if (isStatic) {
			thisQual = 0;
		} else {
			thisQual = demNext(&st);
		}
	} else {
		return false;
	}
	char convChar = demNext(&st);
	const char *conv = demCallingConv(convChar);
	if (!conv) {
		return false;
	}
	char retType[256] = "";
	if (isCtor || isDtor) {
		if (*st.p != '@') {
			return false;
		}
		st.p++;
	} else {
		if (!demType(&st, retType, sizeof retType)) {
			return false;
		}
	}
	// Params until Z.
	char params[1024] = "";
	char paramTypes[10][256];
	int paramCount = 0;
	bool firstParam = true;
	if (*st.p == 'X') {
		st.p++;
		demAppend(params, sizeof params, "void");
	} else {
		while (*st.p && *st.p != 'Z') {
			if (*st.p == '@') {
				st.p++;
				break;
			}
			char ptype[256];
			if (*st.p >= '0' && *st.p <= '9') {
				int idx = *st.p - '0';
				st.p++;
				if (idx >= paramCount) {
					st.failed = true;
					break;
				}
				snprintf(ptype, sizeof ptype, "%s", paramTypes[idx]);
			} else {
				if (!demType(&st, ptype, sizeof ptype)) {
					break;
				}
				if (paramCount < 10) {
					snprintf(paramTypes[paramCount], sizeof paramTypes[0], "%s", ptype);
					paramCount++;
				}
			}
			if (!firstParam) {
				demAppend(params, sizeof params, ",");
			}
			demAppend(params, sizeof params, ptype);
			firstParam = false;
		}
	}
	if (st.failed || *st.p != 'Z') {
		return false;
	}
	st.p++;
	if (*st.p) {
		return false;
	}
	char qualName[1024];
	size_t qualNameLength = strlen(name);
	if (qualNameLength >= sizeof qualName) {
		return false;
	}
	memcpy(qualName, name, qualNameLength + 1);
	if (isCtor || isDtor) {
		// name already qualified "scope"; append ::scope or ::~scope.
		const char *lastSep = qualName;
		for (const char *q = qualName; *q; q++) {
			if (q[0] == ':' && q[1] == ':') {
				lastSep = q + 2;
			}
		}
		char full[1024];
		size_t lastNameLength = strlen(lastSep);
		size_t dtorLength = isDtor ? 1 : 0;
		size_t fullLength = qualNameLength + 2 + dtorLength + lastNameLength;
		if (fullLength >= sizeof full) {
			return false;
		}
		memcpy(full, qualName, qualNameLength);
		memcpy(full + qualNameLength, "::", 2);
		if (dtorLength) {
			full[qualNameLength + 2] = '~';
		}
		memcpy(full + qualNameLength + 2 + dtorLength, lastSep, lastNameLength + 1);
		memcpy(qualName, full, fullLength + 1);
	}
	const char *thisText = "";
	if (isMember && !isStatic && thisQual == 'B') {
		thisText = "const ";
	}
	snprintf(out, cap, "%s%s%s%s %s %s(%s)%s", access && isMember ? access : "", access && isMember ? ": " : "",
			 isStatic ? "static " : "", isVirtual ? "virtual " : "", retType, conv, qualName, params);
	// Rebuild cleanly to avoid stray spaces when parts absent.
	char rebuilt[1024] = "";
	if (access && isMember) {
		demAppend(rebuilt, sizeof rebuilt, access);
		demAppend(rebuilt, sizeof rebuilt, ": ");
	}
	if (isStatic) {
		demAppend(rebuilt, sizeof rebuilt, "static ");
	}
	if (isVirtual) {
		demAppend(rebuilt, sizeof rebuilt, "virtual ");
	}
	if (retType[0]) {
		demAppend(rebuilt, sizeof rebuilt, retType);
		demAppend(rebuilt, sizeof rebuilt, " ");
	}
	demAppend(rebuilt, sizeof rebuilt, conv);
	demAppend(rebuilt, sizeof rebuilt, " ");
	demAppend(rebuilt, sizeof rebuilt, qualName);
	demAppend(rebuilt, sizeof rebuilt, "(");
	demAppend(rebuilt, sizeof rebuilt, params);
	demAppend(rebuilt, sizeof rebuilt, ")");
	demAppend(rebuilt, sizeof rebuilt, thisText);
	snprintf(out, cap, "%s", rebuilt);
	return true;
}

char *CDECL msvcrt___unDName(char *outputString, const char *name, int maxStringLength, void *pAlloc, void *pFree,
							 unsigned short flags) {
	HOST_CONTEXT_GUARD();
	(void)pAlloc;
	(void)pFree;
	// Flags only toggle access/return pieces in Wine's forwarding. The complete
	// form matches undname.exe output and type_info::name callers.
	(void)flags;
	char demangled[1024];
	const char *result = name;
	if (name && demangleSymbol(name, demangled, sizeof demangled)) {
		result = demangled;
	}
	size_t len = strlen(result);
	if (!outputString) {
		outputString = msvcrt_malloc(len + 1);
		if (!outputString) {
			return NULL;
		}
		maxStringLength = (int)len + 1;
	}
	if (maxStringLength <= 0) {
		return outputString;
	}
	size_t copy = (size_t)maxStringLength - 1;
	if (len > copy) {
		len = copy;
	}
	memcpy(outputString, result, len);
	outputString[len] = '\0';
	return outputString;
}

// Demangles a TypeDescriptor name (".?AVDerived@@" or ".PAUBase@@") for type_info::name. A leading dot is
// skipped and the rest is parsed as a type; anything the subset demangler cannot parse stays verbatim.
static bool demangleTypeName(const char *name, char *out, size_t cap) {
	out[0] = 0;
	if (!name || !cap) {
		return false;
	}
	const char *p = name[0] == '.' ? name + 1 : name;
	// Class TD names carry a "?A" prefix after the dot (".?AVDerived@@"); skip both markers.
	if (p[0] == '?') {
		p++;
		if (p[0] == 'A') {
			p++;
		}
	}
	DemangleState st = {0};
	st.p = p;
	char buf[512];
	if (!demType(&st, buf, sizeof buf) || st.failed) {
		return false;
	}
	snprintf(out, cap, "%s", buf);
	return true;
}

// PE32 type_info layout: {pVFTable, _m_data (cached demangled name), _m_d_name[]}. The data exports are
// PE32-only; wibo64 guests use their own CRT RTTI through the guest handler path.
static const char *typeInfoRawNameImpl(const void *self) {
	return (const char *)self + 2 * sizeof(GUEST_PTR);
}

const char *_CC_THISCALL msvcrt_typeInfoRawName(void *self) {
	HOST_CONTEXT_GUARD();
	return typeInfoRawNameImpl(self);
}

const char *_CC_THISCALL msvcrt_typeInfoName(void *self) {
	HOST_CONTEXT_GUARD();
	GUEST_PTR *selfWords = self;
	char *cached = (char *)(uintptr_t)selfWords[1];
	if (cached) {
		return cached;
	}
	const char *raw = typeInfoRawNameImpl(self);
	char demangled[512];
	const char *result = raw;
	static __thread char *t_nameSlots[64];
	static __thread size_t t_nameSlotCount;
	if (demangleTypeName(raw, demangled, sizeof demangled)) {
		result = demangled;
	}
	char *copy = guestAlloc(strlen(result) + 1);
	if (!copy) {
		return raw;
	}
	strcpy(copy, result);
	if (t_nameSlotCount < sizeof t_nameSlots / sizeof t_nameSlots[0]) {
		t_nameSlots[t_nameSlotCount++] = copy;
	}
	selfWords[1] = (GUEST_PTR)(uintptr_t)copy;
	return copy;
}

int _CC_THISCALL msvcrt_typeInfoEqual(void *self, const void *other) {
	HOST_CONTEXT_GUARD();
	return (self == other || !strcmp(typeInfoRawNameImpl(self), typeInfoRawNameImpl(other))) ? 1 : 0;
}

int _CC_THISCALL msvcrt_typeInfoNotEqual(void *self, const void *other) {
	HOST_CONTEXT_GUARD();
	return msvcrt_typeInfoEqual(self, other) ? 0 : 1;
}

int _CC_THISCALL msvcrt_typeInfoBefore(void *self, const void *other) {
	HOST_CONTEXT_GUARD();
	return strcmp(typeInfoRawNameImpl(self), typeInfoRawNameImpl(other)) < 0 ? 1 : 0;
}

#if !defined(WIBO_GUEST64)

// RTTI descriptors as CL6 emits them. A BaseClassDescriptor is {pClassType, PMD} with the PMD walking
// mdisp/pdisp/vdisp exactly as in the catch adjustment, and a ClassHierarchyDescriptor is
// {signature, attributes, numBaseClasses, pBaseClassArray} pointing at the BCD array. The complete
// object locator is {signature, offset, cdOffset, pTypeDescriptor, pClassDescriptor}; offset locates
// the complete object from a secondary-base pointer.
typedef struct {
	uint32_t pClassType;
	uint32_t reserved;
	int32_t mdisp;
	int32_t pdisp;
	int32_t vdisp;
} WiboBaseClassDescriptor;

typedef struct {
	uint32_t signature;
	uint32_t attributes;
	uint32_t numBaseClasses;
	uint32_t pBaseClassArray;
} WiboClassHierarchyDescriptor;

typedef struct {
	uint32_t signature;
	int32_t offset;
	int32_t cdOffset;
	uint32_t pTypeDescriptor;
	uint32_t pClassDescriptor;
} WiboCompleteObjectLocator;

static uint32_t rttiAdjust(const WiboBaseClassDescriptor *bcd, uint32_t obj) {
	uint32_t adjusted = obj + (uint32_t)bcd->mdisp;
	if (bcd->pdisp >= 0) {
		uint32_t vbtableAddr = *(const uint32_t *)(uintptr_t)(obj + (uint32_t)bcd->pdisp);
		adjusted += *(const int32_t *)(uintptr_t)(vbtableAddr + (uint32_t)bcd->vdisp);
	}
	return adjusted;
}

// Finds target among the bases of the class whose COL is col, returning the adjusted pointer relative to
// the complete object. The caller locates the complete object with the COL offset field.
typedef struct {
	uint32_t properties;
	uint32_t pType;
	int32_t pmdThis;
	int32_t pmdVBase;
	int32_t pmdDisp;
	int32_t sizeOrOffset;
	uint32_t copyFunction;
} WiboRttiCatchable;

static bool rttiFindBase(uint32_t completeObj, const WiboCompleteObjectLocator *col, uint32_t targetTd,
						 uint32_t *adjustedOut) {
	const WiboClassHierarchyDescriptor *chd =
		(const WiboClassHierarchyDescriptor *)(uintptr_t)col->pClassDescriptor;
	if (!chd || !chd->numBaseClasses || !chd->pBaseClassArray) {
		return false;
	}
	const uint32_t *array = (const uint32_t *)(uintptr_t)chd->pBaseClassArray;
	for (uint32_t i = 0; i < chd->numBaseClasses; i++) {
		const WiboBaseClassDescriptor *bcd = (const WiboBaseClassDescriptor *)(uintptr_t)array[i];
		if (bcd && bcd->pClassType == targetTd) {
			*adjustedOut = rttiAdjust(bcd, completeObj);
			return true;
		}
	}
	return false;
}

// RTTI exception descriptors in guest memory. Catch matching is by TypeDescriptor name at +8, and the
// thrown object's vftable must be guest-addressable because guest code calls through it.
typedef struct {
	uint32_t vfptr;
	uint32_t spare;
	char name[32];
} WiboTypeDescriptorStorage;

static WiboTypeDescriptorStorage *g_badCastTd;
static WiboTypeDescriptorStorage *g_badTypeidTd;
static WiboTypeDescriptorStorage *g_nonRttiObjectTd;
static WiboTypeDescriptorStorage *g_exceptionTd;
static uint32_t *g_badCastVftableGuest;
static uint32_t *g_badTypeidVftableGuest;
static uint32_t *g_nonRttiObjectVftableGuest;
static uint32_t *g_exceptionVftableGuest;
static WiboCxxThrowInfo *g_badCastThrowInfo;
static WiboCxxThrowInfo *g_badTypeidThrowInfo;

static WiboTypeDescriptorStorage *rttiMakeTd(const char *name, uint32_t *vftableGuest) {
	WiboTypeDescriptorStorage *td = guestAlloc(sizeof *td);
	if (!td) {
		return NULL;
	}
	td->vfptr = (uint32_t)(uintptr_t)vftableGuest;
	strcpy(td->name, name);
	return td;
}

static WiboCxxThrowInfo *rttiMakeThrowInfo(WiboTypeDescriptorStorage *td) {
	WiboRttiCatchable *catchable = guestAlloc(sizeof *catchable);
	uint32_t *array = guestAlloc(2 * sizeof(uint32_t));
	WiboCxxThrowInfo *ti = guestAlloc(sizeof *ti);
	if (!catchable || !array || !ti) {
		return ti;
	}
	catchable->pType = (uint32_t)(uintptr_t)td;
	catchable->pmdThis = 0;
	catchable->pmdVBase = -1;
	catchable->pmdDisp = 0;
	catchable->sizeOrOffset = 12;
	array[0] = 1;
	array[1] = (uint32_t)(uintptr_t)catchable;
	ti->pCatchableTypeArray = (uint32_t)(uintptr_t)array;
	return ti;
}

void _CC_THISCALL msvcrt_rttiDeletingDtor(void *self, const void *flags) {
	HOST_CONTEXT_GUARD();
	if ((uintptr_t)flags & 1u) {
		msvcrt_operator_delete(self);
	}
}

const char *_CC_THISCALL msvcrt_rttiWhat(void *self) {
	HOST_CONTEXT_GUARD();
	const char *name = *(const char *const *)(uintptr_t)((const uint32_t *)self + 1);
	return name ? name : "Unknown exception";
}

static void rttiInitDescriptors(void) {
	static bool initialized;
	if (initialized) {
		return;
	}
	initialized = true;
	g_badCastVftableGuest = guestAlloc(4 * sizeof(uint32_t));
	g_badTypeidVftableGuest = guestAlloc(4 * sizeof(uint32_t));
	g_nonRttiObjectVftableGuest = guestAlloc(4 * sizeof(uint32_t));
	g_exceptionVftableGuest = guestAlloc(4 * sizeof(uint32_t));
	g_badCastTd = rttiMakeTd(".?AVbad_cast@@", g_badCastVftableGuest);
	g_badTypeidTd = rttiMakeTd(".?AVbad_typeid@@", g_badTypeidVftableGuest);
	g_nonRttiObjectTd = rttiMakeTd(".?AV__non_rtti_object@@", g_nonRttiObjectVftableGuest);
	g_exceptionTd = rttiMakeTd(".?AVexception@@", g_exceptionVftableGuest);
	g_badCastThrowInfo = rttiMakeThrowInfo(g_badCastTd);
	g_badTypeidThrowInfo = rttiMakeThrowInfo(g_badTypeidTd);
	// Guest vftable slots: [0] scalar deleting destructor, [1] exception::what. Guest code calls
	// through both, so the entries are the guest-to-host thunks for the host helpers above.
	uint32_t deletingDtor = (uint32_t)(uintptr_t)msvcrtThunkByName("rttiDeletingDtor");
	uint32_t whatFn = (uint32_t)(uintptr_t)msvcrtThunkByName("rttiWhat");
	uint32_t *vftables[4] = {g_badCastVftableGuest, g_badTypeidVftableGuest, g_nonRttiObjectVftableGuest,
							 g_exceptionVftableGuest};
	for (size_t i = 0; i < 4; i++) {
		if (vftables[i]) {
			vftables[i][0] = deletingDtor;
			vftables[i][1] = whatFn;
		}
	}
}

static uint32_t *rttiExceptionObject(const char *message, uint32_t *vftableGuest) {
	uint32_t *obj = guestAlloc(12);
	if (!obj) {
		return NULL;
	}
	char *copy = guestAlloc(strlen(message) + 1);
	if (copy) {
		strcpy(copy, message);
	}
	obj[0] = (uint32_t)(uintptr_t)vftableGuest;
	obj[1] = (uint32_t)(uintptr_t)copy;
	obj[2] = 0;
	return obj;
}

static void throwRttiException(bool isBadCast) {
	rttiInitDescriptors();
	uint32_t *obj = rttiExceptionObject(isBadCast ? "Bad dynamic_cast!" : "Bad typeid!",
										isBadCast ? g_badCastVftableGuest : g_badTypeidVftableGuest);
	WiboCxxThrowInfo *ti = isBadCast ? g_badCastThrowInfo : g_badTypeidThrowInfo;
	msvcrt__CxxThrowException(obj, ti);
	abort();
}

void *CDECL msvcrt___RTDynamicCast(void *inPtr, int inOffset, const void *from, const void *to, unsigned int flags) {
	HOST_CONTEXT_GUARD();
	uint32_t ptr = (uint32_t)(uintptr_t)inPtr;
	if (!ptr) {
		return NULL;
	}
	(void)from;
	// inOffset is the offset of the vftable slot from the start of the FROM subobject; the COL offset
	// then locates the complete object from that subobject. Zero covers the common primary-base case.
	uint32_t vfptrSlot = ptr + (uint32_t)inOffset;
	uint32_t vfptr = *(const uint32_t *)(uintptr_t)vfptrSlot;
	uint32_t colAddr = *(const uint32_t *)(uintptr_t)(vfptr - sizeof(uint32_t));
	const WiboCompleteObjectLocator *col = (const WiboCompleteObjectLocator *)(uintptr_t)colAddr;
	uint32_t completeObj = ptr - (uint32_t)col->offset;
	uint32_t targetTd = (uint32_t)(uintptr_t)to;
	if (col->pTypeDescriptor == targetTd) {
		return (void *)(uintptr_t)completeObj;
	}
	uint32_t adjusted = 0;
	if (rttiFindBase(completeObj, col, targetTd, &adjusted)) {
		return (void *)(uintptr_t)adjusted;
	}
	if (flags & 1u) {
		throwRttiException(true);
	}
	return NULL;
}
#else
void _CC_THISCALL msvcrt_rttiDeletingDtor(void *self, const void *flags) {
	HOST_CONTEXT_GUARD();
	(void)self;
	(void)flags;
}

const char *_CC_THISCALL msvcrt_rttiWhat(void *self) {
	HOST_CONTEXT_GUARD();
	(void)self;
	return "Unknown exception";
}

void *CDECL msvcrt___RTDynamicCast(void *inPtr, int inOffset, const void *from, const void *to,
							 unsigned int flags) {
	HOST_CONTEXT_GUARD();
	(void)inPtr;
	(void)inOffset;
	(void)from;
	(void)to;
	(void)flags;
	return NULL;
}
#endif

int CDECL msvcrt____mb_cur_max_func(void) {
	HOST_CONTEXT_GUARD();
	return MB_CUR_MAX;
}

int *CDECL msvcrt___p___mb_cur_max(void) {
	HOST_CONTEXT_GUARD();
	return &g_mbCurMax;
}

unsigned int CDECL msvcrt____lc_codepage_func(void) {
	HOST_CONTEXT_GUARD();
	return 0;
}

int *CDECL msvcrt__errno(void) {
	HOST_CONTEXT_GUARD();
#ifdef WIBO_GUEST64
	return &errno;
#else
	return errnoCell();
#endif
}

void *CDECL msvcrt_localeconv(void) {
	HOST_CONTEXT_GUARD();
#ifdef WIBO_GUEST64
	return localeconv();
#else
	// Per-thread, and refreshed on every call so that a later setlocale() is
	// reflected. The struct lives in guest memory because the guest reads it
	// through the returned pointer.
	static __thread MsLconv *t_guestLconv;
	static __thread char *t_strings[10];
	if (!t_guestLconv) {
		t_guestLconv = guestAlloc(sizeof *t_guestLconv);
		if (!t_guestLconv) {
			return NULL;
		}
	}
	const struct lconv *l = localeconv();
	const char *strings[] = {
		l->decimal_point,	  l->thousands_sep,		l->grouping,	 l->int_curr_symbol, l->currency_symbol,
		l->mon_decimal_point, l->mon_thousands_sep, l->mon_grouping, l->positive_sign,	 l->negative_sign,
	};
	for (size_t i = 0; i < sizeof strings / sizeof strings[0]; i++) {
		if (strings[i]) {
			refillGuestSlot(&t_strings[i], strings[i]);
		}
		t_guestLconv->strings[i] = strings[i] ? toGuestPtr(t_strings[i]) : 0;
	}
	const char chars[] = {
		l->int_frac_digits, l->frac_digits,	   l->p_cs_precedes, l->p_sep_by_space,
		l->n_cs_precedes,	l->n_sep_by_space, l->p_sign_posn,	 l->n_sign_posn,
	};
	memcpy(t_guestLconv->chars, chars, sizeof chars);
	return t_guestLconv;
#endif
}

// MSVC numbers its LC_* categories differently from glibc, so translate them.
static int msvcrtLcCategory(int category) {
	switch (category) {
	case 0:
		return LC_ALL;
	case 1:
		return LC_COLLATE;
	case 2:
		return LC_CTYPE;
	case 3:
		return LC_MONETARY;
	case 4:
		return LC_NUMERIC;
	case 5:
		return LC_TIME;
	default:
		return -1;
	}
}

LPSTR CDECL msvcrt_setlocale(int category, LPCSTR locale) {
	HOST_CONTEXT_GUARD();
	int hostCategory = msvcrtLcCategory(category);
	if (hostCategory < 0) {
		errno = EINVAL;
		return NULL;
	}
#ifdef WIBO_GUEST64
	return setlocale(hostCategory, locale);
#else
	static char *s_text;
	pthread_mutex_lock(&g_guestStringMutex);
	const char *result = setlocale(hostCategory, locale);
	LPSTR out = NULL;
	if (result) {
		refillGuestSlot(&s_text, result);
		out = s_text;
	}
	pthread_mutex_unlock(&g_guestStringMutex);
	return out;
#endif
}

// Handlers run only from raise() and abort(); there is no asynchronous signal
// delivery.
void *CDECL msvcrt_signal(int sig, void *handler) {
	HOST_CONTEXT_GUARD();
	int slot = sigSlot(sig);
	if (slot < 0) {
		errno = EINVAL;
		return (void *)-1;
	}
	MSVCRT_SIGHANDLER previous = g_sigHandlers[slot];
	g_sigHandlers[slot] = (MSVCRT_SIGHANDLER)handler;
	return (void *)previous;
}

// __pxcptinfoptrs() returns the address of a per-thread EXCEPTION_POINTERS*
// cell. While a signal handler runs, the cell holds the faulting record.
static __thread GUEST_PTR *t_xcptInfoCell;
// Used only if the per-thread cell cannot be allocated.
static GUEST_PTR g_xcptInfoFallback;

static GUEST_PTR *xcptInfoCell(void) {
	if (!t_xcptInfoCell) {
		GUEST_PTR *cell = wibo_heap_guestMalloc(sizeof *cell);
		if (!cell) {
			return &g_xcptInfoFallback;
		}
		*cell = GUEST_NULL;
		t_xcptInfoCell = cell;
	}
	return t_xcptInfoCell;
}

// Unknown floating-point statuses map to _FPE_INVALID, as in the MS CRT.
static int fpeSubcode(NTSTATUS code) {
	switch (code) {
	case STATUS_FLOAT_DENORMAL_OPERAND:
		return MSVCRT_FPE_DENORMAL;
	case STATUS_FLOAT_DIVIDE_BY_ZERO:
		return MSVCRT_FPE_ZERODIVIDE;
	case STATUS_FLOAT_INEXACT_RESULT:
		return MSVCRT_FPE_INEXACT;
	case STATUS_FLOAT_OVERFLOW:
		return MSVCRT_FPE_OVERFLOW;
	case STATUS_FLOAT_STACK_CHECK:
		return MSVCRT_FPE_STACKOVERFLOW;
	case STATUS_FLOAT_UNDERFLOW:
		return MSVCRT_FPE_UNDERFLOW;
	default:
		return MSVCRT_FPE_INVALID;
	}
}

static int dispatchSignal(EXCEPTION_POINTERS *ep, int sig, int subcode) {
	int slot = sigSlot(sig);
	MSVCRT_SIGHANDLER handler = g_sigHandlers[slot];
	if (handler == MSVCRT_SIG_DFL) {
		// No signal table entry or SIG_DFL: the MS CRT falls through to
		// UnhandledExceptionFilter with the pointers block as-is.
		return (int)UnhandledExceptionFilter(ep);
	}
	if (handler == MSVCRT_SIG_IGN) {
		// The MS CRT resumes for every mapped signal, including AV and
		// illegal instructions (verified against a genuine MSVC 6.0
		// msvcrt.dll: SIGSEGV/SIGILL/SIGFPE = SIG_IGN all return -1).
		// Resuming a faulting instruction refaults there and again takes
		// the same path, exactly as on Windows.
		return EXCEPTION_CONTINUE_EXECUTION;
	}
	GUEST_PTR *cell = xcptInfoCell();
	GUEST_PTR saved = *cell;
	*cell = toGuestPtr(ep);
	invokeHandler(slot, sig, subcode);
	*cell = saved;
	return EXCEPTION_CONTINUE_EXECUTION;
}

// Dispatches on the first-argument code, as the genuine MS CRT does
// (verified against MSVC 6.0 and 7.1 binaries side-by-side): the record
// inside ptr is never read for the mapping, only passed through to the
// handler cell. A NULL pointers argument faults dereferencing it, as in
// the MS CRT. A NULL ExceptionRecord dispatches normally on ex; the
// UnhandledExceptionFilter fallthrough runs only when ex has no signal
// table entry or the handler slot is SIG_DFL.
static int xcptFilter(NTSTATUS ex, void *ptr) {
	EXCEPTION_POINTERS *ep = ptr;
	if (!ep) {
		(void)*(volatile unsigned char *)NULL;
	}
	NTSTATUS code = ex;
	switch (code) {
	case STATUS_ACCESS_VIOLATION:
		return dispatchSignal(ep, MSVCRT_SIG_SEGV, 0);
	case STATUS_ILLEGAL_INSTRUCTION:
	case STATUS_PRIVILEGED_INSTRUCTION:
		return dispatchSignal(ep, MSVCRT_SIG_ILL, 0);
	case STATUS_FLOAT_DENORMAL_OPERAND:
	case STATUS_FLOAT_DIVIDE_BY_ZERO:
	case STATUS_FLOAT_INEXACT_RESULT:
	case STATUS_FLOAT_INVALID_OPERATION:
	case STATUS_FLOAT_OVERFLOW:
	case STATUS_FLOAT_STACK_CHECK:
	case STATUS_FLOAT_UNDERFLOW:
		return dispatchSignal(ep, MSVCRT_SIG_FPE, fpeSubcode(code));
	default:
		return (int)UnhandledExceptionFilter(ep);
	}
}

int CDECL msvcrt__XcptFilter(NTSTATUS ex, void *ptr) {
	HOST_CONTEXT_GUARD();
	return xcptFilter(ex, ptr);
}

// __CppXcptFilter runs only for the C++ exception code passed as its
// first argument; anything else continues the search without dispatching.
// With the C++ code it defers to _XcptFilter with that same code, so the
// deferral never dispatches to a signal handler (the C++ code has no
// signal table entry). The genuine MSVC 6.0 msvcrt.dll (Office 2000
// redist) has no __CppXcptFilter export; it was added in VC7. The genuine
// MSVCR71.DLL gate and _XcptFilter body are verified directly: the gate
// compares the first argument against 0xe06d7363 and tail-calls
// _XcptFilter, otherwise returns search. Wine's 32-bit and 64-bit bodies
// invert the gate sense but defer the same way.
int CDECL msvcrt___CppXcptFilter(NTSTATUS ex, void *ptr) {
	HOST_CONTEXT_GUARD();
	if ((uint32_t)ex != kCxxExceptionCode) {
		return EXCEPTION_CONTINUE_SEARCH;
	}
	return xcptFilter(ex, ptr);
}

void **CDECL msvcrt___pxcptinfoptrs(void) {
	HOST_CONTEXT_GUARD();
	return (void **)xcptInfoCell();
}

static bool isCtypeInput(int ch) {
	return ch >= -1 && ch <= 255;
}

static int ctypeTest(int ch, int (*predicate)(int)) {
	return isCtypeInput(ch) && predicate(ch);
}

int CDECL msvcrt_isalnum(int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest(ch, isalnum);
}

int CDECL msvcrt_isalpha(int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest(ch, isalpha);
}

int CDECL msvcrt_isdigit(int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest(ch, isdigit);
}

int CDECL msvcrt_isprint(int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest(ch, isprint);
}

int CDECL msvcrt_ispunct(int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest(ch, ispunct);
}

int CDECL msvcrt_isspace(int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest(ch, isspace);
}

int CDECL msvcrt_isxdigit(int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest(ch, isxdigit);
}

int CDECL msvcrt_toupper(int ch) {
	HOST_CONTEXT_GUARD();
	return isCtypeInput(ch) ? toupper(ch) : ch;
}

int CDECL msvcrt__isctype(int ch, int mask) {
	HOST_CONTEXT_GUARD();
	initCtypeTable();
	return isCtypeInput(ch) ? (g_pctypeTable[ch] & mask) : 0;
}

int CDECL msvcrt__getmbcp(void) {
	HOST_CONTEXT_GUARD();
	return g_mbcp;
}

// Only the C locale (code page 0) is implemented.
int CDECL msvcrt__setmbcp(int cp) {
	HOST_CONTEXT_GUARD();
	if (cp != 0) {
		errno = EINVAL;
		return -1;
	}
	g_mbcp = cp;
	return 0;
}

int CDECL msvcrt__ismbblead(unsigned int ch) {
	HOST_CONTEXT_GUARD();
	(void)ch;
	return 0;
}

int CDECL msvcrt__ismbcalnum(unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest((int)ch, isalnum);
}

int CDECL msvcrt__ismbcalpha(unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest((int)ch, isalpha);
}

int CDECL msvcrt__ismbcdigit(unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest((int)ch, isdigit);
}

int CDECL msvcrt__ismbcspace(unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return ctypeTest((int)ch, isspace);
}

int CDECL msvcrt__mbclen(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	(void)str;
	return 1;
}

unsigned int CDECL msvcrt__mbctolower(unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return ch <= 255 ? (unsigned int)tolower((int)ch) : ch;
}

unsigned int CDECL msvcrt__mbctoupper(unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return ch <= 255 ? (unsigned int)toupper((int)ch) : ch;
}

void CDECL msvcrt__mbccpy(LPSTR dest, LPCSTR src) {
	HOST_CONTEXT_GUARD();
	dest[0] = src[0];
}

LPSTR CDECL msvcrt__mbsinc(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	return (LPSTR)str + (str[0] ? 1 : 0);
}

LPSTR CDECL msvcrt__mbsdec(LPCSTR start, LPCSTR cur) {
	HOST_CONTEXT_GUARD();
	return cur > start ? (LPSTR)(cur - 1) : NULL;
}

int CDECL msvcrt__mbstrlen(LPCSTR str) {
	HOST_CONTEXT_GUARD();
	return (int)strlen(str);
}

int CDECL msvcrt__mbscmp(LPCSTR a, LPCSTR b) {
	HOST_CONTEXT_GUARD();
	return strcmp(a, b);
}

int CDECL msvcrt__mbsicmp(LPCSTR a, LPCSTR b) {
	HOST_CONTEXT_GUARD();
	return strcasecmp(a, b);
}

int CDECL msvcrt__mbsncmp(LPCSTR a, LPCSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncmp(a, b, count);
}

int CDECL msvcrt__mbsnbcmp(LPCSTR a, LPCSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncmp(a, b, count);
}

int CDECL msvcrt__mbsnbicmp(LPCSTR a, LPCSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncasecmp(a, b, count);
}

LPSTR CDECL msvcrt__mbsnbcpy(LPSTR dest, LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncpy(dest, src, count);
}

LPSTR CDECL msvcrt__mbslwr(LPSTR str) {
	HOST_CONTEXT_GUARD();
	for (LPSTR p = str; *p; p++) {
		*p = (char)tolower((unsigned char)*p);
	}
	return str;
}

LPSTR CDECL msvcrt__mbsupr(LPSTR str) {
	HOST_CONTEXT_GUARD();
	for (LPSTR p = str; *p; p++) {
		*p = (char)toupper((unsigned char)*p);
	}
	return str;
}

LPSTR CDECL msvcrt__mbsstr(LPCSTR str, LPCSTR sub) {
	HOST_CONTEXT_GUARD();
	return strstr(str, sub);
}

LPSTR CDECL msvcrt__mbschr(LPCSTR str, unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return strchr(str, (int)ch);
}

LPSTR CDECL msvcrt__mbsrchr(LPCSTR str, unsigned int ch) {
	HOST_CONTEXT_GUARD();
	return strrchr(str, (int)ch);
}

SIZE_T CDECL msvcrt__mbsspn(LPCSTR str, LPCSTR set) {
	HOST_CONTEXT_GUARD();
	return strspn(str, set);
}

SIZE_T CDECL msvcrt__mbscspn(LPCSTR str, LPCSTR set) {
	HOST_CONTEXT_GUARD();
	return strcspn(str, set);
}

LPSTR CDECL msvcrt__mbspbrk(LPCSTR str, LPCSTR set) {
	HOST_CONTEXT_GUARD();
	return strpbrk(str, set);
}

LPSTR CDECL msvcrt__mbstok(LPSTR str, LPCSTR delim) {
	HOST_CONTEXT_GUARD();
	return strtok(str, delim);
}

LPSTR CDECL msvcrt__mbscat(LPSTR dest, LPCSTR src) {
	HOST_CONTEXT_GUARD();
	return strcat(dest, src);
}

LPSTR CDECL msvcrt__mbscpy(LPSTR dest, LPCSTR src) {
	HOST_CONTEXT_GUARD();
	return strcpy(dest, src);
}

LPSTR CDECL msvcrt__mbsncat(LPSTR dest, LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncat(dest, src, count);
}

LPSTR CDECL msvcrt__mbsncpy(LPSTR dest, LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncpy(dest, src, count);
}

LPSTR CDECL msvcrt__mbsnbcat(LPSTR dest, LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	// Append at most count bytes of src, then terminate. Byte semantics match
	// the single-byte code page this runtime models.
	char *end = dest + strlen(dest);
	size_t i = 0;
	while (i < count && src[i]) {
		end[i] = src[i];
		i++;
	}
	end[i] = '\0';
	return dest;
}

SIZE_T CDECL msvcrt__mbsnbcnt(LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	size_t n = 0;
	while (n < count && src[n]) {
		n++;
	}
	return n;
}

SIZE_T CDECL msvcrt__mbsnccnt(LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return msvcrt__mbsnbcnt(src, count);
}

LPSTR CDECL msvcrt__mbsdup(LPCSTR src) {
	HOST_CONTEXT_GUARD();
	if (!src) {
		return NULL;
	}
	size_t len = strlen(src) + 1;
	LPSTR copy = (LPSTR)wibo_heap_guestMalloc(len);
	if (!copy) {
		return NULL;
	}
	memcpy(copy, src, len);
	return copy;
}

SIZE_T CDECL msvcrt_strcspn(LPCSTR str, LPCSTR reject) {
	HOST_CONTEXT_GUARD();
	return strcspn(str, reject);
}

LPSTR CDECL msvcrt_strpbrk(LPCSTR str, LPCSTR accept) {
	HOST_CONTEXT_GUARD();
	return strpbrk(str, accept);
}

LPSTR CDECL msvcrt_strstr(LPCSTR str, LPCSTR sub) {
	HOST_CONTEXT_GUARD();
	return strstr(str, sub);
}

LPSTR CDECL msvcrt_strncat(LPSTR dest, LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return strncat(dest, src, count);
}

LPSTR CDECL msvcrt_strtok(LPSTR str, LPCSTR delim) {
	HOST_CONTEXT_GUARD();
	return strtok(str, delim);
}

ULONG CDECL msvcrt_strtoul(LPCSTR str, GUEST_PTR *end, int base) {
	HOST_CONTEXT_GUARD();
	char *localEnd = NULL;
	unsigned long value = strtoul(str, &localEnd, base);
	if (value > 0xFFFFFFFFul) {
		errno = ERANGE;
		value = 0xFFFFFFFFul;
	}
	if (end) {
		*end = toGuestPtr(localEnd);
	}
	return (ULONG)value;
}

void *CDECL msvcrt_memmove(void *dest, const void *src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	return memmove(dest, src, count);
}

void *CDECL msvcrt_bsearch(const void *key, const void *base, SIZE_T num, SIZE_T width, MSVCRT_COMPARE_FN compare) {
	HOST_CONTEXT_GUARD();
	const char *lo = base;
	while (num) {
		SIZE_T half = num / 2;
		const char *mid = lo + half * width;
		int cmp = call_MSVCRT_COMPARE_FN(compare, key, mid);
		if (cmp == 0) {
			return (void *)mid;
		}
		if (cmp < 0) {
			num = half;
		} else {
			lo = mid + width;
			num -= half + 1;
		}
	}
	return NULL;
}

static SIZE_T wideLength(LPCWSTR str) {
	SIZE_T n = 0;
	while (str[n]) {
		n++;
	}
	return n;
}

LPWSTR CDECL msvcrt_wcscpy(LPWSTR dest, LPCWSTR src) {
	HOST_CONTEXT_GUARD();
	memcpy(dest, src, (wideLength(src) + 1) * sizeof(WCHAR));
	return dest;
}

LPWSTR CDECL msvcrt_wcscat(LPWSTR dest, LPCWSTR src) {
	HOST_CONTEXT_GUARD();
	memcpy(dest + wideLength(dest), src, (wideLength(src) + 1) * sizeof(WCHAR));
	return dest;
}

// Only the C locale is implemented, so a byte at or above 0x80 is an invalid sequence.
int CDECL msvcrt_mbtowc(LPWSTR dest, LPCSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	if (!src) {
		return 0;
	}
	if (count == 0) {
		return -1;
	}
	unsigned char ch = (unsigned char)*src;
	if (ch >= 0x80) {
		errno = EILSEQ;
		return -1;
	}
	if (dest) {
		*dest = ch;
	}
	return ch ? 1 : 0;
}

// The MS CRT's realloc keeps the same 4-byte slack as malloc.
void *CDECL msvcrt_realloc(void *ptr, SIZE_T size) {
	HOST_CONTEXT_GUARD();
#ifdef WIBO_GUEST64
	return realloc(ptr, size + 4);
#else
	return wibo_heap_guestRealloc(ptr, size + 4);
#endif
}

// Same linear congruential generator as the MS CRT, so seeded sequences match.
static unsigned int g_randState = 1;

void CDECL msvcrt_srand(unsigned int seed) {
	HOST_CONTEXT_GUARD();
	g_randState = seed;
}

int CDECL msvcrt_rand(void) {
	HOST_CONTEXT_GUARD();
	g_randState = g_randState * 214013u + 2531011u;
	return (int)((g_randState >> 16) & 0x7fff);
}

// MSVC emits a call to _ftol to truncate ST(0) to a 64-bit integer. The x87
// control word is switched to round-toward-zero only for the store, then restored.
LONGLONG CDECL msvcrt__ftol(void) {
	HOST_CONTEXT_GUARD();
	LONGLONG result;
	unsigned short savedCw;
	unsigned short truncCw;
	__asm__ volatile("fnstcw %[saved]\n\t"
					 "movzwl %[saved], %%eax\n\t"
					 "orl $0xc00, %%eax\n\t"
					 "movw %%ax, %[trunc]\n\t"
					 "fldcw %[trunc]\n\t"
					 "fistpll %[res]\n\t"
					 "fldcw %[saved]\n\t"
					 : [res] "=m"(result), [saved] "=m"(savedCw), [trunc] "=m"(truncCw)
					 :
					 : "eax", "cc");
	return result;
}

// CL calls _atoldbl to convert floating literals into its own x87 extended-precision
// format (10 bytes, stored in a 12-byte _LDBL12). Returns _OVERFLOW (3) or _UNDERFLOW (4) on range errors.
int CDECL msvcrt__atoldbl(void *value, LPSTR str) {
	HOST_CONTEXT_GUARD();
	errno = 0;
	long double ld = strtold(str, NULL);
	memcpy(value, &ld, 10);
	if (errno == ERANGE)
		return (ld == 0.0L) ? 4 : 3;
	return 0;
}

int *CDECL msvcrt___doserrno(void) {
	HOST_CONTEXT_GUARD();
	return &g_doserrno;
}

// Tracked in software only: changing the host x87/SSE control word would also change wibo's own FP behaviour.
static unsigned int g_fpControl = 0x9001f;

unsigned int CDECL msvcrt__controlfp(unsigned int newValue, unsigned int mask) {
	HOST_CONTEXT_GUARD();
	unsigned int old = g_fpControl;
	if (mask)
		g_fpControl = (old & ~mask) | (newValue & mask);
	return old;
}

// Copies [from, to) into dst, or an empty string if dst is NULL/empty. MS writes
// "" for absent components rather than leaving the buffer untouched.
static void copyPathPart(char *dst, const char *from, const char *to) {
	if (!dst) {
		return;
	}
	size_t n = (size_t)(to - from);
	memcpy(dst, from, n);
	dst[n] = '\0';
}

static bool isPathSeparator(char c) {
	return c == '\\' || c == '/';
}

void CDECL msvcrt__splitpath(const char *path, char *drive, char *dir, char *fname, char *ext) {
	HOST_CONTEXT_GUARD();
	const char *end = path + strlen(path);
	const char *driveEnd = path;
	if (path[0] && path[1] == ':') {
		driveEnd = path + 2;
	}
	const char *dirEnd = driveEnd;
	for (const char *p = driveEnd; p < end; p++) {
		if (isPathSeparator(*p)) {
			dirEnd = p + 1;
		}
	}
	const char *dot = NULL;
	for (const char *p = dirEnd; p < end; p++) {
		if (*p == '.') {
			dot = p;
		}
	}
	const char *nameEnd = dot ? dot : end;
	copyPathPart(drive, path, driveEnd);
	copyPathPart(dir, driveEnd, dirEnd);
	copyPathPart(fname, dirEnd, nameEnd);
	copyPathPart(ext, nameEnd, end);
}

void CDECL msvcrt__makepath(char *path, const char *drive, const char *dir, const char *fname, const char *ext) {
	HOST_CONTEXT_GUARD();
	char *out = path;
	if (drive && drive[0]) {
		*out++ = drive[0];
		*out++ = ':';
	}
	if (dir && dir[0]) {
		size_t n = strlen(dir);
		memcpy(out, dir, n);
		out += n;
		if (!isPathSeparator(out[-1])) {
			*out++ = '\\';
		}
	}
	if (fname) {
		size_t n = strlen(fname);
		memcpy(out, fname, n);
		out += n;
	}
	if (ext && ext[0]) {
		if (ext[0] != '.') {
			*out++ = '.';
		}
		size_t n = strlen(ext);
		memcpy(out, ext, n);
		out += n;
	}
	*out = '\0';
}

// MS fds 0-2 are the host's standard descriptors and the rest are plain host
// descriptors, so the fd layer forwards directly. Host errno reaches the guest
// through the errno sync in the thunks.
int CDECL msvcrt__read(int fd, void *buf, unsigned int count) {
	HOST_CONTEXT_GUARD();
	return (int)read(fd, buf, count);
}

int CDECL msvcrt__write(int fd, const void *buf, unsigned int count) {
	HOST_CONTEXT_GUARD();
	return (int)write(fd, buf, count);
}

int CDECL msvcrt__close(int fd) {
	HOST_CONTEXT_GUARD();
	return close(fd);
}

LONG CDECL msvcrt__lseek(int fd, LONG offset, int origin) {
	HOST_CONTEXT_GUARD();
	return (LONG)lseek(fd, offset, origin);
}

LONG CDECL msvcrt__tell(int fd) {
	HOST_CONTEXT_GUARD();
	return (LONG)lseek(fd, 0, SEEK_CUR);
}

int CDECL msvcrt__isatty(int fd) {
	HOST_CONTEXT_GUARD();
	return isatty(fd);
}

int CDECL msvcrt__dup(int fd) {
	HOST_CONTEXT_GUARD();
	return dup(fd);
}

int CDECL msvcrt__dup2(int fd, int fd2) {
	HOST_CONTEXT_GUARD();
	return dup2(fd, fd2);
}

int CDECL msvcrt__chsize(int fd, LONG size) {
	HOST_CONTEXT_GUARD();
	return ftruncate(fd, size);
}

LONG CDECL msvcrt__filelength(int fd) {
	HOST_CONTEXT_GUARD();
	struct stat st;
	if (fstat(fd, &st) != 0) {
		return -1;
	}
	return (LONG)st.st_size;
}

// MS _O_* values. Text/binary and the share flags have no effect on Linux.
#define MS_O_RDWR 0x0002
#define MS_O_APPEND 0x0008
#define MS_O_CREAT 0x0100
#define MS_O_TRUNC 0x0200
#define MS_O_EXCL 0x0400
#define MS_S_IWRITE 0x0080

static int openMsFlags(LPCSTR filename, int flags, int mode) {
	int hostFlags = 0;
	switch (flags & 3) {
	case 0:
		hostFlags = O_RDONLY;
		break;
	case 1:
		hostFlags = O_WRONLY;
		break;
	default:
		hostFlags = O_RDWR;
		break;
	}
	if (flags & MS_O_APPEND) {
		hostFlags |= O_APPEND;
	}
	if (flags & MS_O_CREAT) {
		hostFlags |= O_CREAT;
	}
	if (flags & MS_O_TRUNC) {
		hostFlags |= O_TRUNC;
	}
	if (flags & MS_O_EXCL) {
		hostFlags |= O_EXCL;
	}
	char *path = files_pathFromWindows(filename);
	int fd = open(path, hostFlags, (mode & MS_S_IWRITE) ? 0644 : 0444);
	free(path);
	return fd;
}

int CDECL_VARARG msvcrt__open(LPCSTR filename, int flags, ...) {
	HOST_CONTEXT_GUARD();
	int mode = 0;
	if (flags & MS_O_CREAT) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, int);
		va_end(ap);
	}
	return openMsFlags(filename, flags, mode);
}

// Share modes are not enforced on Linux.
int CDECL_VARARG msvcrt__sopen(LPCSTR filename, int flags, int shflag, ...) {
	HOST_CONTEXT_GUARD();
	(void)shflag;
	int mode = 0;
	if (flags & MS_O_CREAT) {
		va_list ap;
		va_start(ap, shflag);
		mode = va_arg(ap, int);
		va_end(ap);
	}
	return openMsFlags(filename, flags, mode);
}

int CDECL_VARARG msvcrt__wopen(LPCWSTR filename, int flags, ...) {
	HOST_CONTEXT_GUARD();
	int mode = 0;
	if (flags & MS_O_CREAT) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, int);
		va_end(ap);
	}
	char *narrow = wstr_to_ascii(filename, SIZE_MAX);
	int rc = openMsFlags(narrow, flags, mode);
	free(narrow);
	return rc;
}

int CDECL msvcrt__access(LPCSTR filename, int mode) {
	HOST_CONTEXT_GUARD();
	char *path = files_pathFromWindows(filename);
	int rc = access(path, mode);
	free(path);
	return rc;
}

// Each call allocates a new handle table entry. The entry does not own the fd
// (closeOnDestroy is false), so the entry is never closed and leaks until exit.
HANDLE CDECL msvcrt__get_osfhandle(int fd) {
	HOST_CONTEXT_GUARD();
	int flags = fd >= 0 ? fcntl(fd, F_GETFL) : -1;
	if (flags < 0) {
		errno = EBADF;
		return (HANDLE)-1;
	}
	if (fd <= 2) {
		return (HANDLE)files_getStdHandle((DWORD)(-10 - fd));
	}
	FileObject *obj = FileObject_alloc(ObjectType_File, fd);
	obj->base.closeOnDestroy = false;
	uint32_t access;
	switch (flags & O_ACCMODE) {
	case O_RDONLY:
		access = FILE_GENERIC_READ;
		break;
	case O_WRONLY:
		access = FILE_GENERIC_WRITE;
		break;
	default:
		access = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
		break;
	}
	return Handles_alloc(wibo_handles(), &obj->base.base, access, 0);
}

// The MS _O_* flags have no effect here: the new fd inherits the host file's mode.
int CDECL msvcrt__open_osfhandle(HANDLE osfhandle, int flags) {
	HOST_CONTEXT_GUARD();
	(void)flags;
	ObjectBase *obj = Handles_getWithFlag(wibo_handles(), osfhandle, Of_FsObject, NULL);
	if (!obj || !FsObject_valid((FsObject *)obj)) {
		errno = EBADF;
		return -1;
	}
	return dup(((FsObject *)obj)->fd);
}

// Reads a guest struct _utimbuf (wide=false, 32-bit times) or __utimbuf64 (wide=true).
// A NULL buffer means the current time.
static const struct timespec *utimbufTimes(const void *guest, bool wide, struct timespec ts[2]) {
	if (!guest) {
		return NULL;
	}
	if (wide) {
		const struct {
			int64_t actime;
			int64_t modtime;
		} *ub = guest;
		ts[0].tv_sec = ub->actime;
		ts[0].tv_nsec = 0;
		ts[1].tv_sec = ub->modtime;
		ts[1].tv_nsec = 0;
		return ts;
	}
	const struct {
		int32_t actime;
		int32_t modtime;
	} *ub = guest;
	ts[0].tv_sec = ub->actime;
	ts[0].tv_nsec = 0;
	ts[1].tv_sec = ub->modtime;
	ts[1].tv_nsec = 0;
	return ts;
}

static int utimeImpl(LPCSTR filename, const void *times, bool wide) {
	if (!filename) {
		errno = EINVAL;
		return -1;
	}
	struct timespec ts[2];
	char *path = files_pathFromWindows(filename);
	int rc = utimensat(AT_FDCWD, path, utimbufTimes(times, wide, ts), 0);
	free(path);
	return rc;
}

static int futimeImpl(int fd, const void *times, bool wide) {
	struct timespec ts[2];
	return futimens(fd, utimbufTimes(times, wide, ts));
}

int CDECL msvcrt__utime(LPCSTR filename, const void *times) {
	HOST_CONTEXT_GUARD();
	return utimeImpl(filename, times, false);
}

int CDECL msvcrt__utime64(LPCSTR filename, const void *times) {
	HOST_CONTEXT_GUARD();
	return utimeImpl(filename, times, true);
}

int CDECL msvcrt__futime(int fd, const void *times) {
	HOST_CONTEXT_GUARD();
	return futimeImpl(fd, times, false);
}

int CDECL msvcrt__futime64(int fd, const void *times) {
	HOST_CONTEXT_GUARD();
	return futimeImpl(fd, times, true);
}

int CDECL msvcrt__unlink(LPCSTR filename) {
	HOST_CONTEXT_GUARD();
	char *path = files_pathFromWindows(filename);
	int rc = unlink(path);
	free(path);
	return rc;
}

int CDECL msvcrt__chdir(LPCSTR dirname) {
	HOST_CONTEXT_GUARD();
	char *path = files_pathFromWindows(dirname);
	int rc = chdir(path);
	free(path);
	return rc;
}

int CDECL msvcrt__mkdir(LPCSTR dirname) {
	HOST_CONTEXT_GUARD();
	char *path = files_pathFromWindows(dirname);
	int rc = mkdir(path, 0777);
	free(path);
	return rc;
}

int CDECL msvcrt__rmdir(LPCSTR dirname) {
	HOST_CONTEXT_GUARD();
	char *path = files_pathFromWindows(dirname);
	int rc = rmdir(path);
	free(path);
	return rc;
}

// A NULL buffer asks for a malloc'd result, as in MS _getcwd.
char *CDECL msvcrt__getcwd(char *buf, int size) {
	HOST_CONTEXT_GUARD();
	char host[PATH_MAX];
	if (!getcwd(host, sizeof host)) {
		return NULL;
	}
	char *win = files_pathToWindows(host);
	size_t need = strlen(win) + 1;
	if (!buf) {
		buf = msvcrt_malloc(size > 0 ? (SIZE_T)size : need);
		if (!buf) {
			free(win);
			return NULL;
		}
	} else if ((size_t)size < need) {
		free(win);
		errno = ERANGE;
		return NULL;
	}
	memcpy(buf, win, need);
	free(win);
	return buf;
}

// MS _mktemp: replaces the trailing "XXXXXX" with a name that does not exist yet.
char *CDECL msvcrt__mktemp(char *tmpl) {
	HOST_CONTEXT_GUARD();
	static const char kChars[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	static unsigned int g_tempCounter;
	size_t len = strlen(tmpl);
	if (len < 6 || strcmp(tmpl + len - 6, "XXXXXX") != 0) {
		errno = EINVAL;
		return NULL;
	}
	char *digits = tmpl + len - 6;
	for (int attempt = 0; attempt < 1000; attempt++) {
		unsigned int v = (unsigned int)getpid() * 2654435761u + g_tempCounter++;
		for (int i = 0; i < 6; i++) {
			digits[i] = kChars[v % (sizeof kChars - 1)];
			v /= sizeof kChars - 1;
		}
		char *path = files_pathFromWindows(tmpl);
		int exists = access(path, F_OK) == 0;
		free(path);
		if (!exists) {
			return tmpl;
		}
	}
	tmpl[0] = '\0';
	errno = EEXIST;
	return NULL;
}

void *CDECL msvcrt__wfopen(LPCWSTR filename, LPCWSTR mode) {
	HOST_CONTEXT_GUARD();
	char *nFile = wstr_to_ascii(filename, SIZE_MAX);
	char *nMode = wstr_to_ascii(mode, SIZE_MAX);
	void *rc = msvcrt_fopen(nFile, nMode);
	free(nFile);
	free(nMode);
	return rc;
}

void *CDECL msvcrt__wfreopen(LPCWSTR filename, LPCWSTR mode, void *stream) {
	HOST_CONTEXT_GUARD();
	char *nFile = wstr_to_ascii(filename, SIZE_MAX);
	char *nMode = wstr_to_ascii(mode, SIZE_MAX);
	void *rc = msvcrt_freopen(nFile, nMode, stream);
	free(nFile);
	free(nMode);
	return rc;
}

int CDECL msvcrt__wcreat(LPCWSTR filename, int pmode) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(filename, SIZE_MAX);
	int rc = openMsFlags(narrow, MS_O_CREAT | 1 | MS_O_TRUNC, pmode);
	free(narrow);
	return rc;
}

static LPWSTR widenNumberResult(LPWSTR buf, const char *narrow) {
	size_t len = strlen(narrow);
	for (size_t i = 0; i <= len; i++) {
		buf[i] = (uint16_t)(unsigned char)narrow[i];
	}
	return buf;
}

char *CDECL msvcrt__i64toa(long long value, LPSTR buffer, int radix) {
	HOST_CONTEXT_GUARD();
	if (radix < 2 || radix > 36) {
		errno = EINVAL;
		return NULL;
	}
	int neg = value < 0;
	unsigned long long v = neg ? (unsigned long long)(-(value + 1)) + 1 : (unsigned long long)value;
	char tmp[66];
	int i = 0;
	do {
		unsigned digit = (unsigned)(v % (unsigned long long)radix);
		tmp[i++] = (char)(digit < 10 ? '0' + digit : 'a' + digit - 10);
		v /= (unsigned long long)radix;
	} while (v);
	int k = 0;
	if (neg) {
		buffer[k++] = '-';
	}
	while (i > 0) {
		buffer[k++] = tmp[--i];
	}
	buffer[k] = '\0';
	return buffer;
}

int CDECL msvcrt_system(LPCSTR command) {
	HOST_CONTEXT_GUARD();
	return system(command);
}

LPWSTR CDECL msvcrt__itow(int value, LPWSTR buf, int radix) {
	HOST_CONTEXT_GUARD();
	char narrow[34];
	msvcrt__itoa(value, narrow, radix);
	return widenNumberResult(buf, narrow);
}

// Wide *_s variants. Same error contract as the narrow helpers above;
// size counts wide characters including the NUL.
static int itowSResult(const char *narrow, LPWSTR buffer, SIZE_T size) {
	size_t len = strlen(narrow);
	if (len + 1 > size) {
		if (buffer && size > 0) {
			buffer[0] = L'\0';
		}
		errno = ERANGE;
		return ERANGE;
	}
	widenNumberResult(buffer, narrow);
	return 0;
}

int CDECL msvcrt__itow_s(int value, LPWSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs((LPSTR)buffer, size, radix);
	if (rc) {
		return rc;
	}
	char narrow[34];
	msvcrt__itoa(value, narrow, radix);
	return itowSResult(narrow, buffer, size);
}

int CDECL msvcrt__ltow_s(LONG value, LPWSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs((LPSTR)buffer, size, radix);
	if (rc) {
		return rc;
	}
	char narrow[34];
	msvcrt__ltoa(value, narrow, radix);
	return itowSResult(narrow, buffer, size);
}

int CDECL msvcrt__i64tow_s(long long value, LPWSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs((LPSTR)buffer, size, radix);
	if (rc) {
		return rc;
	}
	char narrow[66];
	msvcrt__i64toa(value, narrow, radix);
	return itowSResult(narrow, buffer, size);
}

int CDECL msvcrt__ui64tow_s(unsigned long long value, LPWSTR buffer, SIZE_T size, int radix) {
	HOST_CONTEXT_GUARD();
	int rc = checkItoaSArgs((LPSTR)buffer, size, radix);
	if (rc) {
		return rc;
	}
	char narrow[66];
	msvcrt__ui64toa(value, narrow, radix);
	return itowSResult(narrow, buffer, size);
}

LPWSTR CDECL msvcrt__ltow(long value, LPWSTR buf, int radix) {
	HOST_CONTEXT_GUARD();
	char narrow[34];
	msvcrt__ltoa(value, narrow, radix);
	return widenNumberResult(buf, narrow);
}

LPWSTR CDECL msvcrt__i64tow(long long value, LPWSTR buf, int radix) {
	HOST_CONTEXT_GUARD();
	char narrow[66];
	msvcrt__i64toa(value, narrow, radix);
	return widenNumberResult(buf, narrow);
}

LPWSTR CDECL msvcrt__ui64tow(unsigned long long value, LPWSTR buf, int radix) {
	HOST_CONTEXT_GUARD();
	char narrow[66];
	msvcrt__ui64toa(value, narrow, radix);
	return widenNumberResult(buf, narrow);
}

double CDECL msvcrt__wtof(LPCWSTR str) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	double v = atof(narrow);
	free(narrow);
	return v;
}

int CDECL msvcrt__wtoi(LPCWSTR str) {
	HOST_CONTEXT_GUARD();
	return (int)msvcrt__wtol(str);
}

long long CDECL msvcrt__wtoi64(LPCWSTR str) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	long long v = strtoll(narrow, NULL, 10);
	free(narrow);
	return v;
}

long CDECL msvcrt__wtol(LPCWSTR str) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	long v = atol(narrow);
	free(narrow);
	return v;
}

void CDECL msvcrt__wsearchenv(LPCWSTR file, LPCWSTR varname, LPWSTR pathbuf) {
	HOST_CONTEXT_GUARD();
	char *nFile = wstr_to_ascii(file, SIZE_MAX);
	char *nVar = wstr_to_ascii(varname, SIZE_MAX);
	char narrow[PATH_MAX];
	msvcrt__searchenv(nFile, nVar, narrow);
	free(nFile);
	free(nVar);
	for (size_t i = 0; i < PATH_MAX - 1 && narrow[i]; i++) {
		pathbuf[i] = (uint16_t)(unsigned char)narrow[i];
		pathbuf[i + 1] = 0;
	}
}

int CDECL msvcrt__wsystem(LPCWSTR command) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(command, SIZE_MAX);
	int rc = msvcrt_system(narrow);
	free(narrow);
	return rc;
}

int CDECL msvcrt__creat(LPCSTR filename, int pmode) {
	HOST_CONTEXT_GUARD();
	return openMsFlags(filename, MS_O_CREAT | 1 | MS_O_TRUNC, pmode);
}

void *CDECL msvcrt__fdopen(int fd, LPCSTR mode) {
	HOST_CONTEXT_GUARD();
	char hostMode[5];
	if (!mode || !hostOpenMode(mode, hostMode) || fd < 0) {
		errno = EINVAL;
		return NULL;
	}
	size_t idx = 3;
	while (idx < MSVCRT_IOB_COUNT && g_hostStreams[idx]) {
		idx++;
	}
	if (idx == MSVCRT_IOB_COUNT) {
		errno = EMFILE;
		return NULL;
	}
	FILE *f = fdopen(fd, hostMode);
	if (!f) {
		return NULL;
	}
	g_hostStreams[idx] = f;
	return g_iob + idx * MSVCRT_FILE_SIZE;
}

void *CDECL msvcrt__wfdopen(int fd, LPCWSTR mode) {
	HOST_CONTEXT_GUARD();
	char *nMode = wstr_to_ascii(mode, SIZE_MAX);
	void *rc = msvcrt__fdopen(fd, nMode);
	free(nMode);
	return rc;
}

LPWSTR CDECL msvcrt__wmktemp(LPWSTR tmpl) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(tmpl, SIZE_MAX);
	char *rc = msvcrt__mktemp(narrow);
	if (!rc) {
		free(narrow);
		return NULL;
	}
	size_t len = strlen(narrow);
	for (size_t i = 0; i <= len; i++) {
		tmpl[i] = (uint16_t)(unsigned char)narrow[i];
	}
	free(narrow);
	return tmpl;
}


// Collapses "." and ".." in an absolute '/'-separated host path.
static char *lexicalNormalize(const char *abs) {
	size_t len = strlen(abs);
	char *out = malloc(len + 2);
	size_t outLen = 0;
	const char *p = abs;
	while (*p) {
		while (*p == '/') {
			p++;
		}
		if (!*p) {
			break;
		}
		const char *end = p;
		while (*end && *end != '/') {
			end++;
		}
		size_t n = (size_t)(end - p);
		if (n == 2 && p[0] == '.' && p[1] == '.') {
			while (outLen && out[outLen - 1] != '/') {
				outLen--;
			}
			if (outLen) {
				outLen--;
			}
		} else if (!(n == 1 && p[0] == '.')) {
			out[outLen++] = '/';
			memcpy(out + outLen, p, n);
			outLen += n;
		}
		p = end;
	}
	if (!outLen) {
		out[outLen++] = '/';
	}
	out[outLen] = '\0';
	return out;
}

char *CDECL msvcrt__fullpath(char *absPath, LPCSTR relPath, SIZE_T maxLength) {
	HOST_CONTEXT_GUARD();
	char *host = files_pathFromWindows(relPath && *relPath ? relPath : ".");
	char *joined;
	if (host[0] == '/') {
		joined = strdup(host);
	} else {
		char cwd[PATH_MAX];
		if (!getcwd(cwd, sizeof cwd)) {
			free(host);
			return NULL;
		}
		joined = malloc(strlen(cwd) + strlen(host) + 2);
		sprintf(joined, "%s/%s", cwd, host);
	}
	free(host);
	char *norm = lexicalNormalize(joined);
	free(joined);
	char *win = files_pathToWindows(norm);
	free(norm);
	size_t winLen = strlen(win);
	char *dst = absPath;
	if (!dst) {
		dst = msvcrt_malloc(winLen + 1);
	} else if (winLen >= maxLength) {
		free(win);
		errno = ERANGE;
		return NULL;
	}
	memcpy(dst, win, winLen + 1);
	free(win);
	return dst;
}

LPWSTR CDECL msvcrt__wfullpath(LPWSTR absPath, LPCWSTR relPath, SIZE_T maxLength) {
	HOST_CONTEXT_GUARD();
	char *narrowRel = wstr_to_ascii(relPath, SIZE_MAX);
	char *narrowAbs = msvcrt__fullpath(NULL, narrowRel, 0);
	free(narrowRel);
	if (!narrowAbs) {
		return NULL;
	}
	size_t len = strlen(narrowAbs);
	LPWSTR wideAbs;
	if (absPath) {
		if (len >= maxLength) {
			// narrowAbs is guest heap memory.
			wibo_heap_guestFree(narrowAbs);
			errno = ERANGE;
			return NULL;
		}
		wideAbs = absPath;
	} else {
		wideAbs = (LPWSTR)wibo_heap_guestMalloc((len + 1) * sizeof(uint16_t));
		if (!wideAbs) {
			wibo_heap_guestFree(narrowAbs);
			return NULL;
		}
	}
	for (size_t i = 0; i <= len; i++) {
		wideAbs[i] = (uint16_t)(unsigned char)narrowAbs[i];
	}
	wibo_heap_guestFree(narrowAbs);
	return wideAbs;
}

// Writes the first match into pathbuf, or an empty string when nothing matches.
void CDECL msvcrt__searchenv(LPCSTR file, LPCSTR varname, LPSTR pathbuf) {
	HOST_CONTEXT_GUARD();
	pathbuf[0] = '\0';
	const char *dirs = getenv(varname);
	if (!dirs) {
		return;
	}
	char *dup = strdup(dirs);
	for (char *dir = strtok(dup, ";"); dir; dir = strtok(NULL, ";")) {
		size_t len = strlen(dir) + strlen(file) + 2;
		char *candidate = malloc(len);
		sprintf(candidate, "%s\\%s", dir, file);
		char *host = files_pathFromWindows(candidate);
		bool found = access(host, F_OK) == 0;
		free(host);
		if (found && strlen(candidate) < 260) {
			strcpy(pathbuf, candidate);
			free(candidate);
			break;
		}
		free(candidate);
	}
	free(dup);
}

// Returns a guest-heap name that does not exist yet, or NULL.
char *CDECL msvcrt__tempnam(LPCSTR dir, LPCSTR prefix) {
	HOST_CONTEXT_GUARD();
	const char *useDir = dir ? dir : ".";
	const char *usePrefix = prefix ? prefix : "";
	for (int attempt = 0; attempt < 1000; attempt++) {
		char name[300];
		snprintf(name, sizeof name, "%s\\%.5s%x", useDir, usePrefix, rand() & 0xffff);
		char *host = files_pathFromWindows(name);
		bool exists = access(host, F_OK) == 0;
		free(host);
		if (!exists) {
			size_t len = strlen(name);
			char *out = msvcrt_malloc(len + 1);
			memcpy(out, name, len + 1);
			return out;
		}
	}
	errno = EEXIST;
	return NULL;
}

// wibo exposes only the C: drive, so other drives fail with EACCES.
int CDECL msvcrt__chdrive(int drive) {
	HOST_CONTEXT_GUARD();
	if (drive == 3 || drive == 'C' || drive == 'c') {
		return 0;
	}
	errno = EACCES;
	return -1;
}

// The Pentium FDIV workaround patch point; this CPU path never needs it.
int CDECL msvcrt__adj_fdiv_r(void) {
	return 0;
}

void CDECL msvcrt__purecall(void) {
	HOST_CONTEXT_GUARD();
	msvcrt__amsg_exit(6025);
}

LPSTR CDECL msvcrt__ultoa(ULONG value, LPSTR str, int radix) {
	HOST_CONTEXT_GUARD();
	static const char kDigits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
	if (radix < 2 || radix > 36) {
		errno = EINVAL;
		return NULL;
	}
	char tmp[33];
	size_t n = 0;
	do {
		tmp[n++] = kDigits[value % (unsigned)radix];
		value /= (unsigned)radix;
	} while (value);
	for (size_t i = 0; i < n; i++) {
		str[i] = tmp[n - 1 - i];
	}
	str[n] = '\0';
	return str;
}

void CDECL msvcrt__tzset(void) {
	HOST_CONTEXT_GUARD();
	tzset();
}

// _exit skips the _onexit table, unlike exit.
void CDECL msvcrt__exit(int code) {
	HOST_CONTEXT_GUARD();
	kernel32_exitInternal((DWORD)code);
}

LONG CDECL msvcrt_time(LONG *out) {
	HOST_CONTEXT_GUARD();
	LONG now = (LONG)time(NULL);
	if (out) {
		*out = now;
	}
	return now;
}

int64_t CDECL msvcrt__time64(int64_t *out) {
	HOST_CONTEXT_GUARD();
	int64_t now = (int64_t)time(NULL);
	if (out) {
		*out = now;
	}
	return now;
}

LPWSTR CDECL msvcrt__wctime(const LONG *t) {
	HOST_CONTEXT_GUARD();
	char *narrow = msvcrt_ctime(t);
	static __thread uint16_t *t_wide;
	if (t_wide) {
		wibo_heap_guestFree(t_wide);
		t_wide = NULL;
	}
	size_t len = strlen(narrow);
	t_wide = (uint16_t *)wibo_heap_guestMalloc((len + 1) * sizeof(uint16_t));
	if (!t_wide) {
		return NULL;
	}
	for (size_t i = 0; i <= len; i++) {
		t_wide[i] = (uint16_t)(unsigned char)narrow[i];
	}
	return t_wide;
}

char *CDECL msvcrt__ui64toa(unsigned long long value, LPSTR buf, int radix) {
	HOST_CONTEXT_GUARD();
	if (radix < 2 || radix > 36) {
		buf[0] = '\0';
		return buf;
	}
	char tmp[66];
	int i = 0;
	if (value == 0) {
		tmp[i++] = '0';
	} else {
		while (value) {
			unsigned digit = (unsigned)(value % (unsigned long long)radix);
			tmp[i++] = (char)(digit < 10 ? '0' + digit : 'a' + digit - 10);
			value /= (unsigned long long)radix;
		}
	}
	for (int k = 0; k < i; k++) {
		buf[k] = tmp[i - 1 - k];
	}
	buf[i] = '\0';
	return buf;
}

LPWSTR CDECL msvcrt_wcsncpy(LPWSTR dest, LPCWSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	for (SIZE_T i = 0; i < count; i++) {
		dest[i] = src[i];
	}
	return dest;
}

int CDECL msvcrt_iswprint(int ch) {
	HOST_CONTEXT_GUARD();
	return iswprint((wint_t)ch);
}

int CDECL msvcrt_towupper(int ch) {
	HOST_CONTEXT_GUARD();
	return towupper((wint_t)ch);
}

int CDECL msvcrt_towlower(int ch) {
	HOST_CONTEXT_GUARD();
	return towlower((wint_t)ch);
}

int CDECL msvcrt_iswalpha(int ch) {
	HOST_CONTEXT_GUARD();
	return iswalpha((wint_t)ch);
}

int CDECL msvcrt_iswdigit(int ch) {
	HOST_CONTEXT_GUARD();
	return iswdigit((wint_t)ch);
}

int CDECL msvcrt_iswspace(int ch) {
	HOST_CONTEXT_GUARD();
	return iswspace((wint_t)ch);
}

int CDECL msvcrt_iswupper(int ch) {
	HOST_CONTEXT_GUARD();
	return iswupper((wint_t)ch);
}

int CDECL msvcrt_iswlower(int ch) {
	HOST_CONTEXT_GUARD();
	return iswlower((wint_t)ch);
}

int CDECL msvcrt_iswalnum(int ch) {
	HOST_CONTEXT_GUARD();
	return iswalnum((wint_t)ch);
}

int CDECL msvcrt_iswcntrl(int ch) {
	HOST_CONTEXT_GUARD();
	return iswcntrl((wint_t)ch);
}

int CDECL msvcrt_iswgraph(int ch) {
	HOST_CONTEXT_GUARD();
	return iswgraph((wint_t)ch);
}

int CDECL msvcrt_iswpunct(int ch) {
	HOST_CONTEXT_GUARD();
	return iswpunct((wint_t)ch);
}

int CDECL msvcrt_iswxdigit(int ch) {
	HOST_CONTEXT_GUARD();
	return iswxdigit((wint_t)ch);
}

int CDECL msvcrt_iswascii(int ch) {
	HOST_CONTEXT_GUARD();
	return ch >= 0 && ch <= 0x7F;
}

int CDECL msvcrt_iswctype(int ch, int desc) {
	HOST_CONTEXT_GUARD();
	unsigned int bits = 0;
	wint_t wc = (wint_t)ch;
	if (iswupper(wc)) {
		bits |= 0x0001;
	}
	if (iswlower(wc)) {
		bits |= 0x0002;
	}
	if (iswdigit(wc)) {
		bits |= 0x0004;
	}
	if (iswspace(wc)) {
		bits |= 0x0008;
	}
	if (iswpunct(wc)) {
		bits |= 0x0010;
	}
	if (iswcntrl(wc)) {
		bits |= 0x0020;
	}
	if (wc == L' ' || wc == L'\t') {
		bits |= 0x0040;
	}
	if (iswxdigit(wc)) {
		bits |= 0x0080;
	}
	if (iswalpha(wc)) {
		bits |= 0x0100;
	}
	return (bits & (unsigned int)desc) != 0 && desc != 0;
}

void CDECL msvcrt__c_exit(void) {
	HOST_CONTEXT_GUARD();
	msvcrt__cexit();
}

// MSVC x86 jmp_buf (_JUMP_BUFFER in SETJMP.H). _setjmp3 is an intrinsic in the
// guest: it stores the caller registers itself, then calls the CRT helper that
// fills Registration/TryLevel/Cookie/UnwindFunc/UnwindData. _setjmp (the
// non-/EH form) fills only Registration and TryLevel. longjmp uses
// UnwindFunc (when Cookie is the _setjmp3 magic) to run the cleanups of the
// frames it skips before landing.
typedef struct {
	uint32_t ebx;
	uint32_t esi;
	uint32_t edi;
	uint32_t ebp;
	uint32_t esp;
	uint32_t eip;
	uint32_t registration;
	uint32_t tryLevel;
	uint32_t cookie;
	uint32_t unwindFunc;
	uint32_t unwindData[6];
} MsJmpBuf;

void CDECL msvcrt__seh_longjmp_unwind(void *context, void *coef) {
	HOST_CONTEXT_GUARD();
	(void)coef;
#if defined(WIBO_GUEST64)
	(void)context;
#else
	// MSVCR70 longjmp unwind notification: context points at the jmp_buf and
	// coef is unused. Unwind every registration above the setjmp frame's.
	MsJmpBuf *jb = (MsJmpBuf *)context;
	kernel32_longjmpUnwind(jb ? jb->registration : 0);
#endif
}

// __CxxLongjmpUnwind (stdcall): run the C++ destructors of the frames a
// longjmp skips. jb->unwindData[0] is the setjmp frame's registration (passed
// by the guest intrinsic as an extra _setjmp3 argument) and jb->tryLevel is
// that frame's saved trylevel. Frames above the target unwind through the
// registration chain; the target frame itself unwinds to its saved state.
// Delay-load helpers. The loader leaves delay IAT slots holding their INT
// values (hint/name RVAs or ordinals). These helpers bind on first call:
// load the DLL, resolve the named/ordinal import, store it in the IAT slot
// and return it. VC6 descriptors (PE32, __delayLoadHelper) carry pointers;
// VC7+ descriptors (__delayLoadHelper2) carry RVAs relative to the image
// holding the descriptor. The 2-form helper also reports through
// NativeHandled that the native (here: this) implementation handled the
// call. Failure raises the VC++ delay-load exception (0xC06D007E module,
// 0xC06D007F procedure) with the DelayLoadInfo pointer as its sole
// argument, matching DELAYHLP.CPP; a handler that continues execution
// resumes here and the helper returns pfnCur (still 0 unless fixed up).
typedef struct {
	uint32_t attributes;
	uint32_t name;
	uint32_t moduleHandle;
	uint32_t importAddressTable;
	uint32_t importNameTable;
	uint32_t boundImportAddressTable;
	uint32_t unloadInformationTable;
	uint32_t timeStamp;
} WiboDelayDescriptor;

typedef struct {
	uint32_t size;
	const void *descriptor;
	void **iatEntry;
	const char *dllName;
	struct {
		int byName;
		union {
			const char *procName;
			uint32_t ordinal;
		};
	} proc;
	void *moduleHandle;
	void *procAddress;
	uint32_t lastError;
} WiboDelayLoadInfo;

static const char *delayDllName(const WiboDelayDescriptor *desc, Executable *image);

// Reads one thunk slot. PE32+ slots are 8 bytes and can hold a full
// 64-bit VA (bound IAT copies) or a 32-bit RVA zero-extended (INT).
// Keep all 64 bits: the value itself decides ordinal vs name below.
static uint64_t delayThunkRead(const void *slot, bool is64) {
	if (is64) {
		uint64_t v;
		memcpy(&v, slot, sizeof(v));
		return v;
	}
	uint32_t v;
	memcpy(&v, slot, sizeof(v));
	return v;
}

static void delayThunkWrite(void *slot, bool is64, uint64_t value) {
	if (is64) {
		memcpy(slot, &value, sizeof(value));
		return;
	}
	uint32_t narrow = (uint32_t)value;
	memcpy(slot, &narrow, sizeof(narrow));
}

// Finds the image that owns a descriptor pointer (for RVA resolution).
static Executable *delayImageFor(const void *descriptor) {
	ModuleInfo *info = wibo_moduleInfoFromAddress((void *)descriptor);
	if (!info) {
		return NULL;
	}
	return info->executable;
}

static const char *delayDllName(const WiboDelayDescriptor *desc, Executable *image) {
	if (desc->attributes & 1) {
		return (const char *)Executable_fromRVA(image, desc->name);
	}
	return (const char *)(uintptr_t)desc->name;
}

// Binds one IAT slot. Returns the resolved address, or NULL after raising
// the delay-load exception (a continuing handler leaves info->procAddress
// as the result, still 0 unless it fixed the slot up).
static void *delayBindOne(WiboDelayDescriptor *desc, Executable *image, bool is64, void *iatEntry) {
	const char *dllName = delayDllName(desc, image);
	const void *intBase = (desc->attributes & 1) ? Executable_fromRVA(image, desc->importNameTable)
												 : (const void *)(uintptr_t)desc->importNameTable;
	const void *iatBase = (desc->attributes & 1) ? Executable_fromRVA(image, desc->importAddressTable)
												 : (const void *)(uintptr_t)desc->importAddressTable;
	size_t slotSize = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
	size_t index = (size_t)((const unsigned char *)iatEntry - (const unsigned char *)iatBase) / slotSize;
	uint64_t intValue = delayThunkRead((const unsigned char *)intBase + index * slotSize, is64);
	bool byOrdinal = (intValue & (is64 ? (UINT64_C(1) << 63) : 0x80000000ull)) != 0;
	uint32_t ordinal = (uint32_t)(intValue & 0xFFFF);
	const char *procName = NULL;
	if (!byOrdinal) {
		uint32_t nameRva = (uint32_t)intValue;
		const unsigned char *namePtr = (desc->attributes & 1)
										   ? (const unsigned char *)Executable_fromRVA(image, nameRva)
										   : (const unsigned char *)(uintptr_t)nameRva;
		// Hint/name entry: u16 hint, then the name.
		procName = (const char *)(namePtr + sizeof(uint16_t));
	}

	WiboDelayLoadInfo info;
	memset(&info, 0, sizeof(info));
	info.size = sizeof(info);
	info.descriptor = desc;
	info.iatEntry = (void **)iatEntry;
	info.dllName = dllName;
	info.proc.byName = !byOrdinal;
	info.proc.procName = procName;
	info.proc.ordinal = ordinal;

	void *moduleSlot = (desc->attributes & 1) ? Executable_fromRVA(image, desc->moduleHandle)
											  : (void *)(uintptr_t)desc->moduleHandle;
	HMODULE module = *(HMODULE *)moduleSlot;
	if (!module) {
		module = LoadLibraryA(dllName);
		if (!module) {
			info.lastError = kernel32_getLastError();
			info.moduleHandle = NULL;
			ULONG_PTR arg = (ULONG_PTR)(uintptr_t)&info;
			RaiseException(0xC06D007E, 0, 1, &arg);
			return info.procAddress;
		}
		*(HMODULE *)moduleSlot = module;
	}
	info.moduleHandle = (void *)(uintptr_t)module;

	void *func;
	if (byOrdinal) {
		func = GetProcAddress(module, (LPCSTR)(uintptr_t)ordinal);
	} else {
		// The INT name is what LINK recorded (decorated on PE32); the
		// DLL export may keep or drop the suffix. Try recorded first,
		// then stripped, the order the loader uses for external DLLs.
		// Resolve through the module table directly: procName points
		// into guest memory, which host string helpers read fine, and
		// the thunked GetProcAddress would re-read it as a guest arg.
		ModuleInfo *modInfo = wibo_moduleInfoFromHandle(module);
		func = wibo_findExportByName(modInfo, procName);
		if (!func) {
			const char *fix = strrchr(procName, '@');
			if (fix && fix != procName && fix[1] && strspn(fix + 1, "0123456789") == strlen(fix + 1)) {
				char *trimmed = xstrndup(procName, (size_t)(fix - procName));
				func = wibo_findExportByName(modInfo, trimmed);
				free(trimmed);
			}
		}
		if (!func) {
			kernel32_setLastError(ERROR_PROC_NOT_FOUND);
		}
	}
	if (!func) {
		info.lastError = kernel32_getLastError();
		ULONG_PTR arg = (ULONG_PTR)(uintptr_t)&info;
		RaiseException(0xC06D007F, 0, 1, &arg);
		return info.procAddress;
	}
	info.procAddress = func;
	delayThunkWrite(iatEntry, is64, (uint64_t)(uintptr_t)func);
	return func;
}

void *WINAPI msvcrt___delayLoadHelper(void *descriptor, void **iatEntry) {
	HOST_CONTEXT_GUARD();
	WiboDelayDescriptor *desc = (WiboDelayDescriptor *)descriptor;
	Executable *image = delayImageFor(descriptor);
	return delayBindOne(desc, image, false, iatEntry);
}

// Public name on both widths: (descriptor, iatEntry). delayimp.lib's
// __delayLoadHelper2 has exactly these two arguments on x64 as well
// (verified by disassembling a delay-linked thunk: only rcx/rdx set).
void *WINAPI msvcrt___delayLoadHelper2(void *descriptor, void **iatEntry) {
	HOST_CONTEXT_GUARD();
	WiboDelayDescriptor *desc = (WiboDelayDescriptor *)descriptor;
	Executable *image = delayImageFor(descriptor);
#if defined(WIBO_GUEST64)
	return delayBindOne(desc, image, true, iatEntry);
#else
	return delayBindOne(desc, image, false, iatEntry);
#endif
}

// Delay directory walk shared by snap-load and unload. The caller
// image is the main module image (delay helpers run in the calling
// guest image; multi-image guests bind through their own descriptors
// on first call, and snap/unload target the main image like
// delayhlp.cpp's __ImageBase scan).
static Executable *delayCallerImage(void) {
	if (wibo_mainModule) {
		return wibo_mainModule->executable;
	}
	return NULL;
}

static const void *delayField(const WiboDelayDescriptor *desc, Executable *image, uint32_t field) {
	if (desc->attributes & 1) {
		return Executable_fromRVA(image, field);
	}
	return (const void *)(uintptr_t)field;
}

// Finds the descriptor for dllName (case-sensitive, as in delayhlp.cpp)
// in image's delay directory. Returns NULL when absent.
static WiboDelayDescriptor *delayFindDescriptor(Executable *image, const char *dllName) {
	if (!image || !image->delayImportDirectoryRVA || !dllName) {
		return NULL;
	}
	WiboDelayDescriptor *desc = (WiboDelayDescriptor *)Executable_fromRVA(image, image->delayImportDirectoryRVA);
	for (;; desc++) {
		if (desc->name == 0 && desc->importAddressTable == 0 && desc->importNameTable == 0 &&
			desc->moduleHandle == 0) {
			return NULL;
		}
		const char *name = delayDllName(desc, image);
		if (name && strcmp(name, dllName) == 0) {
			return desc;
		}
	}
}

// Number of IAT slots for a descriptor (INT entries before the zero).
static size_t delaySlotCount(const WiboDelayDescriptor *desc, Executable *image, bool is64) {
	const void *intBase = delayField(desc, image, desc->importNameTable);
	size_t slotSize = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
	size_t count = 0;
	while (delayThunkRead((const unsigned char *)intBase + count * slotSize, is64) != 0) {
		count++;
		if (count > 65536) {
			break;
		}
	}
	return count;
}

static bool delayUnloadDescriptor(WiboDelayDescriptor *desc, Executable *image, bool is64) {
	if (!desc->unloadInformationTable) {
		return false;
	}
	void *moduleSlot = (void *)delayField(desc, image, desc->moduleHandle);
	HMODULE module = moduleSlot ? *(HMODULE *)moduleSlot : (HMODULE)0;
	if (!module) {
		return false;
	}
	void *iatBase = (void *)delayField(desc, image, desc->importAddressTable);
	const void *unloadBase = delayField(desc, image, desc->unloadInformationTable);
	size_t slotSize = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
	size_t count = delaySlotCount(desc, image, is64);
	for (size_t i = 0; i < count; i++) {
		uint64_t value = delayThunkRead((const unsigned char *)unloadBase + i * slotSize, is64);
		delayThunkWrite((unsigned char *)iatBase + i * slotSize, is64, value);
	}
	if (moduleSlot) {
		memset(moduleSlot, 0, sizeof(HMODULE));
	}
	FreeLibrary(module);
	return true;
}

static int delayUnloadByName(const char *dllName) {
	Executable *image = delayCallerImage();
	WiboDelayDescriptor *desc = delayFindDescriptor(image, dllName);
	if (!desc) {
		return 0;
	}
#if defined(WIBO_GUEST64)
	return delayUnloadDescriptor(desc, image, true) ? 1 : 0;
#else
	return delayUnloadDescriptor(desc, image, false) ? 1 : 0;
#endif
}

// Unload resets IAT slots from the unload IAT and frees the library.
// The PE mapping stays resident in wibo (see docs); DllMain detach
// runs through FreeLibrary and the next delay call rebinds.
int WINAPI msvcrt___FUnloadDelayLoadedDLL(const char *dllName) {
	HOST_CONTEXT_GUARD();
	return delayUnloadByName(dllName);
}

int WINAPI msvcrt___FUnloadDelayLoadedDLL2(const char *dllName) {
	HOST_CONTEXT_GUARD();
	return delayUnloadByName(dllName);
}

int WINAPI msvcrt___HrLoadAllImportsForDll(const char *dllName) {
	HOST_CONTEXT_GUARD();
	Executable *image = delayCallerImage();
	WiboDelayDescriptor *desc = delayFindDescriptor(image, dllName);
	if (!desc) {
		kernel32_setLastError(ERROR_MOD_NOT_FOUND);
		return (int)(0x80070000u | ERROR_MOD_NOT_FOUND);
	}
#if defined(WIBO_GUEST64)
	const bool is64 = true;
#else
	const bool is64 = false;
#endif
	void *iatBase = (void *)delayField(desc, image, desc->importAddressTable);
	size_t slotSize = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
	size_t count = delaySlotCount(desc, image, is64);
	for (size_t i = 0; i < count; i++) {
		delayBindOne(desc, image, is64, (unsigned char *)iatBase + i * slotSize);
	}
	return 0;
}

void WINAPI msvcrt___CxxLongjmpUnwind(void *buf) {
	HOST_CONTEXT_GUARD();
#if defined(WIBO_GUEST64)
	(void)buf;
#else
	MsJmpBuf *jb = (MsJmpBuf *)buf;
	if (!jb) {
		return;
	}
	uint32_t target = jb->unwindData[0] ? jb->unwindData[0] : jb->registration;
	// UnwindData[0] is only meaningful when the guest passed an extra
	// registration argument (init >= 1 with args present). Anything that is
	// not a live registration frame on the chain falls back to Registration.
	if (target && target != 0xFFFFFFFFu) {
		uint32_t frame = (uint32_t)currentThreadTeb->Tib.ExceptionList;
		bool onChain = false;
		for (int depth = 0; frame != 0xFFFFFFFFu && frame != 0 && depth < 65536; depth++) {
			if (frame == target) { onChain = true; break; }
			frame = *(const uint32_t *)(uintptr_t)frame;
		}
		if (!onChain) {
			target = jb->registration;
		}
	}
	kernel32_longjmpUnwind(target);
	if (target && target != 0xFFFFFFFFu) {
		// The setjmp frame stays live: restore its saved trylevel without
		// running its own destructors. Crossed frames already unwound via
		// the chain walk above (EH3 __finally scopes and C++ actions).
		if (cxxFuncInfo(target)) {
			*(int32_t *)(uintptr_t)(target + kCxxTryLevelOffset) = (int32_t)jb->tryLevel;
		}
		currentThreadTeb->Tib.ExceptionList = target;
	}
#endif
}

int CDECL_VARARG msvcrt__wsopen(LPCWSTR filename, int flags, int shflag, ...) {
	HOST_CONTEXT_GUARD();
	(void)shflag;
	int mode = 0;
	if (flags & MS_O_CREAT) {
		va_list ap;
		va_start(ap, shflag);
		mode = va_arg(ap, int);
		va_end(ap);
	}
	char *narrow = wstr_to_ascii(filename, SIZE_MAX);
	int rc = openMsFlags(narrow, flags, mode);
	free(narrow);
	return rc;
}

void *CDECL msvcrt__wfsopen(LPCWSTR filename, LPCWSTR mode, int shflag) {
	HOST_CONTEXT_GUARD();
	(void)shflag;
	char *nFile = wstr_to_ascii(filename, SIZE_MAX);
	char *nMode = wstr_to_ascii(mode, SIZE_MAX);
	void *rc = msvcrt_fopen(nFile, nMode);
	free(nFile);
	free(nMode);
	return rc;
}

int CDECL msvcrt__putwch(int ch) {
	HOST_CONTEXT_GUARD();
	return fputc(ch & 0xFF, stdout) == EOF ? EOF : (ch & 0xFFFF);
}

int CDECL msvcrt__cputws(LPCWSTR buf) {
	HOST_CONTEXT_GUARD();
	if (!buf) {
		return EOF;
	}
	for (size_t i = 0; buf[i]; i++) {
		if (fputc(buf[i] & 0xFF, stdout) == EOF) {
			return EOF;
		}
	}
	return fputc('\n', stdout) == EOF ? EOF : 0;
}

int CDECL msvcrt_clock(void) {
	HOST_CONTEXT_GUARD();
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int)((ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL) & 0x7FFFFFFFLL);
}

void CDECL msvcrt__resetstkoflw(void) {
	HOST_CONTEXT_GUARD();
	// No stack probe state is tracked for guest code.
}

LPWSTR CDECL msvcrt__ultow(unsigned long value, LPWSTR buf, int radix) {
	HOST_CONTEXT_GUARD();
	char narrow[34];
	msvcrt__ultoa(value, narrow, radix);
	size_t len = strlen(narrow);
	for (size_t i = 0; i <= len; i++) {
		buf[i] = (uint16_t)(unsigned char)narrow[i];
	}
	return buf;
}

#if defined(WIBO_GUEST64)
// PE32+ jmp_buf (_JUMP_BUFFER): callee-saved registers, then rsp/rip of the
// continuation, plus the frame registration used by EH cleanups on longjmp.
// Wine/NTDLL _setjmp layout: [0]=registration argument, then callee-saved
// registers with rsp at +0x10 and the continuation rip at +0x50.
typedef struct {
	uint64_t registration;
	uint64_t rbx;
	uint64_t rsp;
	uint64_t rbp;
	uint64_t rsi;
	uint64_t rdi;
	uint64_t r12;
	uint64_t r13;
	uint64_t r14;
	uint64_t r15;
	uint64_t rip;
	uint64_t tryLevel;
	uint64_t cookie;
	uint64_t unwindFunc;
	uint64_t unwindData[6];
} MsJmpBuf64;

static void setjmp64Capture(void *buf, void *registrationArg) {
	MsJmpBuf64 *jb = (MsJmpBuf64 *)buf;
	WiboWin64Context ctx;
	memset(&ctx, 0, sizeof(ctx));
	if (!kernel32_guestCallerContext64(&ctx)) {
		memset(jb, 0, sizeof(*jb));
		return;
	}
	jb->rbx = ctx.Rbx;
	jb->rbp = ctx.Rbp;
	jb->rsi = ctx.Rsi;
	jb->rdi = ctx.Rdi;
	jb->r12 = ctx.R12;
	jb->r13 = ctx.R13;
	jb->r14 = ctx.R14;
	jb->r15 = ctx.R15;
	// guestCallContext sets Rsp just past the call record, which already
	// points past the return address the call pushed. Resuming there is
	// exactly the state just after _setjmp returns.
	jb->rsp = ctx.Rsp;
	jb->rip = ctx.Rip;
	jb->registration = registrationArg ? (uint64_t)(uintptr_t)registrationArg : 0;
	jb->tryLevel = 0;
	jb->cookie = 0x56433230ull;
	jb->unwindFunc = 0;
	memset(jb->unwindData, 0, sizeof jb->unwindData);
}

int CDECL msvcrt__setjmp(void *buf) {
	HOST_CONTEXT_GUARD();
	setjmp64Capture(buf, NULL);
	return 0;
}

int CDECL msvcrt__setjmpex(void *buf, void *registration) {
	HOST_CONTEXT_GUARD();
	setjmp64Capture(buf, registration);
	return 0;
}
#else
// PE32 guests never call the PE32+ forms, but the generated thunks reference
// both symbols on every build. Provide inert stubs there.
int CDECL msvcrt__setjmp(void *buf) {
	(void)buf;
	return 0;
}

int CDECL msvcrt__setjmpex(void *buf, void *registration) {
	(void)buf;
	(void)registration;
	return 0;
}
#endif

int CDECL msvcrt__setjmp3(void *buf, int init) {
	HOST_CONTEXT_GUARD();
#if defined(WIBO_GUEST64)
	(void)buf;
	(void)init;
	return 0;
#else
	MsJmpBuf *jb = (MsJmpBuf *)buf;
	kernel32_guestCallerRegs(&jb->ebx, &jb->esi, &jb->edi, &jb->ebp, &jb->eip, &jb->esp, 8);
	jb->registration = currentThreadTeb->Tib.ExceptionList;
	jb->tryLevel = 0xFFFFFFFFu;
	jb->cookie = 0x56433230u;
	jb->unwindFunc = (uint32_t)(uintptr_t)msvcrtThunkByName("__CxxLongjmpUnwind");
	memset(jb->unwindData, 0, sizeof jb->unwindData);
	if (init > 0) {
		// Extra arguments the guest intrinsic pushed past (buf, init) are still
		// on the guest stack above the captured esp: [esp+8] is the first of
		// them (the setjmp frame's registration), [esp+12] the next.
		const uint32_t *extra = (const uint32_t *)(uintptr_t)(jb->esp + 8);
		jb->unwindData[0] = extra[0];
		jb->unwindData[1] = jb->registration;
		if (init > 1) {
			jb->tryLevel = extra[1];
		}
		for (int i = 2; i < init && i < 6; i++) {
			jb->unwindData[i] = extra[i];
		}
	} else if (jb->registration && jb->registration != 0xFFFFFFFFu) {
		jb->tryLevel = *(const uint32_t *)(uintptr_t)(jb->registration + 12);
		jb->unwindData[1] = jb->registration;
	}
	return 0;
#endif
}

int CDECL msvcrt_longjmp(void *buf, int value) {
	HOST_CONTEXT_GUARD();
#if defined(WIBO_GUEST64)
	const MsJmpBuf64 *jb = (const MsJmpBuf64 *)buf;
	if (jb->registration) {
		// EH-compiler shape (Wine NTDLL_longjmp): [0] is the target frame's
		// establisher and [0x50] the continuation. Unwind cleanups above it,
		// then land on the captured context regardless of unwind success.
		kernel32_longjmpUnwind64(jb->registration);
	}
	WiboWin64Context ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.ContextFlags = CONTEXT_AMD64_CONTROL | CONTEXT_AMD64_INTEGER;
	ctx.Rip = jb->rip;
	ctx.Rsp = jb->rsp;
	ctx.Rbp = jb->rbp;
	ctx.Rbx = jb->rbx;
	ctx.Rsi = jb->rsi;
	ctx.Rdi = jb->rdi;
	ctx.R12 = jb->r12;
	ctx.R13 = jb->r13;
	ctx.R14 = jb->r14;
	ctx.R15 = jb->r15;
	ctx.Rax = value ? (uint64_t)(uint32_t)value : 1;
	kernel32_landAt64(&ctx);
	_exit(1);
#else
	MsJmpBuf *jb = (MsJmpBuf *)buf;
	uint32_t eax = value ? (uint32_t)value : 1;
	if (jb->cookie == 0x56433230u && jb->unwindFunc) {
		// _setjmp3 buffer: run the cleanups of the frames being skipped, as
		// the MS CRT does before landing. Plain _setjmp buffers have no
		// cookie and skip straight to the landing.
		MSVCRT_LONGJMP_UNWIND_FN unwind = (MSVCRT_LONGJMP_UNWIND_FN)(uintptr_t)jb->unwindFunc;
		call_MSVCRT_LONGJMP_UNWIND_FN(unwind, buf);
	}
	kernel32_landAt(jb->esp, jb->ebp, jb->eip, eax);
	return 0;
#endif
}

int CDECL msvcrt__vscprintf(LPCSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	OutBuf o = {0};
	formatMs(&o, format, &src);
	int n = (int)o.len;
	free(o.data);
	return n;
}

int CDECL msvcrt__vscwprintf(LPCWSTR format, void *ap) {
	HOST_CONTEXT_GUARD();
	ArgSource src = {.host = NULL, .ms = ap};
	src.wideFmt = 1;
	char *narrowFmt = wstr_to_ascii(format, SIZE_MAX);
	OutBuf o = {0};
	formatMs(&o, narrowFmt, &src);
	free(narrowFmt);
	int n = (int)o.len;
	free(o.data);
	return n;
}

LPWSTR CDECL msvcrt_wcsncat(LPWSTR dest, LPCWSTR src, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	size_t dlen = wstrlen(dest);
	size_t i = 0;
	while (i < count && src[i]) {
		dest[dlen + i] = src[i];
		i++;
	}
	dest[dlen + i] = 0;
	return dest;
}

int CDECL msvcrt__wcsnicmp(LPCWSTR a, LPCWSTR b, SIZE_T count) {
	HOST_CONTEXT_GUARD();
	for (SIZE_T i = 0; i < count; i++) {
		int ca = a[i] ? towlower(a[i]) : 0;
		int cb = b[i] ? towlower(b[i]) : 0;
		if (ca != cb) {
			return ca - cb;
		}
		if (!a[i]) {
			break;
		}
	}
	return 0;
}

long CDECL msvcrt_wcstol(LPCWSTR str, LPWSTR *end, int radix) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	char *localEnd = NULL;
	bool overflow;
	LONG value = strtolClamped(narrow, &localEnd, radix, &overflow);
	if (overflow) {
		errno = ERANGE;
	}
	if (end) {
		*end = (LPWSTR)(str + (narrow ? (size_t)(localEnd - narrow) : 0));
	}
	free(narrow);
	return value;
}

ULONG CDECL msvcrt_wcstoul(LPCWSTR str, LPWSTR *end, int radix) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(str, SIZE_MAX);
	char *localEnd = NULL;
	unsigned long long value = strtoull(narrow, &localEnd, radix);
	if (value > 0xFFFFFFFFull) {
		errno = ERANGE;
		value = 0xFFFFFFFFull;
	}
	if (end) {
		*end = (LPWSTR)(str + (narrow ? (size_t)(localEnd - narrow) : 0));
	}
	free(narrow);
	return (ULONG)value;
}

int CDECL msvcrt_isupper(int ch) {
	HOST_CONTEXT_GUARD();
	return isupper(ch);
}

int CDECL msvcrt_islower(int ch) {
	HOST_CONTEXT_GUARD();
	return islower(ch);
}

static uint16_t *guestWideStringCopy(const char *s) {
	size_t len = strlen(s);
	uint16_t *copy = (uint16_t *)wibo_heap_guestMalloc((len + 1) * sizeof(uint16_t));
	if (!copy) {
		return NULL;
	}
	for (size_t i = 0; i <= len; i++) {
		copy[i] = (uint16_t)(unsigned char)s[i];
	}
	return copy;
}

static GUEST_PTR guestWideStringArray(char **items) {
	size_t count = 0;
	while (items[count]) {
		count++;
	}
	GUEST_PTR *out = (GUEST_PTR *)wibo_heap_guestMalloc((count + 1) * sizeof *out);
	if (!out) {
		return GUEST_NULL;
	}
	for (size_t i = 0; i < count; i++) {
		out[i] = toGuestPtr(guestWideStringCopy(items[i]));
	}
	out[count] = GUEST_NULL;
	return toGuestPtr(out);
}

static GUEST_PTR g_winitenv;

GUEST_PTR *CDECL msvcrt___p___winitenv(void) {
	HOST_CONTEXT_GUARD();
	if (!g_winitenv) {
		g_winitenv = guestWideStringArray(environ);
	}
	return &g_winitenv;
}

int CDECL msvcrt___wgetmainargs(int *argc, LPWSTR **argv, LPWSTR *env, int useGlob, void *startupInfo) {
	HOST_CONTEXT_GUARD();
	(void)useGlob;
	(void)startupInfo;
	if (argc) {
		*argc = wibo_argc;
	}
	if (argv) {
		*(GUEST_PTR *)argv = guestWideStringArray(wibo_argv);
	}
	if (env) {
		*(GUEST_PTR *)env = *msvcrt___p___winitenv();
	}
	return 0;
}

char *CDECL msvcrt___unDNameEx(char *output, const char *name, int maxLen, void *alloc, void *freeFn, void *unknown,
							   unsigned short flags) {
	(void)unknown;
	return msvcrt___unDName(output, name, maxLen, alloc, freeFn, flags);
}

LPSTR CDECL msvcrt_ctime(const LONG *t) {
	HOST_CONTEXT_GUARD();
	time_t v = (time_t)*t;
	const char *text = ctime(&v);
#ifdef WIBO_GUEST64
	return (LPSTR)text;
#else
	static __thread char *t_text;
	refillGuestSlot(&t_text, text);
	return t_text;
#endif
}

// Matches the MS struct _timeb layout: 32-bit time, millisecond count, zone in
// minutes west of UTC, and a DST flag.
typedef struct {
	LONG time;
	unsigned short millitm;
	short timezone;
	short dstflag;
} MsTimeb;

void CDECL msvcrt__ftime(void *tb) {
	HOST_CONTEXT_GUARD();
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	time_t sec = ts.tv_sec;
	struct tm local;
	localtime_r(&sec, &local);
	MsTimeb *out = tb;
	out->time = (LONG)sec;
	out->millitm = (unsigned short)(ts.tv_nsec / 1000000);
	out->timezone = (short)(-(local.tm_gmtoff / 60));
	out->dstflag = local.tm_isdst > 0;
}

LPSTR CDECL msvcrt__strdate(LPSTR buf) {
	HOST_CONTEXT_GUARD();
	time_t now = time(NULL);
	struct tm local;
	localtime_r(&now, &local);
	strftime(buf, 9, "%m/%d/%y", &local);
	return buf;
}

LPSTR CDECL msvcrt__strtime(LPSTR buf) {
	HOST_CONTEXT_GUARD();
	time_t now = time(NULL);
	struct tm local;
	localtime_r(&now, &local);
	strftime(buf, 9, "%H:%M:%S", &local);
	return buf;
}

// Matches the MS struct _stat layout (36 bytes) used by _stat and _fstat.
typedef struct {
	unsigned int dev;
	unsigned short ino;
	unsigned short mode;
	short nlink;
	short uid;
	short gid;
	unsigned int rdev;
	LONG size;
	LONG atime;
	LONG mtime;
	LONG ctime;
} MsStat;

static void fillMsStat(MsStat *out, const struct stat *st) {
	out->dev = (unsigned int)st->st_dev;
	out->ino = (unsigned short)st->st_ino;
	out->mode = (unsigned short)st->st_mode;
	out->nlink = (short)st->st_nlink;
	out->uid = (short)st->st_uid;
	out->gid = (short)st->st_gid;
	out->rdev = (unsigned int)st->st_rdev;
	out->size = (LONG)st->st_size;
	out->atime = (LONG)st->st_atime;
	out->mtime = (LONG)st->st_mtime;
	out->ctime = (LONG)st->st_ctime;
}

int CDECL msvcrt__stat(LPCSTR path, void *buf) {
	HOST_CONTEXT_GUARD();
	char *host = files_pathFromWindows(path);
	struct stat st;
	int ret = stat(host, &st);
	free(host);
	if (ret == 0) {
		fillMsStat(buf, &st);
	}
	return ret;
}

int CDECL msvcrt__fstat(int fd, void *buf) {
	HOST_CONTEXT_GUARD();
	struct stat st;
	int ret = fstat(fd, &st);
	if (ret == 0) {
		fillMsStat(buf, &st);
	}
	return ret;
}

// struct _stat64 has 64-bit size and times, each 8-byte aligned, so st_size is at offset 24 and the
// struct is 56 bytes for both PE32 and PE32+ (checked against MinGW i686 and x86_64 layouts).
// Fields are written by offset to avoid depending on host struct layout.
#define MS_STAT64_SIZE_OFF 24
#define MS_STAT64_BYTES (MS_STAT64_SIZE_OFF + 32)

static void fillMsStat64(void *guest, const struct stat *st) {
	uint8_t *out = guest;
	memset(out, 0, MS_STAT64_BYTES);
	uint32_t dev = (uint32_t)st->st_dev;
	uint16_t ino = (uint16_t)st->st_ino;
	uint16_t mode = (uint16_t)st->st_mode;
	int16_t nlink = (int16_t)st->st_nlink;
	int16_t uid = (int16_t)st->st_uid;
	int16_t gid = (int16_t)st->st_gid;
	uint32_t rdev = (uint32_t)st->st_rdev;
	int64_t size = (int64_t)st->st_size;
	int64_t atime = (int64_t)st->st_atime;
	int64_t mtime = (int64_t)st->st_mtime;
	int64_t ctime = (int64_t)st->st_ctime;
	memcpy(out + 0, &dev, 4);
	memcpy(out + 4, &ino, 2);
	memcpy(out + 6, &mode, 2);
	memcpy(out + 8, &nlink, 2);
	memcpy(out + 10, &uid, 2);
	memcpy(out + 12, &gid, 2);
	memcpy(out + 16, &rdev, 4);
	memcpy(out + MS_STAT64_SIZE_OFF, &size, 8);
	memcpy(out + MS_STAT64_SIZE_OFF + 8, &atime, 8);
	memcpy(out + MS_STAT64_SIZE_OFF + 16, &mtime, 8);
	memcpy(out + MS_STAT64_SIZE_OFF + 24, &ctime, 8);
}

int CDECL msvcrt__stat64(LPCSTR path, void *buf) {
	HOST_CONTEXT_GUARD();
	char *host = files_pathFromWindows(path);
	struct stat st;
	int ret = stat(host, &st);
	free(host);
	if (ret == 0) {
		fillMsStat64(buf, &st);
	}
	return ret;
}

int CDECL msvcrt__fstat64(int fd, void *buf) {
	HOST_CONTEXT_GUARD();
	struct stat st;
	int ret = fstat(fd, &st);
	if (ret == 0) {
		fillMsStat64(buf, &st);
	}
	return ret;
}

// Matches the MS struct _finddata_t layout (280 bytes).
typedef struct {
	unsigned int attrib;
	LONG timeCreate;
	LONG timeAccess;
	LONG timeWrite;
	unsigned int size;
	char name[260];
} MsFinddata;

#define MSVCRT_FIND_SLOTS 32

typedef struct {
	DIR *dir;
	char *dirPath;
	char *pattern;
} FindSlot;

static FindSlot g_findSlots[MSVCRT_FIND_SLOTS];
static pthread_mutex_t g_findLock = PTHREAD_MUTEX_INITIALIZER;

static void closeFindSlot(int slot) {
	closedir(g_findSlots[slot].dir);
	free(g_findSlots[slot].dirPath);
	free(g_findSlots[slot].pattern);
	g_findSlots[slot].dir = NULL;
}

// Caller holds g_findLock.
static int findNextLocked(int slot, MsFinddata *out) {
	FindSlot *s = &g_findSlots[slot];
	struct dirent *ent;
	while ((ent = readdir(s->dir))) {
		if (fnmatch(s->pattern, ent->d_name, 0) != 0) {
			continue;
		}
		memset(out, 0, sizeof *out);
		strncpy(out->name, ent->d_name, sizeof out->name - 1);
		out->attrib = 0x20;
		size_t pathLen = strlen(s->dirPath) + strlen(ent->d_name) + 2;
		char *full = malloc(pathLen);
		sprintf(full, "%s/%s", s->dirPath, ent->d_name);
		struct stat st;
		if (stat(full, &st) == 0) {
			out->attrib = S_ISDIR(st.st_mode) ? 0x10 : 0x20;
			if (!(st.st_mode & S_IWUSR)) {
				out->attrib |= 0x01;
			}
			out->timeCreate = (LONG)st.st_ctime;
			out->timeAccess = (LONG)st.st_atime;
			out->timeWrite = (LONG)st.st_mtime;
			out->size = (unsigned int)st.st_size;
		}
		free(full);
		return 0;
	}
	errno = ENOENT;
	return -1;
}

LONG CDECL msvcrt__findfirst(LPCSTR spec, void *out) {
	HOST_CONTEXT_GUARD();
	char *host = files_pathFromWindows(spec);
	char *slash = strrchr(host, '/');
	char *dirPath;
	char *pattern;
	if (!slash) {
		dirPath = strdup(".");
		pattern = strdup(host);
	} else {
		dirPath = slash == host ? strdup("/") : strndup(host, (size_t)(slash - host));
		pattern = strdup(slash + 1);
	}
	free(host);
	DIR *dir = opendir(dirPath);
	if (!dir) {
		free(dirPath);
		free(pattern);
		errno = ENOENT;
		return -1;
	}
	pthread_mutex_lock(&g_findLock);
	int slot = 0;
	while (slot < MSVCRT_FIND_SLOTS && g_findSlots[slot].dir) {
		slot++;
	}
	if (slot == MSVCRT_FIND_SLOTS) {
		pthread_mutex_unlock(&g_findLock);
		closedir(dir);
		free(dirPath);
		free(pattern);
		errno = EMFILE;
		return -1;
	}
	g_findSlots[slot].dir = dir;
	g_findSlots[slot].dirPath = dirPath;
	g_findSlots[slot].pattern = pattern;
	if (findNextLocked(slot, out) != 0) {
		closeFindSlot(slot);
		pthread_mutex_unlock(&g_findLock);
		return -1;
	}
	pthread_mutex_unlock(&g_findLock);
	return slot;
}

static void narrowToWideStringBuf(LPWSTR dst, const char *src, size_t maxChars) {
	size_t i = 0;
	while (i + 1 < maxChars && src[i]) {
		dst[i] = (uint16_t)(unsigned char)src[i];
		i++;
	}
	dst[i] = 0;
}

static void convertFindDataWide(void *wideOut, const void *narrowOut) {
	const MsFinddata *n = (const MsFinddata *)narrowOut;
	memset(wideOut, 0, sizeof(MsFinddata) + 260 * sizeof(uint16_t));
	memcpy(wideOut, narrowOut, offsetof(MsFinddata, name));
	narrowToWideStringBuf((LPWSTR)((char *)wideOut + offsetof(MsFinddata, name)), n->name, 260);
}

LONG CDECL msvcrt__wfindfirst(LPCWSTR spec, void *out) {
	HOST_CONTEXT_GUARD();
	char *narrowSpec = wstr_to_ascii(spec, SIZE_MAX);
	unsigned char tmp[280];
	LONG handle = msvcrt__findfirst(narrowSpec, tmp);
	free(narrowSpec);
	if (handle < 0) {
		return -1;
	}
	convertFindDataWide(out, tmp);
	return handle;
}

LONG CDECL msvcrt__wfindfirst64(LPCWSTR spec, void *out) { return msvcrt__wfindfirst(spec, out); }

int CDECL msvcrt__wfindnext(LONG handle, void *out) {
	HOST_CONTEXT_GUARD();
	unsigned char tmp[280];
	int rc = msvcrt__findnext(handle, tmp);
	if (rc != 0) {
		return rc;
	}
	convertFindDataWide(out, tmp);
	return 0;
}

int CDECL msvcrt__wfindnext64(LONG handle, void *out) { return msvcrt__wfindnext(handle, out); }

int CDECL msvcrt__waccess(LPCWSTR filename, int mode) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(filename, SIZE_MAX);
	int rc = msvcrt__access(narrow, mode);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wchdir(LPCWSTR dirname) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(dirname, SIZE_MAX);
	int rc = msvcrt__chdir(narrow);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wmkdir(LPCWSTR dirname) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(dirname, SIZE_MAX);
	int rc = msvcrt__mkdir(narrow);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wrmdir(LPCWSTR dirname) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(dirname, SIZE_MAX);
	int rc = msvcrt__rmdir(narrow);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wremove(LPCWSTR path) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(path, SIZE_MAX);
	int rc = msvcrt_remove(narrow);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wrename(LPCWSTR oldName, LPCWSTR newName) {
	HOST_CONTEXT_GUARD();
	char *from = wstr_to_ascii(oldName, SIZE_MAX);
	char *to = wstr_to_ascii(newName, SIZE_MAX);
	int rc = msvcrt_rename(from, to);
	free(from);
	free(to);
	return rc;
}

int CDECL msvcrt__wunlink(LPCWSTR filename) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(filename, SIZE_MAX);
	int rc = msvcrt__unlink(narrow);
	free(narrow);
	return rc;
}

LPWSTR CDECL msvcrt__wgetcwd(LPWSTR buf, int size) {
	HOST_CONTEXT_GUARD();
	char narrowBuf[PATH_MAX];
	char *rc = msvcrt__getcwd(narrowBuf, sizeof(narrowBuf));
	if (!rc) {
		return NULL;
	}
	size_t len = strlen(narrowBuf);
	if (buf) {
		if ((int)len + 1 > size) {
			errno = ERANGE;
			return NULL;
		}
		for (size_t i = 0; i <= len; i++) {
			buf[i] = (uint16_t)(unsigned char)narrowBuf[i];
		}
		return buf;
	}
	LPWSTR wide = (LPWSTR)wibo_heap_guestMalloc((len + 1) * sizeof(uint16_t));
	if (!wide) {
		return NULL;
	}
	for (size_t i = 0; i <= len; i++) {
		wide[i] = (uint16_t)(unsigned char)narrowBuf[i];
	}
	return wide;
}

int CDECL msvcrt__wutime(LPCWSTR filename, const void *times) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(filename, SIZE_MAX);
	int rc = msvcrt__utime(narrow, times);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wutime64(LPCWSTR filename, const void *times) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(filename, SIZE_MAX);
	int rc = msvcrt__utime64(narrow, times);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wstat(LPCWSTR path, void *buf) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(path, SIZE_MAX);
	int rc = msvcrt__stat(narrow, buf);
	free(narrow);
	return rc;
}

int CDECL msvcrt__wstat64(LPCWSTR path, void *buf) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(path, SIZE_MAX);
	int rc = msvcrt__stat64(narrow, buf);
	free(narrow);
	return rc;
}

void CDECL msvcrt__wsplitpath(LPCWSTR path, LPWSTR drive, LPWSTR dir, LPWSTR fname, LPWSTR ext) {
	HOST_CONTEXT_GUARD();
	char *narrowPath = wstr_to_ascii(path, SIZE_MAX);
	char bufDrive[4], bufDir[PATH_MAX], bufFname[512], bufExt[512];
	msvcrt__splitpath(narrowPath, drive ? bufDrive : NULL, dir ? bufDir : NULL, fname ? bufFname : NULL, ext ? bufExt : NULL);
	free(narrowPath);
	if (drive) {
		narrowToWideStringBuf(drive, bufDrive, 4);
	}
	if (dir) {
		narrowToWideStringBuf(dir, bufDir, PATH_MAX);
	}
	if (fname) {
		narrowToWideStringBuf(fname, bufFname, 512);
	}
	if (ext) {
		narrowToWideStringBuf(ext, bufExt, 512);
	}
}

void CDECL msvcrt__wmakepath(LPWSTR path, LPCWSTR drive, LPCWSTR dir, LPCWSTR fname, LPCWSTR ext) {
	HOST_CONTEXT_GUARD();
	char *nDrive = drive ? wstr_to_ascii(drive, SIZE_MAX) : NULL;
	char *nDir = dir ? wstr_to_ascii(dir, SIZE_MAX) : NULL;
	char *nFname = fname ? wstr_to_ascii(fname, SIZE_MAX) : NULL;
	char *nExt = ext ? wstr_to_ascii(ext, SIZE_MAX) : NULL;
	char narrowPath[PATH_MAX];
	msvcrt__makepath(narrowPath, nDrive, nDir, nFname, nExt);
	free(nDrive);
	free(nDir);
	free(nFname);
	free(nExt);
	narrowToWideStringBuf(path, narrowPath, PATH_MAX);
}

int CDECL msvcrt__wchmod(LPCWSTR path, int mode) {
	HOST_CONTEXT_GUARD();
	char *narrow = wstr_to_ascii(path, SIZE_MAX);
	char *host = files_pathFromWindows(narrow);
	int rc = chmod(host, mode);
	free(host);
	free(narrow);
	return rc;
}

int CDECL msvcrt__findnext(LONG handle, void *out) {
	HOST_CONTEXT_GUARD();
	pthread_mutex_lock(&g_findLock);
	int ret = -1;
	if (handle >= 0 && handle < MSVCRT_FIND_SLOTS && g_findSlots[handle].dir) {
		ret = findNextLocked((int)handle, out);
	} else {
		errno = EINVAL;
	}
	pthread_mutex_unlock(&g_findLock);
	return ret;
}

int CDECL msvcrt__findclose(LONG handle) {
	HOST_CONTEXT_GUARD();
	pthread_mutex_lock(&g_findLock);
	int ret = -1;
	if (handle >= 0 && handle < MSVCRT_FIND_SLOTS && g_findSlots[handle].dir) {
		closeFindSlot((int)handle);
		ret = 0;
	} else {
		errno = EINVAL;
	}
	pthread_mutex_unlock(&g_findLock);
	return ret;
}

#define MS_P_WAIT 0
#define MS_P_NOWAIT 1
#define MS_P_OVERLAY 2
#define MS_P_NOWAITO 3
#define MS_P_DETACH 4

// Joins argv the way the MS CRT spawn does: only arguments containing blanks are wrapped in quotes, and embedded
// quotes are passed through untouched (LIB.EXE relies on pre-quoted arguments).
static char *buildSpawnCommandLine(size_t argc, const GUEST_PTR *argv) {
	size_t cap = 1;
	for (size_t i = 0; i < argc; i++) {
		cap += strlen(fromGuestPtr(argv[i])) + 3;
	}
	char *out = malloc(cap);
	size_t len = 0;
	for (size_t i = 0; i < argc; i++) {
		if (i) {
			out[len++] = ' ';
		}
		const char *s = fromGuestPtr(argv[i]);
		bool quote = *s == '\0' || strpbrk(s, " \t") != NULL;
		size_t n = strlen(s);
		if (quote) {
			out[len++] = '"';
		}
		memcpy(out + len, s, n);
		len += n;
		if (quote) {
			out[len++] = '"';
		}
	}
	out[len] = '\0';
	return out;
}

static int spawnCommon(int mode, LPCSTR cmdname, const GUEST_PTR *argv, bool searchPath) {
	if (mode < MS_P_WAIT || mode > MS_P_DETACH || !argv || !argv[0]) {
		errno = EINVAL;
		return -1;
	}
	size_t argc = 0;
	while (argv[argc]) {
		argc++;
	}
	char *cmdline = buildSpawnCommandLine(argc, argv);
	DEBUG_LOG("_spawn mode=%d cmd=%s cmdline=[%s]\n", mode, cmdname ? cmdname : "(null)", cmdline);
	STARTUPINFOA si;
	memset(&si, 0, sizeof si);
	si.cb = sizeof si;
	PROCESS_INFORMATION pi;
	memset(&pi, 0, sizeof pi);
	BOOL ok = CreateProcessA(searchPath ? NULL : cmdname, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
	free(cmdline);
	if (!ok) {
		errno = ENOENT;
		return -1;
	}
	CloseHandle(pi.hThread);
	if (mode == MS_P_NOWAIT || mode == MS_P_NOWAITO || mode == MS_P_DETACH) {
		return (int)(intptr_t)pi.hProcess;
	}
	WaitForSingleObject(pi.hProcess, INFINITE);
	DWORD code = 0;
	GetExitCodeProcess(pi.hProcess, &code);
	CloseHandle(pi.hProcess);
	if (mode == MS_P_OVERLAY) {
		msvcrt__exit((int)code);
	}
	return (int)code;
}

int CDECL msvcrt__spawnv(int mode, LPCSTR cmdname, const GUEST_PTR *argv) {
	HOST_CONTEXT_GUARD();
	return spawnCommon(mode, cmdname, argv, false);
}

int CDECL msvcrt__spawnvp(int mode, LPCSTR cmdname, const GUEST_PTR *argv) {
	HOST_CONTEXT_GUARD();
	return spawnCommon(mode, cmdname, argv, true);
}

ModuleStub lib_msvcrt = {
	.names =
		(const char *[]){
			"msvcrt",
			NULL,
		},
	.byName = msvcrtResolveByName,
};

// MSVC 7 guests import msvcr70.dll or msvcr71.dll. Alias both names to the shared
// implementation. Registered after the embedded Wine msvcr71 stub when present, so
// that build keeps serving Wine's PE for those names (first alias wins).
ModuleStub lib_msvcr7x = {
	.names =
		(const char *[]){
			"msvcr70",
			"msvcr71",
			NULL,
		},
	.byName = msvcrtResolveByName,
};
