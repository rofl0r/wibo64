#ifdef __APPLE__
// Newer macOS SDKs only expose the deprecated ucontext API when _XOPEN_SOURCE is set.
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE
#endif
#endif

#include "errhandlingapi.h"

#include "common.h"
#include "context.h"
#include "context64.h"
#include "errors.h"
#include "internal.h"
#include "kernel32.h"
#include "kernel32_trampolines.h"
#include "modules.h"
#include "types.h"
#include "winnt.h"

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
#if defined(__linux__) && defined(__x86_64__)
#include <asm/prctl.h>
#endif
#if defined(__linux__) && defined(__i386__)
#include <asm/ldt.h>
#endif

static LPTOP_LEVEL_EXCEPTION_FILTER g_topLevelExceptionFilter = NULL;
static UINT g_processErrorMode = 0;

// Vectored handlers, in call order. First != 0 inserts at the head, otherwise
// at the tail. Entries are process-wide. The handle returned to the guest is
// the entry itself; removal unlinks and frees it.
typedef struct VectoredEntry {
	struct VectoredEntry *next;
	PVECTORED_EXCEPTION_HANDLER handler;
} VectoredEntry;

static VectoredEntry *g_vehList;
static VectoredEntry *g_vchList;
static pthread_mutex_t g_vehMutex = PTHREAD_MUTEX_INITIALIZER;

static PVOID addVectored(VectoredEntry **list, ULONG First, PVECTORED_EXCEPTION_HANDLER Handler) {
	if (!Handler) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	VectoredEntry *entry = calloc(1, sizeof(*entry));
	if (!entry) {
		kernel32_setLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	entry->handler = Handler;
	pthread_mutex_lock(&g_vehMutex);
	if (First) {
		entry->next = *list;
		*list = entry;
	} else {
		entry->next = NULL;
		VectoredEntry **tail = list;
		while (*tail) {
			tail = &(*tail)->next;
		}
		*tail = entry;
	}
	pthread_mutex_unlock(&g_vehMutex);
	return entry;
}

static void removeVectored(VectoredEntry **list, PVOID Handle) {
	if (!Handle) {
		return;
	}
	pthread_mutex_lock(&g_vehMutex);
	VectoredEntry **link = list;
	while (*link && *link != (VectoredEntry *)Handle) {
		link = &(*link)->next;
	}
	VectoredEntry *dead = *link;
	if (dead) {
		*link = dead->next;
	}
	pthread_mutex_unlock(&g_vehMutex);
	free(dead);
}

// Calls the list in order with the given pointers. Returns true when a
// handler returned EXCEPTION_CONTINUE_EXECUTION. Handlers run from a
// snapshot taken under the lock, so a handler may add or remove handlers.
static bool runVectoredHandlers(VectoredEntry *list, PEXCEPTION_POINTERS pointers) {
	PVECTORED_EXCEPTION_HANDLER handlers[64];
	size_t count = 0;
	pthread_mutex_lock(&g_vehMutex);
	for (VectoredEntry *e = list; e && count < sizeof(handlers) / sizeof(handlers[0]); e = e->next) {
		handlers[count++] = e->handler;
	}
	pthread_mutex_unlock(&g_vehMutex);
	for (size_t i = 0; i < count; i++) {
		LONG result = call_PVECTORED_EXCEPTION_HANDLER(handlers[i], pointers);
		if (result == EXCEPTION_CONTINUE_EXECUTION) {
			return true;
		}
		if (result != EXCEPTION_CONTINUE_SEARCH) {
			// Undefined disposition: Windows treats it as continue-search.
			continue;
		}
	}
	return false;
}

DWORD kernel32_getLastError(void) { return currentThreadTeb->LastErrorValue; }

void kernel32_setLastError(DWORD error) { currentThreadTeb->LastErrorValue = error; }

void kernel32_setLastErrorFromErrno(void) { kernel32_setLastError(wibo_winErrorFromErrno(errno)); }

DWORD WINAPI GetLastError(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetLastError() -> %u\n", kernel32_getLastError());
	return currentThreadTeb->LastErrorValue;
}

void WINAPI SetLastError(DWORD dwErrCode) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SetLastError(%u)\n", dwErrCode);
	currentThreadTeb->LastErrorValue = dwErrCode;
}

// The report is formatted into a fixed buffer and written with a raw syscall. Host fault handlers run in a
// signal frame where glibc's TLS (%gs on i386) may be unusable, so stdio and errno-setting wrappers are avoided.
typedef struct {
	char text[256];
	size_t len;
} FaultReport;

static void faultReportAppend(FaultReport *report, const char *s) {
	while (*s && report->len < sizeof(report->text) - 1) {
		report->text[report->len++] = *s++;
	}
}

__attribute__((no_stack_protector)) static void faultReportAppendHex(FaultReport *report, unsigned long long value) {
	char digits[16];
	int count = 0;
	do {
		digits[count++] = "0123456789abcdef"[value & 0xf];
		value >>= 4;
	} while (value);
	faultReportAppend(report, "0x");
	while (count) {
		char c[2] = {digits[--count], 0};
		faultReportAppend(report, c);
	}
}

// Unhandled exceptions run the top-level filter, then exit
// then the process exits with the low byte of the exception code, as Wine does on Linux.
// A host fault has no resumable context here, so the process exits even if the filter returns
// EXCEPTION_CONTINUE_EXECUTION. ContextRecord is passed as NULL.
#if !defined(WIBO_GUEST64)
// Guest handlers take 32-bit pointers, but host stacks lie above 4 GB on x86_64. The exception state is therefore
// copied to the guest stack, where the guest's own 32-bit code can address it.
typedef struct {
	EXCEPTION_RECORD record;
	CONTEXT context;
	EXCEPTION_POINTERS pointers;
} GuestExceptionFrame;

static GuestExceptionFrame *stageGuestExceptionFrame(TEB *teb, const EXCEPTION_RECORD *record, const CONTEXT *ctx);
#endif

__attribute__((no_stack_protector)) static _Noreturn void reportUnhandledException(EXCEPTION_RECORD *record) {
	if (g_topLevelExceptionFilter) {
#if defined(__x86_64__) && !defined(WIBO_GUEST64)
		GuestExceptionFrame *frame = stageGuestExceptionFrame(currentThreadTeb, record, NULL);
		if (frame) {
			call_LPTOP_LEVEL_EXCEPTION_FILTER(g_topLevelExceptionFilter, &frame->pointers);
		}
#else
		EXCEPTION_POINTERS pointers = {toGuestPtr(record), 0};
		call_LPTOP_LEVEL_EXCEPTION_FILTER(g_topLevelExceptionFilter, &pointers);
#endif
	}
	FaultReport report;
	report.len = 0;
	faultReportAppend(&report, "wibo: unhandled exception ");
	faultReportAppendHex(&report, record->ExceptionCode);
	if (record->ExceptionCode == (DWORD)STATUS_ACCESS_VIOLATION && record->NumberParameters >= 2) {
		faultReportAppend(&report, " (access violation: ");
		faultReportAppend(&report, record->ExceptionInformation[0] ? "write" : "read");
		faultReportAppend(&report, " of ");
		faultReportAppendHex(&report, record->ExceptionInformation[1]);
		faultReportAppend(&report, ")");
	}
	faultReportAppend(&report, " at ");
	faultReportAppendHex(&report, record->ExceptionAddress);
	faultReportAppend(&report, "\n");
	syscall(SYS_write, 2, report.text, report.len);
	// Skips kernel32_exitInternal: the handle table may be locked by the code that faulted.
	_exit((int)record->ExceptionCode);
}

#if !defined(WIBO_GUEST64)
_Static_assert(sizeof(CONTEXT) == 716, "CONTEXT must match the i386 Windows layout");

// Copies the exception state below the guest stack pointer (TEB.CurrentStackPointer). Returns NULL outside a
// host-to-guest call, when that pointer is not a guest stack. A NULL ctx gives the handlers a NULL ContextRecord.
__attribute__((no_stack_protector)) static GuestExceptionFrame *stageGuestExceptionFrame(TEB *teb,
																						 const EXCEPTION_RECORD *record,
																						 const CONTEXT *ctx) {
	if (!teb->GuestBoundary) {
		return NULL;
	}
	uintptr_t sp = (uintptr_t)teb->CurrentStackPointer;
	GuestExceptionFrame *frame = (GuestExceptionFrame *)((sp - sizeof(*frame)) & ~(uintptr_t)15);
	frame->record = *record;
	if (ctx) {
		frame->context = *ctx;
	} else {
		memset(&frame->context, 0, sizeof(frame->context));
	}
	frame->pointers.ExceptionRecord = toGuestPtr(&frame->record);
	frame->pointers.ContextRecord = ctx ? toGuestPtr(&frame->context) : 0;
	return frame;
}

// Walks the guest's fs:[0] chain. A frame is only considered when it lies between the faulting or raising guest code
// and the innermost host-to-guest boundary. Frames past the boundary belong to guest callers of host code, and calling
// their handlers would skip the host frames in between. Returns true only if a handler returned
// EXCEPTION_CONTINUE_EXECUTION; the handler may have changed the staged context.
__attribute__((no_stack_protector)) static bool walkGuestRegistrations(TEB *teb, GuestExceptionFrame *staged,
																	   uintptr_t lowerBound) {
	uintptr_t upperBound = (uintptr_t)teb->GuestBoundary;
	GUEST_PTR frame = teb->Tib.ExceptionList;
	while (frame != (GUEST_PTR)-1) {
		if (frame < lowerBound || frame >= upperBound || (frame & 3)) {
			return false;
		}
		const EXCEPTION_REGISTRATION *registration = (const EXCEPTION_REGISTRATION *)(uintptr_t)frame;
		GUEST_PTR next = registration->Next;
		LONG disposition = call_PEXCEPTION_ROUTINE_CDECL((PEXCEPTION_ROUTINE_CDECL)(uintptr_t)registration->Handler,
														 staged->pointers.ExceptionRecord, frame,
														 staged->pointers.ContextRecord, 0);
		if (disposition == ExceptionContinueExecution) {
			return true;
		}
		if (disposition != ExceptionContinueSearch) {
			return false;
		}
		frame = next;
	}
	return false;
}

// Runs the guest handlers for record with ctx as their context. The guest stack pointer is moved below the staged
// frame while they run. On success, ctx receives the context the handler left.
__attribute__((no_stack_protector)) static bool dispatchGuestRegistrations(TEB *teb, EXCEPTION_RECORD *record,
																		   CONTEXT *ctx, uintptr_t lowerBound) {
	void *savedSp = teb->CurrentStackPointer;
	GuestExceptionFrame *staged = stageGuestExceptionFrame(teb, record, ctx);
	if (!staged) {
		return false;
	}
	teb->CurrentStackPointer = staged;
	// Vectored handlers run before the SEH walk, on the staged frame so the
	// guest handler can read and edit the record and context. A continue
	// resumes with the edited context (after the continue handlers), and
	// the SEH walk is skipped.
	bool continued = runVectoredHandlers(g_vehList, &staged->pointers) &&
					 (!g_vchList || runVectoredHandlers(g_vchList, &staged->pointers));
	if (!continued) {
		continued = walkGuestRegistrations(teb, staged, lowerBound);
	}
	teb->CurrentStackPointer = savedSp;
	if (continued) {
		*ctx = staged->context;
	}
	return continued;
}

// The EXCEPTION_POINTERS for a handler's record, in guest memory. record must be the record of a staged frame, which
// is what walkGuestRegistrations passes. TEB.CurrentStackPointer cannot be used here: the g2h thunk that enters a
// handler overwrites it with the guest stack at entry.
GUEST_PTR kernel32_guestExceptionPointers(const EXCEPTION_RECORD *record) {
	_Static_assert(offsetof(GuestExceptionFrame, record) == 0, "record must be the first member");
	const GuestExceptionFrame *staged = (const GuestExceptionFrame *)record;
	return toGuestPtr(&staged->pointers);
}

// The g2h thunk records the guest's stack at its entry, as the offsets below from TEB.CurrentStackPointer. Its
// pushes differ by host: the i386 host pushes only EBP, while the x86_64 host pushes EBP, ESI, EDI, and EBX.
#if defined(__x86_64__)
enum { kRaiseSlotEbp = 12, kRaiseSlotEip = 16, kRaiseSlotEsp = 20 };
#else
enum { kRaiseSlotEbp = 0, kRaiseSlotEip = 4, kRaiseSlotEsp = 8 };
#endif

// A continuable RaiseException from guest code returns normally when a handler continues without changing the
// context. Redirecting it would require discarding the RaiseException host frame and its thunk, which is not
// supported, so such a handler falls through to the unhandled path.
__attribute__((no_stack_protector)) static bool resumeRaisedException(EXCEPTION_RECORD *record) {
	TEB *teb = currentThreadTeb;
	// Without a host-to-guest boundary, TEB.CurrentStackPointer is not a guest return slot.
	if (!teb->GuestBoundary) {
		return false;
	}
	uintptr_t slot = (uintptr_t)teb->CurrentStackPointer;
	CONTEXT original;
	memset(&original, 0, sizeof(original));
	original.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
	original.Ebp = *(const uint32_t *)(slot + kRaiseSlotEbp);
	original.Eip = *(const uint32_t *)(slot + kRaiseSlotEip);
	original.Esp = (uint32_t)(slot + kRaiseSlotEsp);
	record->ExceptionAddress = original.Eip;
	CONTEXT ctx = original;
	if (!dispatchGuestRegistrations(teb, record, &ctx, slot + kRaiseSlotEsp)) {
		return false;
	}
	if (memcmp(&ctx, &original, sizeof(ctx)) == 0) {
		return true;
	}
	// Redirected continue: land at the edited context, discarding the
	// Raise host frame. The return-address frame esp points just past the
	// thunk record; the landing must expose the return address one slot
	// lower, as on the 64-bit path. Only when the handler left esp alone.
	if (ctx.Esp == original.Esp) {
		ctx.Esp -= 4;
	}
	kernel32_landAtEflags(ctx.Esp, ctx.Ebp, ctx.Eip, ctx.Eax, ctx.EFlags);
	return false;
}
#endif

// Guest code runs on the host, so a bad guest access arrives as a host signal. The alternate stack lets a
// stack overflow be reported too. Only the main thread gets one; other threads report on their own stack.
static char g_faultAltStack[64 * 1024];

// The guest's 32-bit registers as the ucontext stores them. On x86_64 hosts they occupy the low halves of the 64-bit
// slots, and the high halves are dropped when the guest context is rebuilt.
#if defined(__linux__) && defined(__x86_64__)
#define GREG_EAX REG_RAX
#define GREG_EBX REG_RBX
#define GREG_ECX REG_RCX
#define GREG_EDX REG_RDX
#define GREG_ESI REG_RSI
#define GREG_EDI REG_RDI
#define GREG_EBP REG_RBP
#define GREG_ESP REG_RSP
#define GREG_EIP REG_RIP
#elif defined(__linux__) && defined(__i386__)
#define GREG_EAX REG_EAX
#define GREG_EBX REG_EBX
#define GREG_ECX REG_ECX
#define GREG_EDX REG_EDX
#define GREG_ESI REG_ESI
#define GREG_EDI REG_EDI
#define GREG_EBP REG_EBP
#define GREG_ESP REG_ESP
#define GREG_EIP REG_EIP
#endif

// The guest-running state that a fault dispatch has to put back before a handler can resume the guest.
typedef struct {
	void *hostSp;
	uint16_t hostFs;
	uint16_t hostGs;
} GuestFaultState;

static void faultRegisters(void *uctx, uintptr_t *ip, uintptr_t *err) {
	*ip = 0;
	*err = 0;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
	ucontext_t *uc = uctx;
	*ip = (uintptr_t)uc->uc_mcontext.gregs[GREG_EIP];
	*err = (uintptr_t)uc->uc_mcontext.gregs[REG_ERR];
#else
	(void)uctx;
#endif
}

#if defined(__linux__) && defined(__x86_64__) && !defined(WIBO_GUEST64)
// A 32-bit guest keeps its TEB in fs, so the host's TLS is unreachable until the host fs base is back. The
// host-to-guest thunks save that base in TEB.HostFsBase. A fault from the 64-bit host (cs unchanged) leaves fs alone
// and returns NULL. Otherwise the TEB is returned with TEB.CurrentStackPointer set to the faulting guest esp.
__attribute__((no_stack_protector)) static TEB *restoreHostFsForGuestFault(void *uctx, GuestFaultState *state) {
	const ucontext_t *uc = uctx;
	uint16_t handlerCs;
	__asm__("mov %%cs, %0" : "=r"(handlerCs));
	if ((uint16_t)(uc->uc_mcontext.gregs[REG_CSGSFS] & 0xffff) == handlerCs) {
		return NULL;
	}
	unsigned long guestFs = 0;
	if (syscall(SYS_arch_prctl, ARCH_GET_FS, &guestFs) != 0 || guestFs == 0) {
		return NULL;
	}
	TEB *teb = (TEB *)(uintptr_t)guestFs;
	if (teb->Tib.Self != toGuestPtr(teb) || !teb->HostFsBase) {
		return NULL;
	}
	// While guest code runs, TEB.CurrentStackPointer holds the host stack. The guest stack is set for the handlers
	// and restored on resume.
	state->hostSp = teb->CurrentStackPointer;
	teb->CurrentStackPointer = (void *)(uintptr_t)(uint32_t)uc->uc_mcontext.gregs[GREG_ESP];
	syscall(SYS_arch_prctl, ARCH_SET_FS, (unsigned long)(uintptr_t)teb->HostFsBase);
	return teb;
}
#endif

#if defined(__linux__) && defined(__i386__)
// glibc's syscall() reads TLS through %gs, which is 0 in the faulting guest context, so issue the syscall directly.
// %ebx is reserved for PIC, so the first argument is passed in %esi and swapped into %ebx around the trap.
__attribute__((no_stack_protector)) static long rawSyscall1(long nr, long a1) {
	long ret;
	__asm__ volatile("xchgl %%ebx, %%esi\n\tint $0x80\n\txchgl %%ebx, %%esi"
	                 : "=a"(ret)
	                 : "a"(nr), "S"(a1)
	                 : "memory");
	return ret;
}

// A 32-bit guest runs with the TEB in fs and gs = 0. The thunks swap fs and gs with TEB.CurrentFsSelector and
// TEB.CurrentGsSelector on every transition, so those fields hold the host selectors while guest code runs.
// Swap the host selectors back before any host code runs, and store the guest selectors so the filter can
// call back into the guest. Returns the TEB, or NULL if the fault did not come from guest code.
__attribute__((no_stack_protector)) static TEB *restoreHostSegmentsForGuestFault(void *uctx, GuestFaultState *state) {
	const ucontext_t *uc = uctx;
	uint16_t guestFs = (uint16_t)uc->uc_mcontext.gregs[REG_FS];
	uint16_t guestGs = (uint16_t)uc->uc_mcontext.gregs[REG_GS];
	// Only GDT thread-area entries are handled. The LDT fallback is not.
	if ((guestFs & 4) || guestFs < 8) {
		return NULL;
	}
	struct user_desc desc;
	memset(&desc, 0, sizeof(desc));
	desc.entry_number = guestFs >> 3;
	if (rawSyscall1(SYS_get_thread_area, (long)(uintptr_t)&desc) != 0) {
		return NULL;
	}
	TEB *teb = (TEB *)(uintptr_t)desc.base_addr;
	if (!teb || teb->Tib.Self != toGuestPtr(teb)) {
		return NULL;
	}
	uint16_t hostFs = teb->CurrentFsSelector;
	uint16_t hostGs = teb->CurrentGsSelector;
	state->hostSp = teb->CurrentStackPointer;
	state->hostFs = hostFs;
	state->hostGs = hostGs;
	teb->CurrentStackPointer = (void *)(uintptr_t)(uint32_t)uc->uc_mcontext.gregs[REG_ESP];
	teb->CurrentFsSelector = guestFs;
	teb->CurrentGsSelector = guestGs;
	__asm__ volatile("mov %0, %%fs\n\tmov %1, %%gs" : : "r"(hostFs), "r"(hostGs));
	return teb;
}

#endif

#if defined(__linux__) && !defined(WIBO_GUEST64)
#if defined(__linux__) && defined(__x86_64__)
// Entered by sigreturn with the guest context in host registers: rax/rbx/rcx/rdx/rsi/rdi/rbp hold the guest's
// general registers, r8 eip, r9 esp, r11 fs selector, r12 gs selector, and rflags the guest's EFLAGS. Nothing is read
// from memory, so the context does not depend on a stack frame surviving sigreturn. A null selector is not loaded,
// because that would clear the fs base that resumeGuestFault set. The far return switches to the 32-bit code segment
// (0x23) and sets the guest's esp last. The wiboLandGuest32 path passes
// EFlags in r13; when nonzero, selectors load first, then this stub far-
// returns to a 32-bit trampoline that switches esp, popfls the pushed
// flags, and jumps to the landing eip (in ebp at trampoline entry). The
// sigreturn path zeroes r13 (resumeGuestFault), so it skips the trampoline:
// its rflags already carry EFlags.
__asm__(".text\n"
		".globl wiboResumeGuest32\n"
		".type wiboResumeGuest32, @function\n"
		"wiboResumeGuest32:\n"
		".intel_syntax noprefix\n"
		"\ttest r11w, r11w\n"
		"\tjz 1f\n"
		"\tmov fs, r11w\n"
		"1:\n"
		"\ttest r12w, r12w\n"
		"\tjz 2f\n"
		"\tmov gs, r12w\n"
		"2:\n"
		"\ttest r13d, r13d\n"
		"\tjz 4f\n"
		"\tmov rsp, r9\n"
		"\tsub rsp, 8\n"
		"\tmov dword ptr [rsp], r13d\n"
		"\tmov dword ptr [rsp+4], r8d\n"
		"\tpush 0x23\n"
		"\tlea r10, wiboEflagsTramp32[rip]\n"
		"\tpush r10\n"
		"\tretfq\n"
		"4:\n"
		"\tmov rsp, r9\n"
		"\tpush 0x23\n"
		"\tpush r8\n"
		"\tretfq\n"
		".att_syntax prefix\n"
		".size wiboResumeGuest32, .-wiboResumeGuest32\n"
		".previous\n");
extern char wiboResumeGuest32[];

// 32-bit trampoline for the EFlags landing. Entered in compatibility mode
// with esp = guest esp - 8, the flags to apply at [esp] and the landing
// eip at [esp+4]. The stub switched rsp to the guest stack and stored both
// below it before the far return, so this runs entirely on guest stack
// state: popfl consumes the flags slot, then ret consumes the eip slot and
// reaches the landing with esp exact. Encoding: popfl (9d); ret (c3).
__asm__(".text\n"
		".globl wiboEflagsTramp32\n"
		".type wiboEflagsTramp32, @function\n"
		"wiboEflagsTramp32:\n"
		".byte 0x9d, 0xc3\n"
		".size wiboEflagsTramp32, .-wiboEflagsTramp32\n"
		".previous\n");
extern char wiboEflagsTramp32[];
#endif

// Copies the faulting FXSAVE image into the 32-bit CONTEXT. ExtendedRegisters
// holds the image verbatim (MXCSR at +24, XMM0-15 at +160), as Wine does.
// FloatSave holds the legacy FSAVE layout translated from the same image:
// control/status/tag word fields at +0/+4/+12, register area from +32.
// The layout matches FLOATING_SAVE_AREA (DWORD fields). The tag word needs
// conversion: FXSAVE stores which physical registers are valid in its tag
// map, FSAVE stores per-ST(i) valid bits in ST(i) order; the status word
// also names the top-of-stack register, which both translations use.
static void faultFloatTags(const unsigned char *fx, uint16_t *validBits) {
	uint16_t headerTags;
	uint16_t status;
	memcpy(&headerTags, fx + 12, sizeof(headerTags));
	memcpy(&status, fx + 4, sizeof(status));
	unsigned top = (status >> 11) & 7;
	uint16_t valid = 0;
	for (unsigned i = 0; i < 8; i++) {
		unsigned reg = (top + i) & 7;
		if (headerTags & (1u << reg)) {
			valid |= (uint16_t)(1u << i);
		}
	}
	*validBits = valid;
}

// Inverse of faultFloatTags: FSAVE per-ST(i) valid bits (in ST(i) order)
// to the FXSAVE physical-register tag map. The status word top field in
// the image being written names the mapping, so it stays intact.
static void faultFloatTagsToFx(const unsigned char *fs, const unsigned char *fxStatus, uint16_t *headerTags) {
	uint16_t valid;
	uint16_t status;
	memcpy(&valid, fs + 12, sizeof(valid));
	memcpy(&status, fxStatus + 4, sizeof(status));
	unsigned top = (status >> 11) & 7;
	uint16_t tags = 0;
	for (unsigned i = 0; i < 8; i++) {
		if (valid & (1u << i)) {
			unsigned reg = (top + i) & 7;
			tags |= (uint16_t)(1u << reg);
		}
	}
	*headerTags = tags;
}

// x87 register area bytes: FSAVE packs ST(0)..ST(7) tightly (10 bytes
// each); FXSAVE pads each register to 16 bytes. Translated in both
// directions by faultFloatContext and faultFloatToUcontext.
static void faultFloatContext(const unsigned char *fx, CONTEXT *ctx) {
	memcpy(ctx->ExtendedRegisters, fx, sizeof(ctx->ExtendedRegisters));
	unsigned char *fs = ctx->FloatSave;
	memset(fs, 0, sizeof(ctx->FloatSave));
	memcpy(fs + 0, fx + 0, 2);
	memcpy(fs + 4, fx + 4, 2);
	uint16_t valid;
	faultFloatTags(fx, &valid);
	memcpy(fs + 12, &valid, sizeof(valid));
	for (int i = 0; i < 8; i++) {
		memcpy(fs + 32 + i * 10, fx + 32 + i * 16, 10);
	}
}

// Writes a handler-edited CONTEXT back into the signal frame FXSAVE image.
// FloatSave is authoritative for the x87 state. For MXCSR and XMM,
// ExtendedRegisters wins when the handler changed it; an untouched
// ExtendedRegisters keeps the captured values, and a FloatSave-only edit
// of the x87 area still lands through the FloatSave copy above.
static void faultFloatToUcontext(const CONTEXT *ctx, const CONTEXT *captured, unsigned char *fx) {
	const unsigned char *fs = ctx->FloatSave;
	const unsigned char *er = ctx->ExtendedRegisters;
	memcpy(fx + 0, fs + 0, 2);
	memcpy(fx + 4, fs + 4, 2);
	uint16_t headerTags;
	faultFloatTagsToFx(fs, fx, &headerTags);
	memcpy(fx + 12, &headerTags, sizeof(headerTags));
	for (int i = 0; i < 8; i++) {
		memcpy(fx + 32 + i * 16, fs + 32 + i * 10, 10);
	}
	memcpy(fx + 24, er + 24, 4);
	memcpy(fx + 160, er + 160, 16 * 16);
	// An ExtendedRegisters-only x87 edit (captured FloatSave unchanged)
	// wins over the FloatSave copy; both equal the capture otherwise.
	if (memcmp(er + 32, captured->ExtendedRegisters + 32, 8 * 16) != 0 &&
		memcmp(fs + 32, captured->FloatSave + 32, 80) == 0) {
		memcpy(fx + 32, er + 32, 8 * 16);
		memcpy(fx + 0, er + 0, 2);
		memcpy(fx + 4, er + 4, 2);
		memcpy(fx + 12, er + 12, 2);
	}
}

// Resumes the guest at the context a handler left behind. Returns false if no handler continued execution. The TEB
// is then left as the filter and report expect it: host segments, with the guest stack pointer for the filter.
__attribute__((no_stack_protector)) static bool resumeGuestFault(TEB *teb, GuestFaultState *state,
																EXCEPTION_RECORD *record, void *uctx) {
	ucontext_t *uc = uctx;
	greg_t *g = uc->uc_mcontext.gregs;
	CONTEXT ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
	ctx.Eip = (uint32_t)g[GREG_EIP];
	ctx.Esp = (uint32_t)g[GREG_ESP];
	ctx.Ebp = (uint32_t)g[GREG_EBP];
	ctx.Eax = (uint32_t)g[GREG_EAX];
	ctx.Ebx = (uint32_t)g[GREG_EBX];
	ctx.Ecx = (uint32_t)g[GREG_ECX];
	ctx.Edx = (uint32_t)g[GREG_EDX];
	ctx.Esi = (uint32_t)g[GREG_ESI];
	ctx.Edi = (uint32_t)g[GREG_EDI];
	ctx.EFlags = (uint32_t)g[REG_EFL];
#if defined(__linux__)
	// The signal frame FXSAVE area, read through raw offsets as on the
	// Win64 path. On x86_64 hosts fpregs points at the FXSAVE image
	// directly (mxcsr at +24, xmm at +160). On i386 hosts fpregs points
	// at the kernel _fpstate_32 frame: legacy FSAVE environment first
	// (cw/sw/tag, packed ST regs), then the FXSR environment at +112
	// (mxcsr at +136 abs, xmm at +112+160=+272 abs). Probe verified on
	// musl i686 native and under qemu-i386. There is no REG_FP slot on
	// either libc i386 gregset, so the pointer is the only route.
#if defined(__i386__)
	unsigned char *faultFx = (unsigned char *)(uintptr_t)uc->uc_mcontext.fpregs;
	if (faultFx) {
		faultFx += 112;
	}
#else
	unsigned char *faultFx = (unsigned char *)(uintptr_t)uc->uc_mcontext.fpregs;
#endif
	if (faultFx) {
		ctx.ContextFlags |= CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS;
		faultFloatContext(faultFx, &ctx);
	}
	CONTEXT captured = ctx;
#endif
	if (!dispatchGuestRegistrations(teb, record, &ctx, (uintptr_t)ctx.Esp)) {
		return false;
	}
#if defined(__linux__)
	if (faultFx) {
		faultFloatToUcontext(&ctx, &captured, faultFx);
	}
#endif
	teb->CurrentStackPointer = state->hostSp;
#if defined(__i386__)
	// Guest-running state again. The sigreturn restores the guest's segments from the ucontext.
	teb->CurrentFsSelector = state->hostFs;
	teb->CurrentGsSelector = state->hostGs;
	g[GREG_EIP] = ctx.Eip;
	g[GREG_ESP] = ctx.Esp;
	g[GREG_EBP] = ctx.Ebp;
	g[GREG_EAX] = ctx.Eax;
	g[GREG_EBX] = ctx.Ebx;
	g[GREG_ECX] = ctx.Ecx;
	g[GREG_EDX] = ctx.Edx;
	g[GREG_ESI] = ctx.Esi;
	g[GREG_EDI] = ctx.Edi;
	g[REG_EFL] = ctx.EFlags;
#else
	// The guest's selectors come from the TEB, since the signal frame does not reliably carry them. The fs base is
	// set to the TEB here, because sigreturn keeps the base for a null selector and the stub never loads one.
	uint16_t guestFs = teb->CurrentFsSelector;
	uint16_t guestGs = teb->CurrentGsSelector;
	syscall(SYS_arch_prctl, ARCH_SET_FS, (unsigned long)(uintptr_t)teb);
	uint16_t hostCs;
	__asm__("mov %%cs, %0" : "=r"(hostCs));
	// Host code selector with null fs and gs, so the sigreturn keeps the fs base set above.
	g[REG_CSGSFS] = (greg_t)(((uint64_t)g[REG_CSGSFS] & 0xffff000000000000ULL) | hostCs);
	g[REG_RIP] = (greg_t)(uintptr_t)wiboResumeGuest32;
	g[REG_EFL] = ctx.EFlags;
	g[REG_RAX] = ctx.Eax;
	g[REG_RBX] = ctx.Ebx;
	g[REG_RCX] = ctx.Ecx;
	g[REG_RDX] = ctx.Edx;
	g[REG_RSI] = ctx.Esi;
	g[REG_RDI] = ctx.Edi;
	g[REG_RBP] = ctx.Ebp;
	g[REG_R8] = ctx.Eip;
	g[REG_R9] = ctx.Esp;
	g[REG_R11] = guestFs;
	g[REG_R12] = guestGs;
	// Zero so wiboResumeGuest32 skips its EFlags trampoline: the sigreturn
	// rflags above already carry ctx.EFlags.
	g[REG_R13] = 0;
#endif
	return true;
}
#endif

#if defined(WIBO_GUEST64)
// One record per host-to-guest call, pushed by emitThunkWin64 (tools/gentramp.c). Records form a chain through
// TEB.GuestCallFrame, innermost first, and live on the native stack. The layout must match the thunk's pushes. The
// guest's stack pointer at the call is the address just past the record, where the thunk's shadow space begins.
typedef struct GuestCallRecord {
	struct GuestCallRecord *prev;
	uint64_t r15, r14, r13, r12, rbx, rsi, rdi, rbp;
	uint64_t returnAddress;
} GuestCallRecord;

_Static_assert(sizeof(GuestCallRecord) == 80, "GuestCallRecord must match the emitThunkWin64 frame layout");

typedef WiboExceptionDisposition(__attribute__((ms_abi)) * WiboLanguageHandler)(EXCEPTION_RECORD *, uint64_t,
																		  WiboWin64Context *,
																		  WiboDispatcherContext *);

static const int kMaxGuestFrames = 4096;
static const int kGuestGprRegs[16] = {REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI,
									  REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15};

// The context of the guest function that called the innermost thunk, as seen from its return address.
static void guestCallContext(const GuestCallRecord *rec, WiboWin64Context *ctx) {
	memset(ctx, 0, sizeof(*ctx));
	ctx->ContextFlags = CONTEXT_AMD64_CONTROL | CONTEXT_AMD64_INTEGER;
	ctx->Rip = rec->returnAddress;
	ctx->Rsp = (uint64_t)(uintptr_t)rec + sizeof(*rec);
	ctx->Rbp = rec->rbp;
	ctx->Rbx = rec->rbx;
	ctx->Rsi = rec->rsi;
	ctx->Rdi = rec->rdi;
	ctx->R12 = rec->r12;
	ctx->R13 = rec->r13;
	ctx->R14 = rec->r14;
	ctx->R15 = rec->r15;
	// Best-effort XMM capture: the host registers at this point. Host code
	// between the guest call and here may have clobbered volatile XMM
	// registers; the fault path captures exactly from the signal frame.
#if defined(__x86_64__)
	unsigned char fxsave[512] __attribute__((aligned(16)));
	__asm__ volatile("fxsave %0" : "=m"(fxsave));
	memcpy(&ctx->FltSave.MxCsr, fxsave + 24, sizeof(ctx->FltSave.MxCsr));
	memcpy(ctx->FltSave.XmmRegisters, fxsave + 160, sizeof(ctx->FltSave.XmmRegisters));
#endif
}

// The signal frame's FXSAVE area (glibc and musl agree: mxcsr, then sixteen
// XMM registers). Read and written through raw offsets so no libc fpstate
// type is named; both layouts put mxcsr at byte 24 and xmm at byte 160.
static void contextFromUcontext(const ucontext_t *uc, WiboWin64Context *ctx) {
	const greg_t *g = uc->uc_mcontext.gregs;
	WiboContext64 regs;
	memset(&regs, 0, sizeof(regs));
	for (int i = 0; i < 16; i++) {
		regs.gpr[i] = (uint64_t)g[kGuestGprRegs[i]];
	}
	regs.rip = (uint64_t)g[REG_RIP];
#if defined(__linux__)
	if (uc->uc_mcontext.fpregs) {
		const unsigned char *fp = (const unsigned char *)uc->uc_mcontext.fpregs;
		memcpy(&regs.mxcsr, fp + 24, sizeof(regs.mxcsr));
		memcpy(regs.xmm, fp + 160, sizeof(regs.xmm));
	}
#endif
	memset(ctx, 0, sizeof(*ctx));
	ctx->ContextFlags = CONTEXT_AMD64_CONTROL | CONTEXT_AMD64_INTEGER;
	wibo_contextFromUnwind(&regs, ctx);
	ctx->EFlags = (uint32_t)g[REG_EFL];
}

static void contextToUcontext(const WiboWin64Context *ctx, ucontext_t *uc) {
	greg_t *g = uc->uc_mcontext.gregs;
	WiboContext64 regs;
	wibo_contextToUnwind(ctx, &regs);
	for (int i = 0; i < 16; i++) {
		g[kGuestGprRegs[i]] = (greg_t)regs.gpr[i];
	}
	g[REG_RIP] = (greg_t)regs.rip;
	g[REG_EFL] = (greg_t)ctx->EFlags;
#if defined(__linux__)
	if (uc->uc_mcontext.fpregs) {
		unsigned char *fp = (unsigned char *)uc->uc_mcontext.fpregs;
		memcpy(fp + 24, &regs.mxcsr, sizeof(regs.mxcsr));
		memcpy(fp + 160, regs.xmm, sizeof(regs.xmm));
	}
#endif
}

// Establishers of the frames whose UHANDLER has already run in an unwind that is still in progress, plus the
// frame whose UHANDLER is running right now (recorded before the call, so a collided unwind from inside it does
// not re-enter it). A nested search or unwind that runs inside that unwind's consolidate callback must not run
// their handlers again.
static __thread uint64_t t_uhDone[1024];
static __thread int t_uhDoneCount;

// Unwind passes currently on the stack. A RtlUnwindEx entered while one is
// active is a collided unwind: its handlers see EXCEPTION_COLLIDED_UNWIND.
static __thread int t_unwindDepth;

// Establisher whose UHANDLER is running right now. A collided unwind from
// inside it must skip it; a non-nested walk never consults this.
static __thread uint64_t t_uhRunning;

static bool uhAlreadyRan(uint64_t establisher) {
	for (int i = 0; i < t_uhDoneCount; i++) {
		if (t_uhDone[i] == establisher) {
			return true;
		}
	}
	return false;
}

// Records of frames that the resumed code has abandoned lie below its stack pointer.
static void dropAbandonedGuestCallRecords(uint64_t rsp) {
	GuestCallRecord *rec = currentThreadTeb->GuestCallFrame;
	while (rec && (uint64_t)(uintptr_t)rec < rsp) {
		rec = rec->prev;
	}
	currentThreadTeb->GuestCallFrame = rec;
}

// State shared by the two passes over the guest frames. The search pass calls EHANDLERs and may end in
// ContinueExecution (exCtx, which handlers may change) or in an unwind request. The unwind pass calls UHANDLERs
// from the same origin, up to the frame whose establisher is targetFrame, and then produces the landing context.
typedef struct {
	EXCEPTION_RECORD *record;
	WiboWin64Context *exCtx;
	bool unwinding;
	// True for an exit unwind (RtlUnwindEx with a NULL target): every frame
	// unwinds to the end of the guest stack, then the thread terminates.
	// targetFrame is 0 and never matches.
	bool exitUnwind;
	uint64_t targetFrame;
	uint64_t targetIp;
	uint64_t returnValue;
	WiboWin64Context landing;
} GuestWalk;

typedef enum {
	GuestWalkFailed,
	GuestWalkContinueExecution,
	GuestWalkUnwindRequested,
	GuestWalkTargetReached,
	// Exit unwind ran to the end of the guest stack. The caller terminates
	// the thread instead of resuming.
	GuestWalkExited,
} GuestWalkResult;

// Walks the stack outward from start and runs the language handler of each guest frame that has one. ContinueSearch
// moves to the caller frame. When the caller is host code, the next guest frame is the one recorded by the nearest
// outer guest call record whose return address is guest code, so host frames such as qsort are skipped. nextRec is
// the first record not yet consumed.
static GuestWalkResult guestWalk(GuestWalk *w, const WiboContext64 *start, bool startIsCaller,
								 const GuestCallRecord *nextRec) {
	WiboContext64 frame = *start;
	bool isCaller = startIsCaller;
	for (int depth = 0; depth < kMaxGuestFrames; depth++) {
		uint64_t controlPc = isCaller ? frame.rip - 1 : frame.rip;
		if (!wibo_isRegisteredCode(controlPc)) {
			while (nextRec && !wibo_isRegisteredCode(nextRec->returnAddress)) {
				nextRec = nextRec->prev;
			}
			if (!nextRec) {
				// An exit unwind ends at the outermost guest frame.
				if (w->unwinding && w->exitUnwind) {
					return GuestWalkExited;
				}
				return GuestWalkFailed;
			}
			WiboWin64Context callerCtx;
			guestCallContext(nextRec, &callerCtx);
			wibo_contextToUnwind(&callerCtx, &frame);
			nextRec = nextRec->prev;
			isCaller = true;
			continue;
		}
		uint64_t imageBase = 0;
		WiboRuntimeFunction function;
		bool hasFunction = wibo_lookupRuntimeFunction(controlPc, &imageBase, &function);
		WiboWin64Context frameContext;
		memset(&frameContext, 0, sizeof(frameContext));
		frameContext.ContextFlags = CONTEXT_AMD64_CONTROL | CONTEXT_AMD64_INTEGER;
		wibo_contextFromUnwind(&frame, &frameContext);

		WiboContext64 caller = frame;
		WiboFrameInfo info;
		if (!wibo_unwindWithFunction(&caller, controlPc, hasFunction ? imageBase : 0,
									 hasFunction ? &function : NULL, &info)) {
			return GuestWalkFailed;
		}
		// Stacks grow down, so a frame above the target means the target was not on this walk.
		// An exit unwind has no target, so no frame is ever above it.
		if (w->unwinding && !w->exitUnwind && info.establisherFrame > w->targetFrame) {
			return GuestWalkFailed;
		}
		uint32_t wanted = w->unwinding ? UNW_FLAG_UHANDLER : UNW_FLAG_EHANDLER;
		bool uhSkip = uhAlreadyRan(info.establisherFrame);
		if (!uhSkip && w->unwinding && t_unwindDepth > 1 && info.establisherFrame == t_uhRunning) {
			// Collided walk reaching the frame whose handler is running:
			// skip it (it is already being unwound by the outer pass).
			uhSkip = true;
		}
		if ((info.handlerFlags & wanted) && info.languageHandler && !uhSkip) {
			WiboDispatcherContext dispatch;
			memset(&dispatch, 0, sizeof(dispatch));
			// Windows hands handlers the return address for caller frames; the lookup above uses rip-1.
			dispatch.ControlPc = frame.rip;
			dispatch.ImageBase = imageBase;
			dispatch.FunctionEntry = hasFunction ? &function : NULL;
			dispatch.EstablisherFrame = info.establisherFrame;
			dispatch.ContextRecord = &frameContext;
			dispatch.LanguageHandler = info.languageHandler;
			dispatch.HandlerData = (void *)(uintptr_t)info.handlerData;
			WiboLanguageHandler handler = (WiboLanguageHandler)(uintptr_t)info.languageHandler;
			WiboExceptionDisposition disposition;
			if (w->unwinding) {
				bool isTarget = info.establisherFrame == w->targetFrame;
				w->record->ExceptionFlags = (w->record->ExceptionFlags & ~EXCEPTION_TARGET_UNWIND) |
											(isTarget ? EXCEPTION_TARGET_UNWIND : 0);
				dispatch.TargetIp = w->targetIp;
				// Mark in-progress before the call: a collided unwind from
				// inside this handler skips this frame instead of
				// re-entering it. Recorded in uhDone only after a clean
				// return, so the consolidate-rethrow trim semantics hold.
				uint64_t savedRunning = t_uhRunning;
				t_uhRunning = info.establisherFrame;
				disposition = handler(w->record, info.establisherFrame, &frameContext, &dispatch);
				t_uhRunning = savedRunning;
				if (disposition != WiboExceptionContinueSearch) {
					return GuestWalkFailed;
				}
				if (!isTarget && t_uhDoneCount < (int)(sizeof(t_uhDone) / sizeof(t_uhDone[0]))) {
					t_uhDone[t_uhDoneCount++] = info.establisherFrame;
				}
			} else {
				disposition = handler(w->record, info.establisherFrame, w->exCtx, &dispatch);
				if (disposition == WiboExceptionContinueExecution) {
					return GuestWalkContinueExecution;
				}
				if (disposition == WiboExceptionUnwindTo) {
					w->targetFrame = info.establisherFrame;
					w->targetIp = dispatch.TargetIp;
					return GuestWalkUnwindRequested;
				}
				if (disposition != WiboExceptionContinueSearch) {
					return GuestWalkFailed;
				}
			}
		}
		if (w->unwinding && !w->exitUnwind && info.establisherFrame == w->targetFrame) {
			w->landing = frameContext;
			w->landing.Rip = w->targetIp;
			w->landing.Rax = w->returnValue;
			w->landing.EFlags = 0x202;
			return GuestWalkTargetReached;
		}
		frame = caller;
		isCaller = true;
	}
	if (w->unwinding && w->exitUnwind) {
		return GuestWalkExited;
	}
	return GuestWalkFailed;
}

// Runs the unwind pass from start to the target frame in w. Unwinding is not recoverable once begun, so a failure
// here must be reported by the caller.
static GuestWalkResult guestUnwindFrom(GuestWalk *w, const WiboContext64 *start, bool startIsCaller,
									   const GuestCallRecord *nextRec) {
	w->unwinding = true;
	w->record->ExceptionFlags |= EXCEPTION_UNWINDING;
	if (w->exitUnwind) {
		w->record->ExceptionFlags |= EXCEPTION_EXIT_UNWIND;
	}
	if (t_unwindDepth > 0) {
		// Nested inside an outer unwind pass (e.g. a finally funclet that
		// calls RtlUnwind): this is a collided unwind.
		w->record->ExceptionFlags |= EXCEPTION_COLLIDED_UNWIND;
	}
	t_unwindDepth++;
	GuestWalkResult result = guestWalk(w, start, startIsCaller, nextRec);
	t_unwindDepth--;
	return result;
}

// Origin of the dispatch whose handler is running. A handler that calls RtlUnwindEx directly (the MSVC SEH
// __except handler does) unwinds from its own host-invoked frame, whose caller is host dispatch code. The walk
// cannot cross from there to the guest stack. kernel32_unwindTo falls back to this origin when its walk fails.
static __thread WiboContext64 t_dispatchStart;
static __thread bool t_dispatchStartIsCaller;
static __thread const GuestCallRecord *t_dispatchNextRec;
static __thread int t_dispatchDepth;

// Search pass, then the unwind pass if a handler asked for one.
static GuestWalkResult guestDispatch(GuestWalk *w, const WiboContext64 *start, bool startIsCaller,
									 const GuestCallRecord *nextRec) {
	t_dispatchStart = *start;
	t_dispatchStartIsCaller = startIsCaller;
	t_dispatchNextRec = nextRec;
	t_dispatchDepth++;
	GuestWalkResult result = guestWalk(w, start, startIsCaller, nextRec);
	t_dispatchDepth--;
	if (result != GuestWalkUnwindRequested) {
		return result;
	}
	w->returnValue = w->record->ExceptionCode;
	return guestUnwindFrom(w, start, startIsCaller, nextRec);
}

// Resumes guest code at ctx and drops the host frames above ctx's stack pointer. Never returns.
// The registers are read into the stub's argument array first, and the stub loads rsp last, since the array
// lives in host frames that the switch abandons and a signal delivered after the switch could overwrite it.
// Second argument: XMM state block (sixteen 128-bit registers, then mxcsr).
// Loaded before the GPRs, from %r11, which the GPR loads then overwrite with
// the guest rip. %r10 keeps the GPR array base throughout.
__asm__(".text\n"
		".globl wiboResumeUnwind64\n"
		".type wiboResumeUnwind64, @function\n"
		"wiboResumeUnwind64:\n"
		"\tmovq %rdi, %r10\n"
		"\tmovq %rsi, %r11\n"
		"\tmovdqu 0(%r11), %xmm0\n"
		"\tmovdqu 16(%r11), %xmm1\n"
		"\tmovdqu 32(%r11), %xmm2\n"
		"\tmovdqu 48(%r11), %xmm3\n"
		"\tmovdqu 64(%r11), %xmm4\n"
		"\tmovdqu 80(%r11), %xmm5\n"
		"\tmovdqu 96(%r11), %xmm6\n"
		"\tmovdqu 112(%r11), %xmm7\n"
		"\tmovdqu 128(%r11), %xmm8\n"
		"\tmovdqu 144(%r11), %xmm9\n"
		"\tmovdqu 160(%r11), %xmm10\n"
		"\tmovdqu 176(%r11), %xmm11\n"
		"\tmovdqu 192(%r11), %xmm12\n"
		"\tmovdqu 208(%r11), %xmm13\n"
		"\tmovdqu 224(%r11), %xmm14\n"
		"\tmovdqu 240(%r11), %xmm15\n"
		"\tmovl 256(%r11), %eax\n"
		"\tpush %rax\n"
		"\tldmxcsr (%rsp)\n"
		"\tpop %rax\n"
		"\tmovq 80(%r10), %rax\n"
		"\tmovq 88(%r10), %rcx\n"
		"\tmovq 96(%r10), %rdx\n"
		"\tmovq 104(%r10), %r8\n"
		"\tmovq 112(%r10), %r9\n"
		"\tmovq 16(%r10), %rbp\n"
		"\tmovq 24(%r10), %rbx\n"
		"\tmovq 32(%r10), %rsi\n"
		"\tmovq 48(%r10), %r12\n"
		"\tmovq 56(%r10), %r13\n"
		"\tmovq 64(%r10), %r14\n"
		"\tmovq 72(%r10), %r15\n"
		"\tmovq 0(%r10), %r11\n"
		"\tmovq 40(%r10), %rdi\n"
		"\tmovq 8(%r10), %rsp\n"
		"\tjmp *%r11\n"
		".size wiboResumeUnwind64, .-wiboResumeUnwind64\n"
		".previous\n");
void wiboResumeUnwind64(const uint64_t regs[15], const void *xmmState) __attribute__((noreturn));

bool kernel32_guestCallerContext64(WiboWin64Context *ctx) {
	const GuestCallRecord *rec = currentThreadTeb->GuestCallFrame;
	if (!rec || !ctx) {
		return false;
	}
	guestCallContext(rec, ctx);
	return true;
}

__attribute__((noreturn)) static void resumeAtContext64(const WiboWin64Context *ctx) {
	// A resume from inside a fault handler jumps away without sigreturn, so the fault signals stay blocked.
	// Unblock them, or the next guest fault is killed by the kernel instead of reaching the handler.
	sigset_t faultSignals;
	sigemptyset(&faultSignals);
	sigaddset(&faultSignals, SIGSEGV);
	sigaddset(&faultSignals, SIGBUS);
	sigaddset(&faultSignals, SIGILL);
	sigaddset(&faultSignals, SIGFPE);
	sigprocmask(SIG_UNBLOCK, &faultSignals, NULL);
	// The interrupted dispatch never returns through guestDispatch, so reset its depth here.
	t_dispatchDepth = 0;
	// Likewise for the unwind depth: a collided landing abandons the outer
	// unwind pass, whose guestUnwindFrom never decrements.
	t_unwindDepth = 0;
	// This resume is the end of the unwind that a fault dispatch started. Its
	// uhDone entries must not outlive it: the fault path returns through the
	// signal frame, so the trim in the unwind entry points never runs. Without
	// this, a later fault at the same establisher reuses the stale entries and
	// skips its UHANDLERs.
	t_uhDoneCount = 0;
	dropAbandonedGuestCallRecords(ctx->Rsp);
	uint64_t regs[15] = {ctx->Rip, ctx->Rsp,  ctx->Rbp, ctx->Rbx, ctx->Rsi,  ctx->Rdi, ctx->R12, ctx->R13,
						 ctx->R14, ctx->R15, ctx->Rax, ctx->Rcx, ctx->Rdx, ctx->R8,  ctx->R9};
	// XMM state for the stub: the sixteen registers, then mxcsr. Contexts
	// built without a fault (setjmp capture and frame walks from call
	// records) carry zeroes here unless a capture filled them.
	struct {
		uint64_t xmm[16][2];
		uint32_t mxcsr;
	} xmmState;
	memcpy(xmmState.xmm, ctx->FltSave.XmmRegisters, sizeof(xmmState.xmm));
	xmmState.mxcsr = ctx->FltSave.MxCsr;
	wiboResumeUnwind64(regs, &xmmState);
}

void kernel32_landAt64(const WiboWin64Context *ctx) {
	resumeAtContext64(ctx);
}

// Unwind handlers for every frame above the setjmp target, innermost first.
// Unlike kernel32_unwindTo this never lands: the caller (msvcrt longjmp)
// resumes at the captured setjmp context afterwards. The target frame's own
// handler sees EXCEPTION_TARGET_UNWIND and must not run its cleanups.
bool kernel32_longjmpUnwind64(uint64_t targetFrame) {
	const GuestCallRecord *rec = currentThreadTeb->GuestCallFrame;
	if (!rec || !targetFrame) {
		return false;
	}
	WiboWin64Context original;
	guestCallContext(rec, &original);
	WiboContext64 start;
	wibo_contextToUnwind(&original, &start);
	EXCEPTION_RECORD record;
	memset(&record, 0, sizeof(record));
	record.ExceptionCode = STATUS_UNWIND;
	GuestWalk walk;
	memset(&walk, 0, sizeof(walk));
	walk.record = &record;
	walk.targetFrame = targetFrame;
	const int uhDepth = t_uhDoneCount;
	GuestWalkResult result = guestUnwindFrom(&walk, &start, true, rec->prev);
	t_uhDoneCount = uhDepth;
	return result == GuestWalkTargetReached;
}

// A continuable RaiseException from guest code returns normally when a handler continues without changing the
// context. Changing it would need the RaiseException host frame discarded, so such a handler reports the exception
// as unhandled, as the i386 path does. An unwind to a __except scope is resumed directly, which discards the
// RaiseException frame. A noncontinuable exception is still dispatched, because libgcc raises STATUS_GCC_UNWIND
// that way to cancel an in-flight unwind and land in a cleanup frame; only a continue result is rejected.
static bool resumeRaisedException64(EXCEPTION_RECORD *record) {
	const GuestCallRecord *rec = currentThreadTeb->GuestCallFrame;
	if (!rec) {
		return false;
	}
	WiboWin64Context original;
	guestCallContext(rec, &original);
	WiboContext64 start;
	wibo_contextToUnwind(&original, &start);
	WiboWin64Context ctx = original;
	// Vectored handlers run before the SEH search. A continue with an
	// unchanged context resumes the RaiseException call normally. A changed
	// context resumes there too: resumeAtContext64 discards the Raise host
	// frame and jumps to the edited context, exactly as a handler redirect
	// on Windows does. The edited context is the return-address frame, so
	// its rsp points just past the thunk record: the landing rsp must be
	// one slot lower to expose the call's return address, which the
	// trampoline's ret then consumes. Only the rip edit needs this; an
	// unchanged rsp already has the slot consumed by the normal return.
	{
		EXCEPTION_POINTERS pointers = {toGuestPtr(record), toGuestPtr(&ctx)};
		if (runVectoredHandlers(g_vehList, &pointers) &&
			(!g_vchList || runVectoredHandlers(g_vchList, &pointers)) &&
			!(record->ExceptionFlags & EXCEPTION_NONCONTINUABLE)) {
			if (memcmp(&ctx, &original, sizeof(ctx)) == 0) {
				return true;
			}
			if (ctx.Rsp == original.Rsp) {
				ctx.Rsp -= 8;
			}
			resumeAtContext64(&ctx);
		}
	}
	GuestWalk walk;
	memset(&walk, 0, sizeof(walk));
	walk.record = record;
	walk.exCtx = &ctx;
	switch (guestDispatch(&walk, &start, true, rec->prev)) {
	case GuestWalkTargetReached:
		resumeAtContext64(&walk.landing);
	case GuestWalkContinueExecution:
		if (record->ExceptionFlags & EXCEPTION_NONCONTINUABLE) {
			return false;
		}
		if (memcmp(&ctx, &original, sizeof(ctx)) == 0) {
			return true;
		}
		if (ctx.Rsp == original.Rsp) {
			ctx.Rsp -= 8;
		}
		resumeAtContext64(&ctx);
		return false;
	default:
		return false;
	}
}

// Runs the top-level filter for a Win64 fault that no frame handled. The filter gets the fault context.
// EXCEPTION_CONTINUE_EXECUTION returns true so the caller resumes there. Any other result, including
// EXCEPTION_CONTINUE_SEARCH, terminates the thread and exits with the exception code low byte. Wine
// repeats the fault and filter for CONTINUE_SEARCH and CONTINUE_EXECUTION when the fault persists.
__attribute__((no_stack_protector)) static bool runTopLevelFilter64(EXCEPTION_RECORD *record,
																	 WiboWin64Context *exCtx) {
	if (g_topLevelExceptionFilter) {
		EXCEPTION_POINTERS pointers = {toGuestPtr(record), toGuestPtr(exCtx)};
		LONG result = call_LPTOP_LEVEL_EXCEPTION_FILTER(g_topLevelExceptionFilter, &pointers);
		if (result == EXCEPTION_CONTINUE_EXECUTION) {
			return true;
		}
	}
	// The filter may have buffered stdout output. _exit skips the flush.
	fflush(stdout);
	fflush(stderr);
	_exit((int)record->ExceptionCode);
}

// A fault in guest code dispatches from the faulting context. A fault inside host code (for example a host API given
// a bad guest pointer) is attributed to the innermost guest call, and ContinueExecution resumes at that call's return.
// An unwind landing is applied to the ucontext, so the kernel resumes there after the handler returns. The unwind
// pass therefore runs on the fault's alternate signal stack, where guest __finally code runs as well.
static bool dispatchHostFault(void *uctx, EXCEPTION_RECORD *record) {
	ucontext_t *uc = uctx;
	WiboWin64Context exCtx;
	contextFromUcontext(uc, &exCtx);
	WiboContext64 start;
	wibo_contextToUnwind(&exCtx, &start);
	const GuestCallRecord *rec = currentThreadTeb->GuestCallFrame;
	bool startIsCaller = false;
	const GuestCallRecord *nextRec = rec;
	if (!wibo_isRegisteredCode(start.rip)) {
		if (!rec) {
			return false;
		}
		guestCallContext(rec, &exCtx);
		wibo_contextToUnwind(&exCtx, &start);
		startIsCaller = true;
		nextRec = rec->prev;
	}
	// Vectored handlers run before the SEH search. On continue, execution
	// resumes with the (possibly edited) context, unless a continue handler
	// sends the search onward. With no continue handlers, continue resumes.
	{
		EXCEPTION_POINTERS pointers = {toGuestPtr(record), toGuestPtr(&exCtx)};
		if (runVectoredHandlers(g_vehList, &pointers) &&
			(!g_vchList || runVectoredHandlers(g_vchList, &pointers))) {
			contextToUcontext(&exCtx, uc);
			dropAbandonedGuestCallRecords(exCtx.Rsp);
			return true;
		}
	}
	GuestWalk walk;
	memset(&walk, 0, sizeof(walk));
	walk.record = record;
	walk.exCtx = &exCtx;
	// This dispatch owns the thread's fault. Any uhDone entries left by an
	// earlier dispatch that ended in a resume (which never returns here to
	// trim them) belong to finished unwinds and must not skip this one's
	// UHANDLERs. Entries added below live only for this dispatch: the
	// consolidate-callback rethrow case needs them within the dispatch, and
	// the resume paths clear them before landing.
	t_uhDoneCount = 0;
	switch (guestDispatch(&walk, &start, startIsCaller, nextRec)) {
	case GuestWalkContinueExecution:
		t_uhDoneCount = 0;
		contextToUcontext(&exCtx, uc);
		dropAbandonedGuestCallRecords(exCtx.Rsp);
		return true;
	case GuestWalkTargetReached:
		t_uhDoneCount = 0;
		contextToUcontext(&walk.landing, uc);
		dropAbandonedGuestCallRecords(walk.landing.Rsp);
		return true;
	default:
		break;
	}
	if (g_topLevelExceptionFilter && runTopLevelFilter64(record, &exCtx)) {
		contextToUcontext(&exCtx, uc);
		dropAbandonedGuestCallRecords(exCtx.Rsp);
		return true;
	}
	return false;
}

// RtlUnwindEx's unwind starts at the guest frame that called it, and the target is a frame established below the
// caller's frame. A NULL record is valid and unwinds with a synthesized STATUS_UNWIND record. A NULL target frame
// is an exit unwind: every frame unwinds to the end of the guest stack, then the thread terminates with
// returnValue as its exit code. The process stops if the target is not on the walk.
void kernel32_unwindTo(uint64_t targetFrame, uint64_t targetIp, EXCEPTION_RECORD *record, uint64_t returnValue) {
	const bool exitUnwind = targetFrame == 0;
	EXCEPTION_RECORD unwindRecord;
	if (!record) {
		memset(&unwindRecord, 0, sizeof(unwindRecord));
		unwindRecord.ExceptionCode = STATUS_UNWIND;
		record = &unwindRecord;
	}
	const GuestCallRecord *rec = currentThreadTeb->GuestCallFrame;
	if (!rec) {
		fprintf(stderr, "wibo: RtlUnwindEx called outside of a guest call\n");
		_exit(1);
	}
	WiboWin64Context original;
	guestCallContext(rec, &original);
	WiboContext64 start;
	wibo_contextToUnwind(&original, &start);
	GuestWalk walk;
	memset(&walk, 0, sizeof(walk));
	walk.record = record;
	walk.exitUnwind = exitUnwind;
	walk.targetFrame = targetFrame;
	walk.targetIp = targetIp;
	walk.returnValue = returnValue;
	const int uhDepth = t_uhDoneCount;
	GuestWalkResult unwindResult = guestUnwindFrom(&walk, &start, true, rec->prev);
	if (unwindResult != GuestWalkTargetReached && unwindResult != GuestWalkExited && t_dispatchDepth > 0) {
		// The caller is a handler invoked by an active dispatch. Its frame chain leads into host dispatch code,
		// not the guest stack. Retry from the dispatch origin, which names the original guest frames.
		t_uhDoneCount = uhDepth;
		memset(&walk, 0, sizeof(walk));
		walk.record = record;
		walk.exitUnwind = exitUnwind;
		walk.targetFrame = targetFrame;
		walk.targetIp = targetIp;
		walk.returnValue = returnValue;
		unwindResult = guestUnwindFrom(&walk, &t_dispatchStart, t_dispatchStartIsCaller, t_dispatchNextRec);
	}
	if (unwindResult == GuestWalkExited) {
		// Every guest frame has unwound. Terminate the thread; on the main
		// thread this ends the process. The uhDone record dies with it.
		kernel32_exitThreadInternal((DWORD)returnValue);
	}
	if (unwindResult == GuestWalkTargetReached) {
		// The MS CRT unwinds with STATUS_UNWIND_CONSOLIDATE to run catch funclets. Its callback runs the catch
		// on the target frame and returns the address to resume at. The callback runs on the host stack below
		// the abandoned frames, so its own stack use cannot clobber them, and the record stays readable above it.
		if (record->ExceptionCode == (DWORD)STATUS_UNWIND_CONSOLIDATE && record->NumberParameters >= 1) {
			// The records stay linked during the callback, since a nested search (a rethrow from the catch) walks
			// through the RtlUnwindEx caller to reach the frames outside the target.
			UnwindConsolidateProc callback = (UnwindConsolidateProc)(uintptr_t)record->ExceptionInformation[0];
			walk.landing.Rip = (uint64_t)(uintptr_t)call_UnwindConsolidateProc(callback, record);
			dropAbandonedGuestCallRecords(walk.landing.Rsp);
		}
		// Only the frames this walk unwound are scoped to it; outer walks keep their entries.
		t_uhDoneCount = uhDepth;
		resumeAtContext64(&walk.landing);
	}
	fprintf(stderr, "wibo: RtlUnwindEx could not unwind to frame 0x%llx\n", (unsigned long long)targetFrame);
	_exit(1);
}
#elif !defined(__linux__)
void kernel32_unwindTo(uint64_t targetFrame, uint64_t targetIp, EXCEPTION_RECORD *record, uint64_t returnValue) {
	(void)targetIp;
	(void)record;
	(void)returnValue;
	fprintf(stderr, "wibo: RtlUnwindEx is not supported on 32-bit guests; cannot unwind to 0x%llx\n",
			(unsigned long long)targetFrame);
	_exit(1);
}

void kernel32_landAtEflags(uint32_t esp, uint32_t ebp, uint32_t eip, uint32_t eax, uint32_t eflags) {
	(void)esp;
	(void)ebp;
	(void)eip;
	(void)eax;
	(void)eflags;
	fprintf(stderr, "wibo: longjmp is not supported on this host\n");
	_exit(1);
}

void kernel32_landAt(uint32_t esp, uint32_t ebp, uint32_t eip, uint32_t eax) {
	(void)esp;
	(void)ebp;
	(void)eip;
	(void)eax;
	fprintf(stderr, "wibo: longjmp is not supported on this host\n");
	_exit(1);
}

void kernel32_unwindToHook(uint32_t landingEsp, uint64_t targetFrame, EXCEPTION_RECORD *record, GuestUnwindHook hook,
						   void *hookArg) {
	(void)landingEsp;
	(void)record;
	(void)hook;
	(void)hookArg;
	fprintf(stderr, "wibo: C++ exceptions are not supported on this host; cannot unwind to 0x%llx\n",
			(unsigned long long)targetFrame);
	_exit(1);
}

void kernel32_guestCallerRegs(uint32_t *ebx, uint32_t *esi, uint32_t *edi, uint32_t *ebp, uint32_t *eip,
							  uint32_t *esp, uint32_t argBytes) {
	(void)ebx;
	(void)esi;
	(void)edi;
	(void)ebp;
	(void)eip;
	(void)esp;
	(void)argBytes;
	fprintf(stderr, "wibo: setjmp is not supported on this host\n");
	_exit(1);
}

void kernel32_landAt(uint32_t esp, uint32_t ebp, uint32_t eip, uint32_t eax) {
	(void)esp;
	(void)ebp;
	(void)eip;
	(void)eax;
	fprintf(stderr, "wibo: longjmp is not supported on this host\n");
	_exit(1);
}

void kernel32_unwindBelow(EXCEPTION_RECORD *record, uint64_t targetFrame) {
	(void)record;
	fprintf(stderr, "wibo: C++ exceptions are not supported on this host; cannot unwind below 0x%llx\n",
			(unsigned long long)targetFrame);
	_exit(1);
}

void kernel32_longjmpUnwind(uint32_t targetRegistration) {
	(void)targetRegistration;
	fprintf(stderr, "wibo: longjmp unwind is not supported on this host\n");
	_exit(1);
}
#else
// Link records from tools/gentramp.c. Each g2h call pushes one onto the host stack, and TEB.GuestCallFrame chains
// them innermost first. A record covers the guest stack from guestSp up to boundary, the guest seam of the enclosing
// host-to-guest call. hostSp is the host stack pointer that call left, where a landing resumes host state.
#if defined(__x86_64__)
typedef struct {
	uintptr_t prev;
	uintptr_t hostSp;
	uintptr_t boundary;
	uintptr_t guestSp;
} GuestLink;
_Static_assert(sizeof(GuestLink) == 32, "GuestLink must match the x86_64 emitThunk64 frame layout");
#else
typedef struct {
	uintptr_t prev;
	uintptr_t edi;
	uintptr_t esi;
	uintptr_t ebx;
	uintptr_t boundary;
	uintptr_t guestSp;
} GuestLink;
_Static_assert(sizeof(GuestLink) == 24, "GuestLink must match the i386 emitThunk32 frame layout");
#endif

// Register state applied by the landing asm below. Offsets are fixed by that asm.
// eflags is applied with popfl before the jump; 0 leaves flags untouched
// except for the popfl restore of the saved value, so callers that do not
// set it must still pass the flags the guest should resume with. The
// unwind and longjmp landings pass 0x202 (IF set, IOPL 0), matching the
// Win64 landing. The redirected-raise landing passes the handler's edited
// EFlags.
typedef struct {
	uint32_t eip;
	uint32_t esp;
	uint32_t ebp;
	uint32_t eax;
	uint32_t ebx;
	uint32_t esi;
	uint32_t edi;
	uint16_t fs;
	uint16_t gs;
	uint32_t eflags;
} GuestLanding;
_Static_assert(sizeof(GuestLanding) == 36 && offsetof(GuestLanding, fs) == 28 && offsetof(GuestLanding, gs) == 30 &&
				   offsetof(GuestLanding, eflags) == 32,
			   "GuestLanding layout is fixed by the landing asm");

#if defined(__i386__)
// Resumes guest code with the state in *landing. The selectors must already be the guest's in TEB.
// The flags slot is staged below the guest esp, then esp switches and
// popfl consumes it, leaving esp exact. popfl is not used on the host
// stack before the switch.
__asm__(".text\n"
		".globl wiboLandGuest\n"
		".type wiboLandGuest, @function\n"
		"wiboLandGuest:\n"
		"\tmovl 4(%esp), %ecx\n"
		"\tmovw 28(%ecx), %fs\n"
		"\tmovw 30(%ecx), %gs\n"
		"\tmovl 8(%ecx), %ebp\n"
		"\tmovl 4(%ecx), %esp\n"
		"\tsubl $4, %esp\n"
		"\tmovl 32(%ecx), %eax\n"
		"\tmovl %eax, (%esp)\n"
		"\tmovl 12(%ecx), %eax\n"
		"\tmovl 16(%ecx), %ebx\n"
		"\tmovl 20(%ecx), %esi\n"
		"\tmovl 24(%ecx), %edi\n"
		"\tpopfl\n"
		"\tjmp *(%ecx)\n"
		".size wiboLandGuest, .-wiboLandGuest\n"
		".previous\n");
extern void wiboLandGuest(const GuestLanding *landing) __attribute__((noreturn));
#elif defined(__x86_64__)
// The 32-bit resume stub takes eip in r8, esp in r9, the selectors in r11 and r12, and the rest in the GPRs.
// EFlags travel in r13 to wiboResumeGuest32, which hands them to the
// 32-bit trampoline below. The trampoline runs in 32-bit mode on the guest
// stack: it popfls the pushed flags and jumps to the landing eip, which
// wiboResumeGuest32 left in ebp. The far return to the trampoline carries
// the live host stack pointer in r9 via the normal path... no: r9 holds
// the guest esp per the stub contract. The trampoline switches esp from
// r9 itself. Order in wiboResumeGuest32's trampoline branch: selectors are
// NOT loaded there (they are loaded on the 3: path); the trampoline loads
// fs/gs from the values wiboLandGuest32 left in r11/r12 by reading them
// back out of the landing struct is impossible in 32-bit code. So
// wiboLandGuest32 loads fs/gs itself before jumping, and the trampoline
// branch in wiboResumeGuest32 runs after those loads. Restructure: the
// trampoline test moves below the selector loads.
__asm__(".text\n"
		".globl wiboLandGuest32\n"
		".type wiboLandGuest32, @function\n"
		"wiboLandGuest32:\n"
		".intel_syntax noprefix\n"
		"\tmov r10, rdi\n"
		"\tmov r8d, dword ptr [r10]\n"
		"\tmov r9d, dword ptr [r10+4]\n"
		"\tmovzx r11d, word ptr [r10+28]\n"
		"\tmovzx r12d, word ptr [r10+30]\n"
		"\tmov r13d, dword ptr [r10+32]\n"
		"\tmov ebp, dword ptr [r10+8]\n"
		"\tmov eax, dword ptr [r10+12]\n"
		"\tmov ebx, dword ptr [r10+16]\n"
		"\tmov esi, dword ptr [r10+20]\n"
		"\tmov edi, dword ptr [r10+24]\n"
		"\tjmp wiboResumeGuest32\n"
		".att_syntax prefix\n"
		".size wiboLandGuest32, .-wiboLandGuest32\n"
		".previous\n");
extern void wiboLandGuest32(const GuestLanding *landing) __attribute__((noreturn));
#endif

// The guest's ebx, esi and edi as the landing's link record saved them.
__attribute__((no_stack_protector)) static void linkGuestRegs(const GuestLink *link, uint32_t *ebx, uint32_t *esi,
															  uint32_t *edi) {
#if defined(__x86_64__)
	// The x86_64 g2h thunk pushes ebp, esi, edi, ebx, so guestSp+0 is ebx, +4 is edi, and +8 is esi.
	const uint32_t *slots = (const uint32_t *)link->guestSp;
	*ebx = slots[0];
	*edi = slots[1];
	*esi = slots[2];
#else
	*ebx = (uint32_t)link->ebx;
	*esi = (uint32_t)link->esi;
	*edi = (uint32_t)link->edi;
#endif
}

// The host stack pointer the enclosing host-to-guest call left. A landing sets it so the h2g exit pops its frame.
__attribute__((no_stack_protector)) static uintptr_t linkHostSp(const GuestLink *link) {
#if defined(__x86_64__)
	return link->hostSp;
#else
	return (uintptr_t)(link + 1);
#endif
}

enum { kUnwindMaxFrames = 65536 };

__attribute__((no_stack_protector)) static bool guestStackRange(TEB *teb, uintptr_t addr, uintptr_t len) {
	uintptr_t lo = (uintptr_t)teb->Tib.StackLimit;
	uintptr_t hi = (uintptr_t)teb->Tib.StackBase;
	return addr >= lo && addr <= hi && len <= hi - addr && !(addr & 3);
}

// The exception chain must lead from TEB.ExceptionList to target, with every entry on the guest stack and each
// entry above the one before it. Checked before any handler runs, so a corrupt chain stops the unwind up front.
__attribute__((no_stack_protector)) static bool unwindChainValid(TEB *teb, uintptr_t target) {
	GUEST_PTR frame = teb->Tib.ExceptionList;
	for (int depth = 0; depth < kUnwindMaxFrames && (uintptr_t)frame != target; depth++) {
		if (frame == (GUEST_PTR)-1 || !guestStackRange(teb, (uintptr_t)frame, sizeof(EXCEPTION_REGISTRATION))) {
			return false;
		}
		GUEST_PTR next = ((const EXCEPTION_REGISTRATION *)(uintptr_t)frame)->Next;
		if (next != (GUEST_PTR)-1 && next <= frame) {
			return false;
		}
		frame = next;
	}
	return (uintptr_t)frame == target;
}

typedef struct {
	const GuestLink *link;
	uintptr_t ebp;
} UnwindSite;

// Finds the guest frame that holds target, following the frame-pointer chain from the RtlUnwindEx caller. Each guest
// frame saves its caller's ebp at its base, so the slot readAt holds the callee's saved ebp and the caller's frame
// spans [readAt + 8, fp). The chain crosses a host-to-guest seam where a frame's saved ebp equals the record's
// boundary. The walk then continues in the enclosing record's guest frames, at its guestSp. Host frames are not
// walked, so a frame built without a frame pointer ends the walk.
__attribute__((no_stack_protector)) static bool findUnwindSite(TEB *teb, uintptr_t target, UnwindSite *site) {
	const GuestLink *seg = teb->GuestCallFrame;
	if (!seg) {
		return false;
	}
	uintptr_t readAt = seg->guestSp + kRaiseSlotEbp;
	for (int depth = 0; depth < kUnwindMaxFrames; depth++) {
		if (!guestStackRange(teb, readAt, 4)) {
			return false;
		}
		uintptr_t fp = *(const uint32_t *)readAt;
		if (fp == seg->boundary) {
			const GuestLink *prev = (const GuestLink *)seg->prev;
			if (!prev || prev->guestSp + kRaiseSlotEbp <= readAt) {
				return false;
			}
			readAt = prev->guestSp + kRaiseSlotEbp;
			seg = prev;
			continue;
		}
		if (fp <= readAt || !guestStackRange(teb, fp, 4)) {
			return false;
		}
		if (target >= readAt + 8 && target < fp) {
			site->link = seg;
			site->ebp = fp;
			return true;
		}
		readAt = fp;
	}
	return false;
}

// Unwind passes on the stack. Entering another from inside an unwind
// handler is a collided unwind: the nested pass wins and lands directly,
// abandoning the outer pass (its host frames are discarded by the landing).
static int g_unwinding;

// Runs each handler below target with EXCEPTION_UNWINDING set. The target's own handler is not called, as in Wine's
// __regs_RtlUnwind. Any disposition other than ExceptionContinueSearch aborts the unwind.
__attribute__((no_stack_protector)) static bool runUnwindHandlers(TEB *teb, GuestExceptionFrame *staged,
																 uintptr_t target) {
	GUEST_PTR frame = teb->Tib.ExceptionList;
	while ((uintptr_t)frame != target && frame != (GUEST_PTR)-1 && frame != 0) {
		const EXCEPTION_REGISTRATION *registration = (const EXCEPTION_REGISTRATION *)(uintptr_t)frame;
		GUEST_PTR next = registration->Next;
		teb->Tib.ExceptionList = next;
		LONG disposition = call_PEXCEPTION_ROUTINE_CDECL((PEXCEPTION_ROUTINE_CDECL)(uintptr_t)registration->Handler,
														 staged->pointers.ExceptionRecord, frame,
														 staged->pointers.ContextRecord, 0);
		if (disposition != ExceptionContinueSearch) {
			return false;
		}
		frame = next;
	}
	return true;
}

_Noreturn static void unwindFailed(const char *reason, uint64_t targetFrame) {
	fprintf(stderr, "wibo: RtlUnwindEx to 0x%llx failed: %s\n", (unsigned long long)targetFrame, reason);
	_exit(1);
}

// RtlUnwindEx's unwind starts at the guest frame that called it, and the target is a frame established below that
// caller. A NULL record is valid and unwinds with a synthesized STATUS_UNWIND record. A NULL target frame is an
// exit unwind: every registration unwinds to the end of the chain, then the thread terminates with returnValue as
// its exit code. No landing site is needed in that case. For a real target, every check runs before a handler
// does, so a failed check leaves no handler half-run.
//
// The landing discards the host frames between the caller and the enclosing host-to-guest call, without running their
// cleanup. A host lock held in that span stays held.
// Shared by kernel32_unwindTo and kernel32_unwindToHook. hook, when set, runs after the frames below the target have
// unwound and before the guest resumes; it returns the EIP to resume at. The C++ throw path uses it to run a catch
// funclet on the stack the throw left.
static void unwindGuest(uint64_t targetFrame, uint32_t landingEsp, uint64_t targetIp, GuestUnwindHook hook,
						void *hookArg, EXCEPTION_RECORD *record, uint64_t returnValue) {
	TEB *teb = currentThreadTeb;
	const bool exitUnwind = targetFrame == 0;
	const bool collided = g_unwinding > 0;
	const GuestLink *rec = teb->GuestCallFrame;
	if (!rec || !guestStackRange(teb, rec->guestSp, kRaiseSlotEsp)) {
		unwindFailed("RtlUnwindEx called outside of a guest call", targetFrame);
	}
	// x86 Windows ignores TargetIp: RtlUnwind returns to its caller, still on the caller's stack. The MSVC runtime
	// always passes its own return address, and its helpers need that stack. Any other TargetIp lands in the target.
	const bool returnToCaller =
		!exitUnwind && !hook && targetIp == *(const uint32_t *)(rec->guestSp + kRaiseSlotEip);
	UnwindSite site;
	memset(&site, 0, sizeof(site));
	if (!exitUnwind) {
		if (!unwindChainValid(teb, (uintptr_t)targetFrame)) {
			unwindFailed("the target is not on the exception chain", targetFrame);
		}
		if (returnToCaller) {
			// The caller's own frame resumes, so only the guest segment that holds the target is needed.
			site.link = rec;
			while (site.link && (uintptr_t)targetFrame >= (uintptr_t)site.link->boundary) {
				site.link = (const GuestLink *)site.link->prev;
			}
			if (!site.link) {
				unwindFailed("the target is not in a guest call", targetFrame);
			}
		} else if (!findUnwindSite(teb, (uintptr_t)targetFrame, &site)) {
			unwindFailed("the target's guest frame is not reachable by frame pointers", targetFrame);
		}
	}

	EXCEPTION_RECORD unwindRecord;
	if (!record) {
		memset(&unwindRecord, 0, sizeof(unwindRecord));
		unwindRecord.ExceptionCode = STATUS_UNWIND;
		record = &unwindRecord;
	}
	EXCEPTION_RECORD unwinding = *record;
	unwinding.ExceptionFlags |= EXCEPTION_UNWINDING;
	if (exitUnwind) {
		unwinding.ExceptionFlags |= EXCEPTION_EXIT_UNWIND;
	}
	if (collided) {
		unwinding.ExceptionFlags |= EXCEPTION_COLLIDED_UNWIND;
	}

	uintptr_t g0 = rec->guestSp;
	CONTEXT ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
	ctx.Eip = *(const uint32_t *)(g0 + kRaiseSlotEip);
	ctx.Esp = (uint32_t)(g0 + kRaiseSlotEsp);
	ctx.Ebp = *(const uint32_t *)(g0 + kRaiseSlotEbp);
	ctx.Eax = (uint32_t)returnValue;
	linkGuestRegs(rec, &ctx.Ebx, &ctx.Esi, &ctx.Edi);
	GuestExceptionFrame *staged = stageGuestExceptionFrame(teb, &unwinding, &ctx);
	if (!staged) {
		unwindFailed("no guest stack for the unwind record", targetFrame);
	}

	// The handler runs on the guest stack below the staged frame. A collided
	// nested unwind stages below this one; the outer pass already popped its
	// current registration, so the nested walk starts below it and cannot
	// re-enter its handler. Both landings are noreturn, so the depth restore
	// here is unreachable on the nested path.
	g_unwinding++;
	teb->CurrentStackPointer = staged;
	bool unwound = runUnwindHandlers(teb, staged, (uintptr_t)targetFrame);
	teb->CurrentStackPointer = rec->guestSp == 0 ? NULL : (void *)rec->guestSp;
	g_unwinding--;
	if (!unwound) {
		unwindFailed("a handler did not continue the search", targetFrame);
	}
	if (exitUnwind) {
		// Every registration has unwound. Terminate the thread; on the main
		// thread this ends the process.
		kernel32_exitThreadInternal((DWORD)returnValue);
	}

	GuestLanding state;
	memset(&state, 0, sizeof(state));
	state.eflags = 0x202;
	state.eip = hook ? hook(hookArg) : (uint32_t)targetIp;
	state.esp = landingEsp;
	state.ebp = (uint32_t)site.ebp;
	state.eax = (uint32_t)returnValue;
	linkGuestRegs(site.link, &state.ebx, &state.esi, &state.edi);
	if (returnToCaller) {
		// The handler that called RtlUnwind never returns to the dispatcher, so the links below the target are dropped
		// here as well. A later exception would otherwise stop at the abandoned host-to-guest seam.
		const uint32_t kArgBytes = 4 * sizeof(uint32_t);
		state.esp = (uint32_t)(g0 + kRaiseSlotEsp) + kArgBytes;
		state.ebp = *(const uint32_t *)(g0 + kRaiseSlotEbp);
		linkGuestRegs(rec, &state.ebx, &state.esi, &state.edi);
	}
	state.fs = teb->CurrentFsSelector;
	state.gs = teb->CurrentGsSelector;

	teb->GuestBoundary = (void *)site.link->boundary;
	teb->GuestCallFrame = (void *)site.link->prev;
	teb->CurrentStackPointer = (void *)linkHostSp(site.link);
#if defined(__i386__)
	// The selectors are swapped as the h2g exit expects: TEB holds the host's while guest code runs.
	uint16_t hostFs, hostGs;
	__asm__("mov %%fs, %0" : "=r"(hostFs));
	__asm__("mov %%gs, %0" : "=r"(hostGs));
	teb->CurrentFsSelector = hostFs;
	teb->CurrentGsSelector = hostGs;
	wiboLandGuest(&state);
#else
	// Setting the fs base is the last host action. Host TLS is unreachable afterwards.
	if (syscall(SYS_arch_prctl, ARCH_SET_FS, (unsigned long)(uintptr_t)teb) != 0) {
		_exit(1);
	}
	wiboLandGuest32(&state);
#endif
}

void kernel32_unwindTo(uint64_t targetFrame, uint64_t targetIp, EXCEPTION_RECORD *record, uint64_t returnValue) {
	unwindGuest(targetFrame, (uint32_t)targetFrame, targetIp, NULL, NULL, record, returnValue);
}

// Guest callee-saved registers and continuation of the innermost guest caller (the g2h thunk slots).
// esp is the caller's stack pointer before it pushed this call's arguments.
void kernel32_guestCallerRegs(uint32_t *ebx, uint32_t *esi, uint32_t *edi, uint32_t *ebp, uint32_t *eip,
							  uint32_t *esp, uint32_t argBytes) {
	const GuestLink *link = currentThreadTeb->GuestCallFrame;
	const uint32_t *slots = (const uint32_t *)(uintptr_t)link->guestSp;
	linkGuestRegs(link, ebx, esi, edi);
	*ebp = slots[kRaiseSlotEbp / 4];
	*eip = slots[kRaiseSlotEip / 4];
	// guestSp points at the thunk's saved slots. The caller esp is past
	// them (kRaiseSlotEsp) minus the call arguments still on the stack:
	// _setjmp3 passes argBytes 8 (buf+init), RtlCaptureContext passes 0.
	// On x86_64 hosts argBytes had no effect either; the landing esp was
	// already guestSp+20 and _setjmp3 ignored it. Keep one rule for both.
	*esp = (uint32_t)(link->guestSp + kRaiseSlotEsp - argBytes);
}

// The link whose guestSp a captured esp belongs to: the first link, innermost
// first, whose guestSp range covers esp (guestSp <= esp < boundary), or the
// innermost link when none does (longjmp from the setjmp depth itself).
// Landing on that link discards every host frame entered after _setjmp3,
// including frames entered through host callbacks such as qsort comparators.
__attribute__((no_stack_protector)) static const GuestLink *linkForGuestEsp(const GuestLink *head, uint32_t esp) {
	const GuestLink *link = head;
	const GuestLink *fallback = head;
	while (link) {
		if (link->guestSp && (uintptr_t)esp >= link->guestSp) {
			if (!link->boundary || esp < link->boundary) {
				return link;
			}
			if (!fallback) fallback = link;
		}
		link = (const GuestLink *)link->prev;
	}
	return fallback ? fallback : head;
}

// Resumes guest code at an exact register state, discarding host frames to the
// link that owns the landing esp.
void kernel32_landAtEflags(uint32_t esp, uint32_t ebp, uint32_t eip, uint32_t eax, uint32_t eflags) {
	TEB *teb = currentThreadTeb;
	const GuestLink *link = linkForGuestEsp(teb->GuestCallFrame, esp);
	GuestLanding state;
	memset(&state, 0, sizeof(state));
	state.eflags = eflags;
	state.eip = eip;
	state.esp = esp;
	state.ebp = ebp;
	state.eax = eax;
	linkGuestRegs(link, &state.ebx, &state.esi, &state.edi);
	state.fs = teb->CurrentFsSelector;
	state.gs = teb->CurrentGsSelector;
	teb->GuestBoundary = (void *)link->boundary;
	teb->GuestCallFrame = (void *)link->prev;
	teb->CurrentStackPointer = (void *)linkHostSp(link);
#if defined(__i386__)
	uint16_t hostFs, hostGs;
	__asm__("mov %%fs, %0" : "=r"(hostFs));
	__asm__("mov %%gs, %0" : "=r"(hostGs));
	teb->CurrentFsSelector = hostFs;
	teb->CurrentGsSelector = hostGs;
	wiboLandGuest(&state);
#else
	if (syscall(SYS_arch_prctl, ARCH_SET_FS, (unsigned long)(uintptr_t)teb) != 0) {
		_exit(1);
	}
	wiboLandGuest32(&state);
#endif
}

void kernel32_landAt(uint32_t esp, uint32_t ebp, uint32_t eip, uint32_t eax) {
	kernel32_landAtEflags(esp, ebp, eip, eax, 0x202);
}

void kernel32_unwindToHook(uint32_t landingEsp, uint64_t targetFrame, EXCEPTION_RECORD *record, GuestUnwindHook hook,
						   void *hookArg) {
	unwindGuest(targetFrame, landingEsp, 0, hook, hookArg, record, 0);
}

void kernel32_unwindBelow(EXCEPTION_RECORD *record, uint64_t targetFrame) {
	TEB *teb = currentThreadTeb;
	record->ExceptionFlags |= EXCEPTION_UNWINDING;
	if (!runUnwindHandlers(teb, (GuestExceptionFrame *)record, (uintptr_t)targetFrame)) {
		unwindFailed("a handler did not continue the search", targetFrame);
	}
	record->ExceptionFlags &= ~EXCEPTION_UNWINDING;
}

// Unwind handlers for every registration above the setjmp target, innermost
// first. The staged record carries EXCEPTION_UNWINDING (without
// EXCEPTION_TARGET_UNWIND, which would suppress EH3 __finally scopes) so
// handlers (EH3, CxxFrameHandler) run their cleanups and return
// ContinueSearch; the target frame itself is left registered and live.
__attribute__((no_stack_protector)) void kernel32_longjmpUnwind(uint32_t targetRegistration) {
	TEB *teb = currentThreadTeb;
	if ((uintptr_t)teb->Tib.ExceptionList == (uintptr_t)targetRegistration) {
		return;
	}
	EXCEPTION_RECORD record;
	memset(&record, 0, sizeof(record));
	record.ExceptionCode = STATUS_UNWIND;
	record.ExceptionFlags = EXCEPTION_UNWINDING;
	CONTEXT ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
	const GuestLink *link = teb->GuestCallFrame;
	if (!link) {
		return;
	}
	const uint32_t *slots = (const uint32_t *)(uintptr_t)link->guestSp;
	ctx.Ebp = slots[kRaiseSlotEbp / 4];
	ctx.Eip = slots[kRaiseSlotEip / 4];
	ctx.Esp = (uint32_t)(link->guestSp + kRaiseSlotEsp);
	linkGuestRegs(link, &ctx.Ebx, &ctx.Esi, &ctx.Edi);
	GuestExceptionFrame *staged = stageGuestExceptionFrame(teb, &record, &ctx);
	if (!staged) {
		return;
	}
	// A target that is not on the chain (for example a stale
	// _setjmp3 buffer) must not walk off the end: stop at the chain end
	// instead. runUnwindHandlers already stops at -1/0.
	if (targetRegistration != 0 && targetRegistration != 0xFFFFFFFFu) {
		uint32_t frame = (uint32_t)teb->Tib.ExceptionList;
		bool found = false;
		for (int depth = 0; frame != 0xFFFFFFFFu && frame != 0 && depth < 65536; depth++) {
			if (frame == targetRegistration) { found = true; break; }
			frame = *(const uint32_t *)(uintptr_t)frame;
		}
		if (!found) {
			targetRegistration = 0xFFFFFFFFu;
		}
	}
	void *savedSp = teb->CurrentStackPointer;
	teb->CurrentStackPointer = staged;
	if (!runUnwindHandlers(teb, staged, (uintptr_t)targetRegistration)) {
		teb->CurrentStackPointer = savedSp;
		unwindFailed("a handler did not continue the search during longjmp unwind", targetRegistration);
	}
	teb->CurrentStackPointer = savedSp;
}
#endif

// The stack protector reads the canary through %gs on i386, which is not reliable in a signal frame.
// SA_NODEFER is not set, so a fault while this handler runs is fatal (the kernel resets to SIG_DFL).
// Returning from this function resumes the guest when a handler continued execution.
__attribute__((no_stack_protector)) static void reportHostFault(int sig, siginfo_t *info, void *uctx) {
#if defined(__linux__) && !defined(WIBO_GUEST64)
	GuestFaultState state = {0};
#if defined(__i386__)
	TEB *guestTeb = restoreHostSegmentsForGuestFault(uctx, &state);
#else
	TEB *guestTeb = restoreHostFsForGuestFault(uctx, &state);
#endif
#endif
	uintptr_t ip = 0;
	uintptr_t err = 0;
	faultRegisters(uctx, &ip, &err);

	EXCEPTION_RECORD record;
	memset(&record, 0, sizeof(record));
	// A host fault ip can lie above the guest address range. Truncate it instead of trapping.
	record.ExceptionAddress = (GUEST_PTR)(uintptr_t)ip;
		if (sig == SIGSEGV || sig == SIGBUS) {
			record.ExceptionCode = STATUS_ACCESS_VIOLATION;
			record.NumberParameters = 2;
		// The x86 page-fault error code has bit 1 set for writes.
		record.ExceptionInformation[0] = (err & 2) ? 1 : 0;
		record.ExceptionInformation[1] = (ULONG_PTR)(uintptr_t)info->si_addr;
	} else if (sig == SIGILL) {
		record.ExceptionCode = STATUS_ILLEGAL_INSTRUCTION;
	} else if (info->si_code == FPE_INTDIV) {
		record.ExceptionCode = STATUS_INTEGER_DIVIDE_BY_ZERO;
	} else if (info->si_code == FPE_INTOVF) {
		record.ExceptionCode = STATUS_INTEGER_OVERFLOW;
	} else {
		record.ExceptionCode = STATUS_FLOAT_DIVIDE_BY_ZERO;
	}
#if defined(__linux__) && !defined(WIBO_GUEST64)
	if (guestTeb && resumeGuestFault(guestTeb, &state, &record, uctx)) {
		return;
	}
#endif
#if defined(WIBO_GUEST64)
	if (dispatchHostFault(uctx, &record)) {
		return;
	}
#endif
	reportUnhandledException(&record);
}

void kernel32_installFaultHandlers(void) {
	stack_t altStack;
	memset(&altStack, 0, sizeof(altStack));
	altStack.ss_sp = g_faultAltStack;
	altStack.ss_size = sizeof(g_faultAltStack);
	sigaltstack(&altStack, NULL);

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = reportHostFault;
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGILL, &sa, NULL);
	sigaction(SIGFPE, &sa, NULL);
}

void WINAPI RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments,
						   const ULONG_PTR *lpArguments) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RaiseException(0x%x, 0x%x, %u, %p)\n", dwExceptionCode, dwExceptionFlags, nNumberOfArguments,
			  lpArguments);
	EXCEPTION_RECORD record;
	memset(&record, 0, sizeof(record));
	record.ExceptionCode = dwExceptionCode;
	// Only EXCEPTION_NONCONTINUABLE is caller-settable. A rethrow copies the unwind bits of the record it
	// came from, and passing them on would make the search pass take the unwind path.
	record.ExceptionFlags = dwExceptionFlags & EXCEPTION_NONCONTINUABLE;
#if defined(WIBO_GUEST64)
	// The return address points into the thunk, so the raise site is the guest return address the thunk recorded.
	const GuestCallRecord *callRecord = currentThreadTeb->GuestCallFrame;
	record.ExceptionAddress = callRecord ? callRecord->returnAddress : (uint64_t)(uintptr_t)__builtin_return_address(0);
#else
	record.ExceptionAddress = toGuestPtr(__builtin_return_address(0));
#endif
	if (lpArguments) {
		DWORD count = nNumberOfArguments < (DWORD)EXCEPTION_MAXIMUM_PARAMETERS ? nNumberOfArguments
																			   : (DWORD)EXCEPTION_MAXIMUM_PARAMETERS;
		record.NumberParameters = count;
		memcpy(record.ExceptionInformation, lpArguments, count * sizeof(ULONG_PTR));
	}
#if !defined(WIBO_GUEST64)
	if (resumeRaisedException(&record)) {
		return;
	}
#else
	if (resumeRaisedException64(&record)) {
		return;
	}
#endif
	reportUnhandledException(&record);
}

// Host-side entry for the ntdll RtlCaptureContext forward (dll/ntdll.c).
// ctrl flow: ntdll thunk -> here. The guest caller record is innermost.
void kernel32_captureContext(GUEST_PTR ContextRecord) {
	RtlCaptureContext((PCONTEXT)ContextRecord);
}

void WINAPI RtlCaptureContext(PCONTEXT ContextRecord) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlCaptureContext(%p)\n", (void *)(uintptr_t)ContextRecord);
#if defined(WIBO_GUEST64)
	// The innermost record belongs to this call, so its return address is the guest code that called us.
	const GuestCallRecord *rec = currentThreadTeb->GuestCallFrame;
	if (!rec) {
		fprintf(stderr, "wibo: RtlCaptureContext called outside of a guest call\n");
		_exit(1);
	}
	guestCallContext(rec, (WiboWin64Context *)(uintptr_t)ContextRecord);
#else
	// Same capture as _setjmp3: the innermost thunk link slots hold the
	// caller registers. Volatile registers (eax/ecx/edx) and segment slots
	// stay zero, matching the Win64 capture. Flags report the full set the
	// structure carries, as Wine does.
	CONTEXT *ctx = (CONTEXT *)(uintptr_t)ContextRecord;
	if (!ctx || !currentThreadTeb->GuestCallFrame) {
		fprintf(stderr, "wibo: RtlCaptureContext called outside of a guest call\n");
		_exit(1);
	}
	memset(ctx, 0, sizeof(*ctx));
	ctx->ContextFlags = CONTEXT_FULL;
	kernel32_guestCallerRegs(&ctx->Ebx, &ctx->Esi, &ctx->Edi, &ctx->Ebp, &ctx->Eip, &ctx->Esp, 0);
	ctx->EFlags = 0x202;
#endif
}

PVOID WINAPI RtlPcToFileHeader(PVOID PcValue, PVOID *BaseOfImage) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlPcToFileHeader(%p)\n", PcValue);
	ModuleInfo *info = wibo_moduleInfoFromAddress(PcValue);
	PVOID base = info && info->executable ? (PVOID)info->executable->imageBase : NULL;
	if (BaseOfImage) {
		*BaseOfImage = base;
	}
	return base;
}

PVOID WINAPI AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("AddVectoredExceptionHandler(%u, %p)\n", First, (void *)Handler);
	return addVectored(&g_vehList, First, Handler);
}

void WINAPI RemoveVectoredExceptionHandler(PVOID Handle) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RemoveVectoredExceptionHandler(%p)\n", Handle);
	removeVectored(&g_vehList, Handle);
}

PVOID WINAPI AddVectoredContinueHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("AddVectoredContinueHandler(%u, %p)\n", First, (void *)Handler);
	return addVectored(&g_vchList, First, Handler);
}

void WINAPI RemoveVectoredContinueHandler(PVOID Handle) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RemoveVectoredContinueHandler(%p)\n", Handle);
	removeVectored(&g_vchList, Handle);
}

LPTOP_LEVEL_EXCEPTION_FILTER WINAPI
SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER lpTopLevelExceptionFilter) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: SetUnhandledExceptionFilter(%p)\n", lpTopLevelExceptionFilter);
	LPTOP_LEVEL_EXCEPTION_FILTER previous = g_topLevelExceptionFilter;
	g_topLevelExceptionFilter = lpTopLevelExceptionFilter;
	return previous;
}

LONG WINAPI UnhandledExceptionFilter(PEXCEPTION_POINTERS ExceptionInfo) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("UnhandledExceptionFilter(%p)\n", ExceptionInfo);
	if (!g_topLevelExceptionFilter) {
		return EXCEPTION_CONTINUE_SEARCH;
	}
	return call_LPTOP_LEVEL_EXCEPTION_FILTER(g_topLevelExceptionFilter, ExceptionInfo);
}

UINT WINAPI SetErrorMode(UINT uMode) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: SetErrorMode(%u)\n", uMode);
	UINT previous = g_processErrorMode;
	g_processErrorMode = uMode;
	return previous;
}
