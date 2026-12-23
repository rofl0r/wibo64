#include "ole32.h"

#include "common.h"
#include "context.h"
#include "errors.h"
#include "heap.h"
#include "modules.h"
#include "ole32_trampolines.h"
#include "strutil.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <unistd.h>

#define E_INVALIDARG ((HRESULT)0x80070057)
#define CO_E_CLASSSTRING ((HRESULT)0x800401F3)

static const GUID kGuidNull = {0, 0, 0, {0, 0, 0, 0, 0, 0, 0, 0}};

// Random GUID (version 4). CoCreateGuid and rpcrt4 UuidCreate share this.
// Returns 0 on success, E_INVALIDARG for NULL, E_FAIL if entropy fails.
int ole32_fillRandomGuid(GUID *out) {
	if (!out) {
		return (int)E_INVALIDARG;
	}
	unsigned char bytes[16];
	size_t got = 0;
	while (got < sizeof(bytes)) {
		ssize_t n = getrandom(bytes + got, sizeof(bytes) - got, 0);
		if (n <= 0) {
			FILE *f = fopen("/dev/urandom", "rb");
			if (!f) {
				return (int)0x80004005; // E_FAIL
			}
			size_t m = fread(bytes + got, 1, sizeof(bytes) - got, f);
			fclose(f);
			if (m == 0) {
				return (int)0x80004005;
			}
			got += m;
			continue;
		}
		got += (size_t)n;
	}
	bytes[6] = (bytes[6] & 0x0F) | 0x40;
	bytes[8] = (bytes[8] & 0x3F) | 0x80;
	memcpy(out, bytes, sizeof(bytes));
	// GUID fields are big-endian on the wire for Data1..3; memcpy of random
	// bytes is fine (values are opaque), but keep Data2/Data3 byte order
	// stable for StringFromGUID2 round-trips by leaving bytes as-is.
	return 0;
}

HRESULT WINAPI CoCreateGuid(GUID *pguid) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("CoCreateGuid(%p)\n", pguid);
	int rc = ole32_fillRandomGuid(pguid);
	return (HRESULT)rc;
}

static bool hexDigitValue(uint16_t codeUnit, uint8_t *value) {
	if (codeUnit >= '0' && codeUnit <= '9') {
		*value = (uint8_t)(codeUnit - '0');
		return true;
	}
	if (codeUnit >= 'a' && codeUnit <= 'f') {
		*value = (uint8_t)(10 + codeUnit - 'a');
		return true;
	}
	if (codeUnit >= 'A' && codeUnit <= 'F') {
		*value = (uint8_t)(10 + codeUnit - 'A');
		return true;
	}
	return false;
}

static bool parseFixedHex(const uint16_t **cursor, size_t digits, uint64_t *valueOut) {
	*valueOut = 0;
	for (size_t i = 0; i < digits; ++i) {
		uint16_t codeUnit = (*cursor)[i];
		uint8_t digitValue = 0;
		if (!hexDigitValue(codeUnit, &digitValue)) {
			return false;
		}
		*valueOut = (*valueOut << 4) | digitValue;
	}
	*cursor += digits;
	return true;
}

static bool expectChar(const uint16_t **cursor, uint16_t expected) {
	if (**cursor != expected) {
		return false;
	}
	++*cursor;
	return true;
}

static HRESULT parseGuidString(const uint16_t *first, const uint16_t *last, GUID *out) {
	const uint16_t *cursor = first;

	if (cursor >= last) {
		return CO_E_CLASSSTRING;
	}

	if (*cursor != '{') {
		return CO_E_CLASSSTRING;
	}

	++cursor;
	if (cursor >= last || *(last - 1) != '}') {
		return CO_E_CLASSSTRING;
	}
	--last;

	if ((size_t)(last - cursor) != 36) {
		return CO_E_CLASSSTRING;
	}

	uint64_t data1 = 0;
	if (!parseFixedHex(&cursor, 8, &data1) || !expectChar(&cursor, '-'))
		return CO_E_CLASSSTRING;

	uint64_t data2 = 0;
	if (!parseFixedHex(&cursor, 4, &data2) || !expectChar(&cursor, '-'))
		return CO_E_CLASSSTRING;

	uint64_t data3 = 0;
	if (!parseFixedHex(&cursor, 4, &data3) || !expectChar(&cursor, '-'))
		return CO_E_CLASSSTRING;

	uint64_t data4Prefix = 0;
	if (!parseFixedHex(&cursor, 4, &data4Prefix) || !expectChar(&cursor, '-'))
		return CO_E_CLASSSTRING;

	uint64_t data4Suffix = 0;
	if (!parseFixedHex(&cursor, 12, &data4Suffix))
		return CO_E_CLASSSTRING;

	if (cursor != last) {
		return CO_E_CLASSSTRING;
	}

	out->Data1 = (unsigned int)data1;
	out->Data2 = (unsigned short)data2;
	out->Data3 = (unsigned short)data3;
	out->Data4[0] = (unsigned char)((data4Prefix >> 8) & 0xFF);
	out->Data4[1] = (unsigned char)(data4Prefix & 0xFF);
	for (int i = 0; i < 6; ++i) {
		int shift = (5 - i) * 8;
		out->Data4[2 + i] = (unsigned char)((data4Suffix >> shift) & 0xFF);
	}

	return S_OK;
}

HRESULT WINAPI CoInitialize(LPVOID pvReserved) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: CoInitialize(%p)\n", pvReserved);
	(void)pvReserved;
	return 0; // S_OK
}

void WINAPI CoUninitialize(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: CoUninitialize()\n");
}

static const GUID kClsidMultiLanguage = {
	0x275c23e2, 0x3747, 0x11d0, {0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46}};
static const GUID kIidMultiLanguage = {0x275c23e1, 0x3747, 0x11d0, {0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46}};
static const GUID kIidMultiLanguage2 = {0xdccfc164, 0x2b38, 0x11d2, {0xb7, 0xec, 0x00, 0xc0, 0x4f, 0x8f, 0x5d, 0x9a}};
static const GUID kIidUnknown = {0, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};

static bool guidEquals(const GUID *a, const GUID *b) { return memcmp(a, b, sizeof(*a)) == 0; }

typedef struct {
	UINT uiCodePage;
	UINT uiInternetEncoding;
	WCHAR wszCharset[50];
} MIMECSETINFO;

typedef struct {
	const char *name;
	UINT codePage;
	const char *canonical;
} CharsetEntry;

static const CharsetEntry kCharsets[] = {
	{"utf-8", 65001, "utf-8"},
	{"utf8", 65001, "utf-8"},
	{"unicode-1-1-utf-8", 65001, "utf-8"},
	{"utf-16", 1200, "utf-16"},
	{"utf-16le", 1200, "utf-16"},
	{"unicode", 1200, "utf-16"},
	{"utf-16be", 1201, "utf-16be"},
	{"us-ascii", 20127, "us-ascii"},
	{"ascii", 20127, "us-ascii"},
	{"iso-8859-1", 28591, "iso-8859-1"},
	{"latin1", 28591, "iso-8859-1"},
	{"windows-1252", 1252, "windows-1252"},
	{"cp1252", 1252, "windows-1252"},
	{"ks_c_5601-1987", 949, "ks_c_5601-1987"},
	{"euc-kr", 949, "euc-kr"},
	{"cp949", 949, "euc-kr"},
	{"shift_jis", 932, "shift_jis"},
	{"shift-jis", 932, "shift_jis"},
	{"sjis", 932, "shift_jis"},
	{"cp932", 932, "shift_jis"},
	{"gb2312", 936, "gb2312"},
	{"gbk", 936, "gb2312"},
	{"cp936", 936, "gb2312"},
	{"big5", 950, "big5"},
	{"cp950", 950, "big5"},
};

enum { kMLangSlotCount = 30, kMLangGetCharsetInfoSlot = 7 };

static GUEST_PTR *g_multiLanguage;
static pthread_once_t g_multiLanguageOnce = PTHREAD_ONCE_INIT;

// One stateless object serves every caller, so AddRef and Release do not count.
static void createMultiLanguage(void) {
	GUEST_PTR *object = wibo_heap_guestMalloc(sizeof(GUEST_PTR) * (1 + kMLangSlotCount));
	if (!object) {
		return;
	}
	GUEST_PTR *vtable = object + 1;
	for (int i = 0; i < kMLangSlotCount; ++i) {
		vtable[i] = toGuestPtr((void *)thunk_ole32_MLang_Unsupported);
	}
	vtable[0] = toGuestPtr((void *)thunk_ole32_MLang_QueryInterface);
	vtable[1] = toGuestPtr((void *)thunk_ole32_MLang_AddRef);
	vtable[2] = toGuestPtr((void *)thunk_ole32_MLang_Release);
	vtable[kMLangGetCharsetInfoSlot] = toGuestPtr((void *)thunk_ole32_MLang_GetCharsetInfo);
	object[0] = toGuestPtr(vtable);
	g_multiLanguage = object;
}

HRESULT WINAPI MLang_QueryInterface(PVOID self, const GUID *riid, GUEST_PTR *ppv) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("MLang_QueryInterface(%p, %p, %p)\n", self, riid, ppv);
	if (!riid || !ppv) {
		return E_INVALIDARG;
	}
	if (guidEquals(riid, &kIidUnknown) || guidEquals(riid, &kIidMultiLanguage) ||
		guidEquals(riid, &kIidMultiLanguage2)) {
		*ppv = toGuestPtr(self);
		return 0; // S_OK
	}
	*ppv = GUEST_NULL;
	return (HRESULT)0x80004002; // E_NOINTERFACE
}

ULONG WINAPI MLang_AddRef(PVOID self) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("MLang_AddRef(%p)\n", self);
	return 2;
}

ULONG WINAPI MLang_Release(PVOID self) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("MLang_Release(%p)\n", self);
	return 1;
}

HRESULT WINAPI MLang_GetCharsetInfo(PVOID self, LPCWSTR charset, PVOID info) {
	HOST_CONTEXT_GUARD();
	(void)self;
	if (!charset || !info) {
		return E_INVALIDARG;
	}
	char *name = wideStringToString(charset, -1);
	const CharsetEntry *found = NULL;
	for (size_t i = 0; i < sizeof(kCharsets) / sizeof(kCharsets[0]) && !found; ++i) {
		if (strcasecmp(name, kCharsets[i].name) == 0) {
			found = &kCharsets[i];
		}
	}
	DEBUG_LOG("MLang_GetCharsetInfo(%s) -> %u\n", name, found ? found->codePage : 0);
	free(name);
	if (!found) {
		return (HRESULT)0x80004005; // E_FAIL
	}
	MIMECSETINFO *result = info;
	memset(result, 0, sizeof(*result));
	result->uiCodePage = found->codePage;
	result->uiInternetEncoding = found->codePage;
	for (size_t i = 0; found->canonical[i]; ++i) {
		result->wszCharset[i] = (WCHAR)found->canonical[i];
	}
	return 0; // S_OK
}

// The argument count of the method is unknown here, so a PE32 caller's stack could not be cleaned up on return.
HRESULT WINAPI MLang_Unsupported(PVOID self) {
	HOST_CONTEXT_GUARD();
	(void)self;
	fprintf(stderr, "wibo: call to an unimplemented IMultiLanguage method\n");
	abort();
}

HRESULT WINAPI CoCreateInstance(const GUID *rclsid, LPVOID pUnkOuter, DWORD dwClsContext, const GUID *riid,
								GUEST_PTR *ppv) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: CoCreateInstance(0x%x, %p, %d, 0x%x, %p)\n", rclsid->Data1, pUnkOuter, dwClsContext, riid->Data1,
			  *ppv);
	if (guidEquals(rclsid, &kClsidMultiLanguage)) {
		pthread_once(&g_multiLanguageOnce, createMultiLanguage);
		if (!g_multiLanguage) {
			return (HRESULT)0x8007000E; // E_OUTOFMEMORY
		}
		return MLang_QueryInterface(g_multiLanguage, riid, ppv);
	}
	*ppv = 0;
	// E_POINTER is returned when ppv is NULL, which isn't true here, but returning 1 results
	// in a segfault with mwcceppc.exe when it's told to include directories that don't exist
	return 0x80004003; // E_POINTER
}

HRESULT WINAPI CLSIDFromString(LPCWSTR lpsz, GUID *pclsid) {
	HOST_CONTEXT_GUARD();

	if (pclsid == NULL) {
		return E_INVALIDARG;
	}

	if (lpsz == NULL) {
		*pclsid = kGuidNull;
		return S_OK;
	}

	const uint16_t *begin = lpsz;
	const uint16_t *end = begin;
	while (*end) {
		++end;
	}

	if (begin == end) {
		return CO_E_CLASSSTRING;
	}

	return parseGuidString(begin, end, pclsid);
}

int WINAPI StringFromGUID2(GUID *guid, LPWSTR buffer, int cbSize) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("StringFromGUID2(%p, %p, %d)\n", guid, buffer, cbSize);
	if (!guid || !buffer || cbSize <= 0) {
		return 0;
	}
	// The text is 38 characters plus terminator. Wine needs 39 slots and
	// returns that count. Short buffers get only a terminator and 0.
	if (cbSize < 39) {
		buffer[0] = 0;
		return 0;
	}
	char narrow[40];
	snprintf(narrow, sizeof(narrow), "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", guid->Data1, guid->Data2,
			 guid->Data3, guid->Data4[0], guid->Data4[1], guid->Data4[2], guid->Data4[3], guid->Data4[4],
			 guid->Data4[5], guid->Data4[6], guid->Data4[7]);
	for (size_t i = 0; i < 39; i++) {
		buffer[i] = (uint16_t)(unsigned char)narrow[i];
	}
	return 39;
}

const ModuleStub lib_ole32 = {
	.names =
		(const char *[]){
			"ole32",
			NULL,
		},
	.byName = ole32ThunkByName,
};
