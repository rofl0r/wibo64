#include "ole32.h"

#include "common.h"
#include "context.h"
#include "errors.h"
#include "modules.h"

#include <string.h>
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

HRESULT WINAPI CoCreateInstance(const GUID *rclsid, LPVOID pUnkOuter, DWORD dwClsContext, const GUID *riid,
								GUEST_PTR *ppv) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: CoCreateInstance(0x%x, %p, %d, 0x%x, %p)\n", rclsid->Data1, pUnkOuter, dwClsContext, riid->Data1,
			  *ppv);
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

#include "ole32_trampolines.h"

const ModuleStub lib_ole32 = {
	.names =
		(const char *[]){
			"ole32",
			NULL,
		},
	.byName = ole32ThunkByName,
};
