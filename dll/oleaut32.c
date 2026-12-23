#include "oleaut32.h"

#include "common.h"
#include "context.h"
#include "errors.h"
#include "heap.h"
#include "kernel32/internal.h"
#include "modules.h"

#include <string.h>

// Returns a string pointer, The preceding uint contains the length in bytes (excluding NUL terminator).
GUEST_PTR WINAPI SysAllocString(LPCWSTR psz) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SysAllocString(%p)\n", psz);
	if (!psz) {
		return GUEST_NULL;
	}
	size_t len = 0;
	while (psz[len]) {
		++len;
	}
	uint8_t *block = (uint8_t *)wibo_heap_guestMalloc(4 + (len + 1) * sizeof(uint16_t));
	if (!block) {
		return GUEST_NULL;
	}
	uint32_t bytes = (uint32_t)(len * sizeof(uint16_t));
	memcpy(block, &bytes, 4);
	memcpy(block + 4, psz, (len + 1) * sizeof(uint16_t));
	return toGuestPtr(block + 4);
}

GUEST_PTR WINAPI SysAllocStringLen(LPCWSTR psz, UINT len) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SysAllocStringLen(%p, %u)\n", psz, len);
	if (len > (UINT32_MAX - 6) / sizeof(uint16_t)) {
		return GUEST_NULL;
	}
	const uint32_t bytes = (uint32_t)(len * sizeof(uint16_t));
	uint8_t *block = (uint8_t *)wibo_heap_guestMalloc((size_t)bytes + 6);
	if (!block) {
		return GUEST_NULL;
	}
	memcpy(block, &bytes, 4);
	if (psz) {
		memcpy(block + 4, psz, bytes);
	} else {
		memset(block + 4, 0, bytes);
	}
	memset(block + 4 + bytes, 0, sizeof(uint16_t));
	return toGuestPtr(block + 4);
}

void WINAPI SysFreeString(LPWSTR bstrString) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SysFreeString(%p)\n", bstrString);
	if (bstrString) {
		wibo_heap_guestFree((uint8_t *)bstrString - 4);
	}
}

UINT WINAPI SysStringLen(LPCWSTR pbstr) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SysStringLen(%p)\n", pbstr);
	if (!pbstr) {
		return 0;
	}
	uint32_t bytes;
	memcpy(&bytes, (const uint8_t *)pbstr - 4, 4);
	return bytes / sizeof(uint16_t);
}

// VariantInit/VariantClear. Ordinals per Wine oleaut32: 8=Init, 9=Clear.
// Clear frees BSTR payloads only; other types just reset vt is wrong:
// Wine leaves scalar vt untouched (verified). Only VT_BSTR frees+resets.
#define VT_EMPTY_LOCAL 0
#define VT_BSTR_LOCAL 8

void WINAPI VariantInit(VARIANT *pvarg) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("VariantInit(%p)\n", pvarg);
	if (!pvarg) {
		return;
	}
	memset(pvarg, 0, sizeof(*pvarg));
}

HRESULT WINAPI VariantClear(VARIANT *pvarg) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("VariantClear(%p)\n", pvarg);
	if (!pvarg) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return (HRESULT)0x80070057;
	}
	if (pvarg->vt == VT_BSTR_LOCAL && pvarg->bstrVal) {
		SysFreeString(pvarg->bstrVal);
		memset(pvarg, 0, sizeof(*pvarg));
	}
	return 0; // S_OK
}

#include "oleaut32_trampolines.h"

static void *resolveByOrdinal(uint16_t ordinal) {
	switch (ordinal) {
	case 2:
		return (void *)thunk_oleaut32_SysAllocString;
	case 4:
		return (void *)thunk_oleaut32_SysAllocStringLen;
	case 6:
		return (void *)thunk_oleaut32_SysFreeString;
	case 7:
		return (void *)thunk_oleaut32_SysStringLen;
	case 8:
		return (void *)thunk_oleaut32_VariantInit;
	case 9:
		return (void *)thunk_oleaut32_VariantClear;
	}
	return NULL;
}

const ModuleStub lib_oleaut32 = {
	.names =
		(const char *[]){
			"oleaut32",
			NULL,
		},
	.byName = oleaut32ThunkByName,
	.byOrdinal = resolveByOrdinal,
};
