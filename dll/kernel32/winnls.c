#include "winnls.h"

#include "codepage.h"

#include "context.h"
#include "cutil.h"
#include "errors.h"
#include "heap.h"
#include "internal.h"
#include "kernel32.h"
#include "kernel32_trampolines.h"
#include "strutil.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define kNormIgnoreCase ((DWORD)0x00000001)
#define kNormIgnoreNonSpace ((DWORD)0x00000002)
#define kNormIgnoreSymbols ((DWORD)0x00000004)
#define kSortStringSort ((DWORD)0x00001000)
#define LCID_INSTALLED ((DWORD)0x00000001)
#define LCID_SUPPORTED ((DWORD)0x00000002)
#define LCID_ALTERNATE_SORTS ((DWORD)0x00000004)
#define kEnUsLcid ((LCID)0x0409)
#define kInvariantLcid ((LCID)0x007f)
#define LOCALE_ALLOW_NEUTRAL_NAMES ((DWORD)0x08000000)
#define kLocaleNoUserOverride ((DWORD)0x80000000u)
#define kLocaleReturnNumber ((DWORD)0x20000000u)
#define kLocaleFlagMask ((DWORD)0xF0000000u)

static const uint8_t kShiftJisLeadRanges[][2] = {{0x81, 0x9F}, {0xE0, 0xFC}};
static const uint8_t kDbcsLeadRanges[][2] = {{0x81, 0xFE}};

// en-US collation, three levels. Primary: base letter (accents and
// case folded, digits in code order, punctuation/space weak with
// weight 0 unless SORT_STRINGSORT). Secondary: accent (plain first).
// Tertiary: case (lower first). Expansions: AE ligature and sharp s.
// This is the user locale wibo reports everywhere (0x0409), computed
// in-process so glibc and musl hosts agree. Other LCIDs keep this
// order; see docs limitations.
typedef struct {
	uint32_t primary;   // 0 = ignorable at primary level
	uint32_t secondary; // 0 = none/plain, 1 = accented mark
	uint32_t tertiary;  // 0 = lower/unmarked, 1 = upper
	uint32_t code;      // original code unit for final tie-breaks
} CollationWeight;

static bool collationBase(unsigned cp, uint32_t *primary, uint32_t *secondary, uint32_t *tertiary) {
	*secondary = 0;
	*tertiary = 0;
	if (cp >= '0' && cp <= '9') {
		*primary = 5 + (cp - '0');
		return true;
	}
	if (cp >= 'A' && cp <= 'Z') {
		*primary = 21 + (cp - 'A');
		*tertiary = 1;
		return true;
	}
	if (cp >= 'a' && cp <= 'z') {
		*primary = 21 + (cp - 'a');
		return true;
	}
	if (cp < 0x80) {
		return false;
	}
	// Latin-1 letters sort as their base letter with a secondary mark.
	// Uppercase range folds to lowercase with tertiary set.
	bool upper = false;
	if (cp >= 0xC0 && cp <= 0xDE && cp != 0xD7 && cp != 0xD0 && cp != 0xDE) {
		upper = true;
		cp += 0x20;
	} else if (cp == 0xD0 || cp == 0xDE) {
		upper = true;
		cp += 0x20;
	}
	if (upper) {
		*tertiary = 1;
	}
	if (cp == 0xF0) { // eth sorts as d
		*primary = 21 + ('d' - 'a');
		*secondary = 1;
		return true;
	}
	if (cp == 0xFE) { // thorn sorts as t
		*primary = 21 + ('t' - 'a');
		*secondary = 1;
		return true;
	}
	if (cp >= 0xE0 && cp <= 0xFF && cp != 0xF7) {
		static const unsigned char baseOf[256] = {
			[0xE0] = 'a', [0xE1] = 'a', [0xE2] = 'a', [0xE3] = 'a', [0xE4] = 'a', [0xE5] = 'a',
			[0xE8] = 'e', [0xE9] = 'e', [0xEA] = 'e', [0xEB] = 'e',
			[0xEC] = 'i', [0xED] = 'i', [0xEE] = 'i', [0xEF] = 'i',
			[0xF1] = 'n',
			[0xF2] = 'o', [0xF3] = 'o', [0xF4] = 'o', [0xF5] = 'o', [0xF6] = 'o',
			[0xF8] = 'o',
			[0xF9] = 'u', [0xFA] = 'u', [0xFB] = 'u', [0xFC] = 'u',
			[0xFD] = 'y', [0xFF] = 'y',
		};
		unsigned base = baseOf[cp];
		if (base) {
			*primary = 21 + (base - 'a');
			*secondary = 1;
			return true;
		}
	}
	return false;
}

static bool collationWeight(const uint16_t *s, size_t len, size_t *index, DWORD flags, CollationWeight *out) {
	while (*index < len) {
		unsigned cp = s[*index];
		(*index)++;
		out->code = cp;
		out->primary = 0;
		out->secondary = 0;
		out->tertiary = 0;
		// AE and sharp s expand via a pending slot in the caller.
		if (cp == 0xC6 || cp == 0xE6) { // AE ligature
			out->primary = 21;
			out->tertiary = (cp == 0xC6) ? 1 : 0;
			return true;
		}
		if (cp == 0xDF) { // sharp s expands to ss; first s here.
			out->primary = 21 + ('s' - 'a');
			return true;
		}
		uint32_t primary = 0, secondary = 0, tertiary = 0;
		if (collationBase(cp, &primary, &secondary, &tertiary)) {
			out->primary = primary;
			out->secondary = secondary;
			out->tertiary = tertiary;
			return true;
		}
		// Non-letter weak ranks (Wine en-US probes): space/tab lowest,
		// dot and underscore next, other punctuation just above, and
		// hyphen above letters. Digits occupy 5..14 in collationBase,
		// letters start at 11, so weak ranks sit below digits except
		// hyphen. Which exact values matter only through ordering
		// against letters, digits, and end-of-string (0).
		bool isSpace = (cp == ' ' || cp == '\t');
		bool isSymbol = cp < 0x80 && !((cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') ||
									  (cp >= 'a' && cp <= 'z'));
		if ((flags & kNormIgnoreSymbols) != 0 && isSymbol && !isSpace) {
			continue;
		}
		if ((flags & kNormIgnoreNonSpace) != 0 && isSpace) {
			continue;
		}
		out->secondary = 0;
		out->tertiary = 0;
		if (isSpace) {
			out->primary = 1;
		} else if (cp == '.') {
			out->primary = 2;
		} else if (cp == '_') {
			out->primary = 3;
		} else if (cp == '-') {
			out->primary = 100;
		} else if (isSymbol) {
			out->primary = 4;
		} else {
			out->primary = 4;
		}
		if ((flags & kSortStringSort) != 0) {
			// Punctuation keeps code order at the primary level.
			out->primary = isSpace ? 1 : 4;
			out->secondary = cp;
		}
		return true;
	}
	return false;
}

static int collationCompareLevels(const uint16_t *a, size_t aLen, const uint16_t *b, size_t bLen, DWORD flags) {
	// Materialize weights (with AE/sharp-s expansion) then compare
	// level by level. Weak punctuation keeps primary 0 entries so
	// length at primary level counts letters only (Wine: "a " after
	// "a", "a-b" after "ab" because the shorter letter sequence is
	// decided by the trailing letter, not by the weak mark).
	size_t capA = aLen * 2 + 1, capB = bLen * 2 + 1;
	CollationWeight *wa = xcalloc(capA, sizeof(*wa));
	CollationWeight *wb = xcalloc(capB, sizeof(*wb));
	size_t na = 0, nb = 0;
	size_t ia = 0, ib = 0;
	int pendingA = -1, pendingB = -1;
	while (ia < aLen || pendingA >= 0) {
		CollationWeight w = {0};
		if (pendingA >= 0) {
			w.primary = (uint32_t)pendingA;
			pendingA = -1;
		} else {
			if (!collationWeight(a, aLen, &ia, flags, &w)) {
				break;
			}
			if (w.code == 0xC6 || w.code == 0xE6) {
				pendingA = 21 + ('e' - 'a');
			} else if (w.code == 0xDF) {
				pendingA = 21 + ('s' - 'a');
			}
		}
		if (na < capA) {
			wa[na++] = w;
		}
	}
	while (ib < bLen || pendingB >= 0) {
		CollationWeight w = {0};
		if (pendingB >= 0) {
			w.primary = (uint32_t)pendingB;
			pendingB = -1;
		} else {
			if (!collationWeight(b, bLen, &ib, flags, &w)) {
				break;
			}
			if (w.code == 0xC6 || w.code == 0xE6) {
				pendingB = 21 + ('e' - 'a');
			} else if (w.code == 0xDF) {
				pendingB = 21 + ('s' - 'a');
			}
		}
		if (nb < capB) {
			wb[nb++] = w;
		}
	}
	int result = 2;
	for (int level = 0; level < 3 && result == 2; level++) {
		if (level == 1 && (flags & kNormIgnoreNonSpace) != 0) {
			continue;
		}
		if (level == 2 && (flags & kNormIgnoreCase) != 0) {
			continue;
		}
		size_t n = na < nb ? na : nb;
		size_t pa = 0, pb = 0;
		while (pa < na || pb < nb) {
			bool ha = pa < na;
			bool hb = pb < nb;
			if (!ha && !hb) {
				break;
			}
			if (!ha) {
				result = 1;
				break;
			}
			if (!hb) {
				result = 3;
				break;
			}
			uint32_t va = level == 0 ? wa[pa].primary : level == 1 ? wa[pa].secondary : wa[pa].tertiary;
			uint32_t vb = level == 0 ? wb[pb].primary : level == 1 ? wb[pb].secondary : wb[pb].tertiary;
			if (level == 0 && (flags & kSortStringSort) != 0 && wa[pa].primary == vb && va == vb) {
				// Equal primaries under stringsort fall through to the
				// code tie-break in pa/pb advancement below via
				// secondary=code encoding on weak entries.
			}
			if (va != vb) {
				result = va < vb ? 1 : 3;
				break;
			}
			pa++;
			pb++;
		}
	}
	if (result == 2) {
		// Final tie-breaks: stringsort compares raw codes; otherwise
		// longer significant length loses (Wine: "a " after "a",
		// "ab" before "a-b" decided earlier, equal here means same
		// letters with different weak marks: more weak marks sorts
		// after fewer only when a trailing weak mark exists. Use
		// total weight count, then raw codes.
		if ((flags & kSortStringSort) != 0) {
			size_t n = na < nb ? na : nb;
			for (size_t i = 0; i < n; i++) {
				if (wa[i].code != wb[i].code) {
					result = wa[i].code < wb[i].code ? 1 : 3;
					break;
				}
				if (wa[i].primary != wb[i].primary) {
					result = wa[i].primary < wb[i].primary ? 1 : 3;
					break;
				}
			}
			if (result == 2 && na != nb) {
				result = na < nb ? 1 : 3;
			}
		} else if (na != nb) {
			// "a-b" (3 entries) vs "ab" (2): Wine puts "ab" first, so
			// the string with extra weak marks sorts after. Shorter
			// total wins. "a " vs "a": same rule.
			result = na < nb ? 1 : 3;
		}
	}
	free(wa);
	free(wb);
	return result;
}

int kernel32_compareWideStrings(const uint16_t *a, size_t aLen, const uint16_t *b, size_t bLen, DWORD dwCmpFlags) {
	return collationCompareLevels(a, aLen, b, bLen, dwCmpFlags);
}

int kernel32_compareStrings(const char *a, size_t aLen, const char *b, size_t bLen, DWORD dwCmpFlags) {
	// Widen Latin-1 bytes to code units, then reuse the wide comparator.
	uint16_t *wa = xcalloc(aLen ? aLen : 1, sizeof(*wa));
	uint16_t *wb = xcalloc(bLen ? bLen : 1, sizeof(*wb));
	for (size_t i = 0; i < aLen; i++) {
		wa[i] = (unsigned char)a[i];
	}
	for (size_t i = 0; i < bLen; i++) {
		wb[i] = (unsigned char)b[i];
	}
	int result = collationCompareLevels(wa, aLen, wb, bLen, dwCmpFlags);
	free(wa);
	free(wb);
	return result;
}

static const char *localeInfoString(int LCType) {
	switch (LCType) {
	case 4100: // LOCALE_IDEFAULTANSICODEPAGE
		return "28591";
	case 4097: // LOCALE_SENGLANGUAGE
		return "Lang";
	case 4098: // LOCALE_SENGCOUNTRY
		return "Country";
	case 0x1: // LOCALE_ILANGUAGE
		return "0001";
	case 0x15: // LOCALE_SINTLSYMBOL
		return "Currency";
	case 0x14: // LOCALE_SCURRENCY
		return "sCurrency";
	case 0x16: // LOCALE_SMONDECIMALSEP
		return ".";
	case 0x17: // LOCALE_SMONTHOUSANDSEP
		return ",";
	case 0x18: // LOCALE_SMONGROUPING
		return ";";
	case 0x50: // LOCALE_SPOSITIVESIGN
		return "";
	case 0x51: // LOCALE_SNEGATIVESIGN
		return "-";
	case 0x1A: // LOCALE_IINTLCURRDIGITS
	case 0x19: // LOCALE_ICURRDIGITS
		return "2";
	default:
		DEBUG_LOG("STUB: GetLocaleInfo LCType 0x%x not implemented\n", LCType);
		return "";
	}
}

// Expects a lowercased name.
static bool isEnUsLocaleName(const char *lowered) {
	return strcmp(lowered, "en-us") == 0 || strcmp(lowered, "en_us") == 0 ||
		   strcmp(lowered, "!x-sys-default-locale") == 0;
}

static bool isInByteRanges(BYTE testChar, const uint8_t ranges[][2], size_t count) {
	for (size_t i = 0; i < count; ++i) {
		if (testChar >= ranges[i][0] && testChar <= ranges[i][1]) {
			return true;
		}
	}
	return false;
}

UINT WINAPI GetOEMCP(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetOEMCP() -> %u\n", 437);
	return 437;
}

void WINAPI SetFileApisToOEM(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SetFileApisToOEM()\n");
	// File names stay in the narrow encoding this runtime already uses.
}

UINT WINAPI GetACP(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetACP() -> %u\n", 28591);
	return 28591; // Latin1 (ISO/IEC 8859-1)
}

LANGID WINAPI GetSystemDefaultLangID(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: GetSystemDefaultLangID()\n");
	return 0;
}

LANGID WINAPI GetUserDefaultUILanguage(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: GetUserDefaultUILanguage()\n");
	return 0;
}

int WINAPI GetUserDefaultLocaleName(LPWSTR lpLocaleName, int cchLocaleName) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetUserDefaultLocaleName(%p, %d)\n", lpLocaleName, cchLocaleName);
	if (!lpLocaleName || cchLocaleName < 0) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	static const uint16_t localeName[] = u"en-US";
	const int requiredChars = (int)(sizeof(localeName) / sizeof(localeName[0]));
	if (cchLocaleName < requiredChars) {
		kernel32_setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	memcpy(lpLocaleName, localeName, sizeof(localeName));
	return requiredChars;
}

LCID WINAPI LocaleNameToLCID(LPCWSTR lpName, DWORD dwFlags) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("LocaleNameToLCID(%p, 0x%x)\n", lpName, dwFlags);
	if (dwFlags & ~LOCALE_ALLOW_NEUTRAL_NAMES) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if (!lpName) {
		return kEnUsLcid;
	}

	char *localeName = wideStringToString(lpName, -1);
	if (localeName[0] == '\0') {
		free(localeName);
		return kInvariantLcid;
	}

	char *normalized = stringToLower(localeName, strlen(localeName));
	free(localeName);
	bool isEnUs = isEnUsLocaleName(normalized);
	free(normalized);
	if (isEnUs) {
		return kEnUsLcid;
	}

	kernel32_setLastError(ERROR_INVALID_PARAMETER);
	return 0;
}

BOOL WINAPI GetCPInfo(UINT CodePage, LPCPINFO lpCPInfo) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetCPInfo(%u, %p)\n", CodePage, lpCPInfo);

	if (!lpCPInfo) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	const bool doubleByte = kernel32_isDoubleByteCodePage(CodePage);
	lpCPInfo->MaxCharSize = CodePage == 65001 ? 4 : doubleByte ? 2 : 1;
	memset(lpCPInfo->DefaultChar, 0, MAX_DEFAULTCHAR);
	lpCPInfo->DefaultChar[0] = '?';
	memset(lpCPInfo->LeadByte, 0, MAX_LEADBYTES);
	// LeadByte holds up to five inclusive ranges and ends with a zero pair.
	size_t used = 0;
	for (int b = 0x80; doubleByte && b < 0x100 && used + 2 < MAX_LEADBYTES; ++b) {
		if (!IsDBCSLeadByteEx(CodePage, (BYTE)b)) {
			continue;
		}
		lpCPInfo->LeadByte[used++] = (BYTE)b;
		while (b + 1 < 0x100 && IsDBCSLeadByteEx(CodePage, (BYTE)(b + 1))) {
			++b;
		}
		lpCPInfo->LeadByte[used++] = (BYTE)b;
	}
	return TRUE;
}

int WINAPI CompareStringA(LCID Locale, DWORD dwCmpFlags, LPCSTR lpString1, int cchCount1, LPCSTR lpString2,
						  int cchCount2) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("CompareStringA(%u, %u, %s, %d, %s, %d)\n", Locale, dwCmpFlags, lpString1 ? lpString1 : "(null)",
			  cchCount1, lpString2 ? lpString2 : "(null)", cchCount2);
	(void)Locale;
	if (!lpString1 || !lpString2) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	if (cchCount1 < 0) {
		cchCount1 = (int)strlen(lpString1);
	}
	if (cchCount2 < 0) {
		cchCount2 = (int)strlen(lpString2);
	}

	return kernel32_compareStrings(lpString1, (size_t)cchCount1, lpString2, (size_t)cchCount2, dwCmpFlags);
}

int WINAPI CompareStringW(LCID Locale, DWORD dwCmpFlags, LPCWCH lpString1, int cchCount1, LPCWCH lpString2,
						  int cchCount2) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("CompareStringW(%u, %u, %p, %d, %p, %d)\n", Locale, dwCmpFlags, lpString1, cchCount1, lpString2,
			  cchCount2);
	(void)Locale;
	if (!lpString1 || !lpString2) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	size_t len1 = cchCount1 >= 0 ? (size_t)cchCount1 : wstrlen(lpString1);
	size_t len2 = cchCount2 >= 0 ? (size_t)cchCount2 : wstrlen(lpString2);
	return kernel32_compareWideStrings(lpString1, len1, lpString2, len2, dwCmpFlags);
}

BOOL WINAPI IsValidCodePage(UINT CodePage) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("IsValidCodePage(%u)\n", CodePage);
	(void)CodePage;
	return TRUE;
}

BOOL WINAPI IsValidLocale(LCID Locale, DWORD dwFlags) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("IsValidLocale(%u, 0x%x)\n", Locale, dwFlags);
	(void)Locale;
	if (dwFlags != 0 && (dwFlags & ~(LCID_INSTALLED | LCID_SUPPORTED | LCID_ALTERNATE_SORTS)) != 0) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return TRUE;
}

int WINAPI GetLocaleInfoA(LCID Locale, LCTYPE LCType, LPSTR lpLCData, int cchData) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetLocaleInfoA(%u, %u, %p, %d)\n", Locale, LCType, lpLCData, cchData);
	(void)Locale;

	const char *value = localeInfoString((int)LCType);
	size_t required = strlen(value) + 1;

	if (cchData == 0) {
		return (int)required;
	}
	if (!lpLCData || cchData < 0) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if ((size_t)cchData < required) {
		kernel32_setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	memcpy(lpLCData, value, required);
	return (int)required;
}

int WINAPI GetLocaleInfoW(LCID Locale, LCTYPE LCType, LPWSTR lpLCData, int cchData) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetLocaleInfoW(%u, %u, %p, %d)\n", Locale, LCType, lpLCData, cchData);
	(void)Locale;

	const char *info = localeInfoString((int)LCType);
	size_t required = strlen(info) + 1;

	if (cchData == 0) {
		return (int)required;
	}
	if (!lpLCData || cchData < 0) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if ((size_t)cchData < required) {
		kernel32_setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	uint16_t *wide = stringToWideString(info, required - 1);
	memcpy(lpLCData, wide, required * sizeof(uint16_t));
	free(wide);
	return (int)required;
}

int WINAPI GetLocaleInfoEx(LPCWSTR lpLocaleName, LCTYPE LCType, LPWSTR lpLCData, int cchData) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetLocaleInfoEx(%p, %u, %p, %d)\n", lpLocaleName, LCType, lpLCData, cchData);

	if (cchData < 0) {
		kernel32_setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	DWORD lctypeFlags = (DWORD)LCType & kLocaleFlagMask;
	const DWORD kSupportedFlags = kLocaleNoUserOverride;
	if ((lctypeFlags & kLocaleReturnNumber) != 0 || (lctypeFlags & ~kSupportedFlags) != 0) {
		kernel32_setLastError(ERROR_INVALID_FLAGS);
		return 0;
	}

	if (lpLocaleName) {
		char *localeName = wideStringToString(lpLocaleName, -1);
		char *normalized = stringToLower(localeName, strlen(localeName));
		bool supported = normalized[0] == '\0' || isEnUsLocaleName(normalized);
		if (!supported) {
			DEBUG_LOG("GetLocaleInfoEx: unsupported locale name '%s'\n", localeName);
			free(localeName);
			free(normalized);
			kernel32_setLastError(ERROR_INVALID_PARAMETER);
			return 0;
		}
		free(localeName);
		free(normalized);
	}

	DWORD baseType = (DWORD)LCType & ~kLocaleFlagMask;
	const char *info = localeInfoString((int)baseType);
	size_t required = strlen(info) + 1;

	if (cchData == 0) {
		return (int)required;
	}
	if (!lpLCData) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if ((size_t)cchData < required) {
		kernel32_setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	uint16_t *wide = stringToWideString(info, required - 1);
	memcpy(lpLCData, wide, required * sizeof(uint16_t));
	free(wide);
	return (int)required;
}

BOOL WINAPI EnumSystemLocalesA(LOCALE_ENUMPROCA lpLocaleEnumProc, DWORD dwFlags) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("EnumSystemLocalesA(%p, 0x%x)\n", lpLocaleEnumProc, dwFlags);
	(void)dwFlags;
	if (!lpLocaleEnumProc) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	static const char kDefaultLocaleId[] = "00000409"; // en-US
	char *localeId = wibo_heap_guestMalloc(sizeof(kDefaultLocaleId));
	if (!localeId) {
		kernel32_setLastError(ERROR_NOT_ENOUGH_MEMORY);
		return FALSE;
	}
	memcpy(localeId, kDefaultLocaleId, sizeof(kDefaultLocaleId));
	BOOL ret = call_LOCALE_ENUMPROCA(lpLocaleEnumProc, localeId);
	wibo_heap_guestFree(localeId);
	return ret;
}

LCID WINAPI GetUserDefaultLCID(void) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: GetUserDefaultLCID()\n");
	return 0x0409; // en-US
}

BOOL WINAPI IsDBCSLeadByte(BYTE TestChar) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: IsDBCSLeadByte(%u)\n", TestChar);
	(void)TestChar;
	return FALSE;
}

BOOL WINAPI IsDBCSLeadByteEx(UINT CodePage, BYTE TestChar) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("IsDBCSLeadByteEx(%u, %u)\n", CodePage, TestChar);

	kernel32_setLastError(ERROR_SUCCESS);
	switch (CodePage) {
	case 932: // Shift-JIS
		return isInByteRanges(TestChar, kShiftJisLeadRanges, 2);
	case 936:  // GBK
	case 949:  // Korean
	case 950:  // Big5
	case 1361: // Johab
		return isInByteRanges(TestChar, kDbcsLeadRanges, 1);
	case 0: // CP_ACP
	case 1: // CP_OEMCP
	case 2: // CP_MACCP
	case 3: // CP_THREAD_ACP
	default:
		return FALSE;
	}
}

int WINAPI LCMapStringW(LCID Locale, DWORD dwMapFlags, LPCWCH lpSrcStr, int cchSrc, LPWSTR lpDestStr, int cchDest) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("LCMapStringW(%u, 0x%x, %p, %d, %p, %d)\n", Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
	(void)Locale;
	if (!lpSrcStr || cchSrc == 0) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	bool nullTerminated = cchSrc < 0;
	size_t srcLen = nullTerminated ? (wstrlen(lpSrcStr) + 1) : (size_t)cchSrc;
	if (srcLen == 0) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	if (!lpDestStr || cchDest == 0) {
		return (int)srcLen;
	}
	if (cchDest < (int)srcLen) {
		kernel32_setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	if (dwMapFlags & (0x00000400u | 0x00000800u)) { // LCMAP_SORTKEY | LCMAP_BYTEREV
		DEBUG_LOG("LCMapStringW: unsupported mapping flags 0x%x\n", dwMapFlags);
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	unsigned int casingFlags = dwMapFlags & (0x00000200u | 0x00000100u); // UPPERCASE | LOWERCASE
	uint16_t *buffer = xmalloc(srcLen * sizeof(uint16_t));
	for (size_t i = 0; i < srcLen; ++i) {
		uint16_t ch = lpSrcStr[i];
		if (casingFlags == 0x00000200u) {
			buffer[i] = wcharToUpper(ch);
		} else if (casingFlags == 0x00000100u) {
			buffer[i] = wcharToLower(ch);
		} else {
			buffer[i] = ch;
		}
	}

	memcpy(lpDestStr, buffer, srcLen * sizeof(uint16_t));
	free(buffer);
	return (int)srcLen;
}

BOOL WINAPI IsValidLocaleName(LPCWSTR lpLocaleName) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("IsValidLocaleName(%p)\n", lpLocaleName);
	return lpLocaleName != NULL;
}

int WINAPI LCMapStringEx(LPCWSTR lpLocaleName, DWORD dwMapFlags, LPCWCH lpSrcStr, int cchSrc, LPWSTR lpDestStr,
						 int cchDest, LPVOID lpVersionInformation, LPVOID lpReserved, LPVOID sortHandle) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("LCMapStringEx(%p, 0x%x, %p, %d, %p, %d)\n", lpLocaleName, dwMapFlags, lpSrcStr, cchSrc, lpDestStr,
			  cchDest);
	(void)lpVersionInformation;
	(void)lpReserved;
	(void)sortHandle;
	return LCMapStringW(0, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

int WINAPI CompareStringEx(LPCWSTR lpLocaleName, DWORD dwCmpFlags, LPCWCH lpString1, int cchCount1, LPCWCH lpString2,
						   int cchCount2, LPVOID lpVersionInformation, LPVOID lpReserved, LPVOID lParam) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("CompareStringEx(%p, 0x%x, %p, %d, %p, %d)\n", lpLocaleName, dwCmpFlags, lpString1, cchCount1, lpString2,
			  cchCount2);
	(void)lpVersionInformation;
	(void)lpReserved;
	(void)lParam;
	return CompareStringW(0, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2);
}

int WINAPI LCMapStringA(LCID Locale, DWORD dwMapFlags, LPCCH lpSrcStr, int cchSrc, LPSTR lpDestStr, int cchDest) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("LCMapStringA(%u, 0x%x, %p, %d, %p, %d)\n", Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
	if (!lpSrcStr) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	int length = cchSrc;
	if (length < 0) {
		length = (int)strlen(lpSrcStr) + 1;
	}

	uint16_t *wideSrc = stringToWideString(lpSrcStr, (size_t)length);
	uint16_t *wideDest = cchDest > 0 ? xmalloc((size_t)cchDest * sizeof(uint16_t)) : NULL;
	int wideResult = LCMapStringW(Locale, dwMapFlags, wideSrc, length, wideDest, cchDest);
	free(wideSrc);
	if (wideResult == 0) {
		free(wideDest);
		kernel32_setLastError(ERROR_SUCCESS);
		return 0;
	}

	if (!lpDestStr || cchDest == 0) {
		free(wideDest);
		return wideResult;
	}

	char *mapped = wideStringToString(wideDest, wideResult);
	free(wideDest);
	size_t bytesToCopy = (size_t)wideResult + 1;
	if ((size_t)cchDest < bytesToCopy) {
		free(mapped);
		kernel32_setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}
	memcpy(lpDestStr, mapped, bytesToCopy);
	free(mapped);
	return wideResult;
}
