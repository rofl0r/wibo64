#include "codepage.h"

#include "cutil.h"

#include <iconv.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

enum { kCodePageUtf8 = 65001, kReplacementChar = 0xFFFD };

typedef struct {
	UINT codePage;
	const char *iconvName;
	bool doubleByte;
} CodePageInfo;

// Code pages that are not listed, including the CP_ACP group and 28591, map bytes to U+0000..U+00FF. File names and
// arguments rely on that: host paths are UTF-8 and must survive a round trip through the ANSI functions.
static const CodePageInfo kCodePages[] = {
	{437, "CP437", false},	 {850, "CP850", false},	  {932, "CP932", true},	   {936, "GBK", true},
	{949, "CP949", true},	 {950, "BIG5", true},	  {1250, "CP1250", false}, {1251, "CP1251", false},
	{1252, "CP1252", false}, {1253, "CP1253", false}, {1254, "CP1254", false}, {1255, "CP1255", false},
	{1256, "CP1256", false}, {1257, "CP1257", false}, {1258, "CP1258", false},
};
enum { kCodePageCount = sizeof(kCodePages) / sizeof(kCodePages[0]) };

// toWide is indexed by the byte, or by lead << 8 | trail. 0xFFFD marks an unmapped code. fromWide holds 0 for an
// unmapped character.
typedef struct {
	uint16_t toWide[0x10000];
	uint16_t fromWide[0x10000];
	bool leadByte[256];
} CodePageTable;

static CodePageTable *g_tables[kCodePageCount];
static pthread_mutex_t g_tablesMutex = PTHREAD_MUTEX_INITIALIZER;

static uint16_t decodeOne(iconv_t cd, const uint8_t *bytes, size_t len) {
	uint8_t out[8];
	char *in = (char *)bytes;
	char *outPtr = (char *)out;
	size_t inLeft = len;
	size_t outLeft = sizeof(out);
	iconv(cd, NULL, NULL, NULL, NULL);
	if (iconv(cd, &in, &inLeft, &outPtr, &outLeft) == (size_t)-1 || inLeft != 0 || outLeft != sizeof(out) - 2) {
		return kReplacementChar;
	}
	return (uint16_t)(out[0] | (out[1] << 8));
}

static CodePageTable *buildTable(const CodePageInfo *info) {
	iconv_t cd = iconv_open("UTF-16LE", info->iconvName);
	if (cd == (iconv_t)-1) {
		return NULL;
	}
	CodePageTable *table = xcalloc(1, sizeof(*table));
	for (int b = 0; b < 256; ++b) {
		uint8_t byte = (uint8_t)b;
		uint16_t wide = decodeOne(cd, &byte, 1);
		if (wide == kReplacementChar && info->doubleByte && b > 0x80 && b < 0xFF) {
			for (int t = 0x40; t < 0xFF; ++t) {
				uint8_t pair[2] = {byte, (uint8_t)t};
				uint16_t code = (uint16_t)(b << 8 | t);
				table->toWide[code] = decodeOne(cd, pair, 2);
				if (table->toWide[code] != kReplacementChar) {
					table->leadByte[b] = true;
					if (!table->fromWide[table->toWide[code]]) {
						table->fromWide[table->toWide[code]] = code;
					}
				}
			}
			table->toWide[b] = kReplacementChar;
			continue;
		}
		// Windows maps the bytes that a code page leaves undefined in 0x80..0x9F to the C1 controls.
		if (wide == kReplacementChar && b >= 0x80 && b < 0xA0) {
			wide = byte;
		}
		table->toWide[b] = wide;
		if (wide != kReplacementChar) {
			table->fromWide[wide] = byte;
		}
	}
	iconv_close(cd);
	return table;
}

// Returns NULL for a code page that is mapped byte by byte. A table is built on first use and never freed.
static const CodePageTable *tableFor(UINT codePage) {
	for (size_t i = 0; i < kCodePageCount; ++i) {
		if (kCodePages[i].codePage != codePage) {
			continue;
		}
		CodePageTable *table = __atomic_load_n(&g_tables[i], __ATOMIC_ACQUIRE);
		if (!table) {
			pthread_mutex_lock(&g_tablesMutex);
			table = g_tables[i];
			if (!table) {
				table = buildTable(&kCodePages[i]);
				__atomic_store_n(&g_tables[i], table, __ATOMIC_RELEASE);
			}
			pthread_mutex_unlock(&g_tablesMutex);
		}
		return table;
	}
	return NULL;
}

bool kernel32_isDoubleByteCodePage(UINT codePage) {
	for (size_t i = 0; i < kCodePageCount; ++i) {
		if (kCodePages[i].codePage == codePage) {
			return kCodePages[i].doubleByte;
		}
	}
	return false;
}

// Decodes one character and returns the bytes it used. An invalid sequence uses one byte.
static size_t decodeUtf8(const uint8_t *src, size_t len, uint32_t *out) {
	static const uint32_t kMinimum[] = {0, 0, 0x80, 0x800, 0x10000};
	const uint8_t lead = src[0];
	*out = lead;
	if (lead < 0x80) {
		return 1;
	}
	size_t size = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : 2;
	*out = UINT32_MAX;
	if (lead < 0xC2 || lead > 0xF4 || size > len) {
		return 1;
	}
	uint32_t value = lead & (0x7Fu >> size);
	for (size_t i = 1; i < size; ++i) {
		if ((src[i] & 0xC0) != 0x80) {
			return 1;
		}
		value = value << 6 | (src[i] & 0x3F);
	}
	if (value < kMinimum[size] || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) {
		return 1;
	}
	*out = value;
	return size;
}

size_t kernel32_codePageToWide(UINT codePage, const uint8_t *src, size_t srcLen, uint16_t *dst, size_t dstCapacity,
							   bool *invalid) {
	size_t n = 0;
#define PUT(unit)                                                                                                      \
	do {                                                                                                               \
		if (n < dstCapacity) {                                                                                         \
			dst[n] = (uint16_t)(unit);                                                                                 \
		}                                                                                                              \
		++n;                                                                                                           \
	} while (0)
	*invalid = false;
	if (codePage == kCodePageUtf8) {
		for (size_t i = 0; i < srcLen;) {
			uint32_t c;
			i += decodeUtf8(src + i, srcLen - i, &c);
			if (c == UINT32_MAX) {
				*invalid = true;
				PUT(kReplacementChar);
			} else if (c >= 0x10000) {
				PUT(0xD800 + ((c - 0x10000) >> 10));
				PUT(0xDC00 + ((c - 0x10000) & 0x3FF));
			} else {
				PUT(c);
			}
		}
		return n;
	}
	const CodePageTable *table = tableFor(codePage);
	for (size_t i = 0; i < srcLen; ++i) {
		uint32_t code = src[i];
		if (table && table->leadByte[code] && i + 1 < srcLen) {
			code = code << 8 | src[++i];
			// A lead byte with a trail below 0x40 is a lone lead byte; the trail is a character of its own.
			if ((code & 0xFF) < 0x40) {
				code = code >> 8;
				--i;
			}
		}
		uint32_t wide = table ? table->toWide[code] : code;
		if (wide == kReplacementChar || (code > 0xFF && wide == 0)) {
			wide = kReplacementChar;
			*invalid = true;
		}
		PUT(wide);
	}
	return n;
#undef PUT
}

size_t kernel32_wideToCodePage(UINT codePage, const uint16_t *src, size_t srcLen, char *dst, size_t dstCapacity,
							   char defaultChar, bool *invalid) {
	size_t n = 0;
#define PUT(byte)                                                                                                      \
	do {                                                                                                               \
		if (n < dstCapacity) {                                                                                         \
			dst[n] = (char)(byte);                                                                                     \
		}                                                                                                              \
		++n;                                                                                                           \
	} while (0)
	*invalid = false;
	const CodePageTable *table = codePage == kCodePageUtf8 ? NULL : tableFor(codePage);
	for (size_t i = 0; i < srcLen; ++i) {
		uint32_t c = src[i];
		if (codePage == kCodePageUtf8) {
			if (c >= 0xD800 && c <= 0xDBFF && i + 1 < srcLen && src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) {
				c = 0x10000 + ((c - 0xD800) << 10) + (src[++i] - 0xDC00u);
			} else if (c >= 0xD800 && c <= 0xDFFF) {
				*invalid = true;
				c = kReplacementChar;
			}
			if (c < 0x80) {
				PUT(c);
			} else if (c < 0x800) {
				PUT(0xC0 | c >> 6);
				PUT(0x80 | (c & 0x3F));
			} else if (c < 0x10000) {
				PUT(0xE0 | c >> 12);
				PUT(0x80 | (c >> 6 & 0x3F));
				PUT(0x80 | (c & 0x3F));
			} else {
				PUT(0xF0 | c >> 18);
				PUT(0x80 | (c >> 12 & 0x3F));
				PUT(0x80 | (c >> 6 & 0x3F));
				PUT(0x80 | (c & 0x3F));
			}
			continue;
		}
		if (!table) {
			PUT(c & 0xFF);
			continue;
		}
		uint32_t code = table->fromWide[c];
		if (code == 0 && c != 0) {
			*invalid = true;
			PUT(defaultChar);
		} else {
			if (code > 0xFF) {
				PUT(code >> 8);
			}
			PUT(code & 0xFF);
		}
	}
	return n;
#undef PUT
}
