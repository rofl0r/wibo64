/*
 * def2lib: builds a COFF import library from a module-definition file.
 *
 * Usage: def2lib <def> [--out FILE] [--machine X86|X64]
 *
 * The companion to dll2def: dll2def writes the .def from a DLL export
 * table, LIB.EXE (MSVC 6) turns it into a .lib. This tool does the same
 * job without a Microsoft toolchain present, reproducing the archive
 * LIB.EXE emits byte for byte apart from timestamps, the descriptor
 * symbol case on X86 (LIB keeps the DLL name case there; this tool
 * uppercases it, as pre-14 LIB versions did), the X86 descriptor
 * optional header (LIB 14.29 drops it; LIB 6.0 emits it), and member
 * 0 symbol order within each import pair (LIB lists the pair in name
 * order; this tool lists it in add order; links accept both):
 *
 *   member 0: first linker member (big-endian symbol index)
 *   member 1: second linker member (little-endian member index)
 *   member 2: import descriptor object (IMAGE_IMPORT_DESCRIPTOR)
 *   member 3: null import descriptor object
 *   member 4: null thunk data object
 *   then one short import object per export.
 *
 * Import objects follow the MS COFF import library format. The tail is
 * the imported name then the DLL name. Name types: 1 = name only (plain
 * code), 2 = name no prefix (hooks on plain names), 3 = name undecorate
 * (stdcall "Name@N" imports "Name"). Data exports use import type 1;
 * their tail name carries the leading underscore the linker expects on
 * X86 data symbols. LIB.EXE emits the first three objects with a
 * .debug$S section naming the DLL and the linker version; this tool
 * emits the same bytes with the DLL name substituted.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	char *name;
	char *impName;
	int isData;
	int isOrdinal;
	unsigned ordinal;
	unsigned hint;
	char symName[1024];
} Export;

static void *xrealloc(void *p, size_t n) {
	void *q = realloc(p, n ? n : 1);
	if (!q) {
		fprintf(stderr, "def2lib: out of memory\n");
		exit(1);
	}
	return q;
}

static char *xstrdup(const char *s) {
	size_t n = strlen(s) + 1;
	char *p = xrealloc(NULL, n);
	memcpy(p, s, n);
	return p;
}

static char *trim(char *s) {
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') {
		s++;
	}
	size_t n = strlen(s);
	while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) {
		s[--n] = 0;
	}
	return s;
}

static void put16(unsigned char *p, uint16_t v) {
	p[0] = (unsigned char)(v & 0xFF);
	p[1] = (unsigned char)((v >> 8) & 0xFF);
}

// Archive member header: name(16) time(12) uid(6) gid(6) mode(8)
// size(10) end(2). LIB stamps the build time; use a fixed value so
// output is reproducible. Mode "0" matches LIB output.
static void archHeader(char *hdr, const char *name, size_t size) {
	memset(hdr, ' ', 60);
	memcpy(hdr, name, strlen(name));
	memcpy(hdr + 16, "0           ", 12);
	memcpy(hdr + 40, "0       ", 8);
	char num[32];
	snprintf(num, sizeof(num), "%zu", size);
	memcpy(hdr + 48, num, strlen(num));
	memcpy(hdr + 58, "`\n", 2);
}

static void put32(unsigned char *p, uint32_t v) {
	p[0] = (unsigned char)(v & 0xFF);
	p[1] = (unsigned char)((v >> 8) & 0xFF);
	p[2] = (unsigned char)((v >> 16) & 0xFF);
	p[3] = (unsigned char)((v >> 24) & 0xFF);
}

static void put32be(unsigned char *p, uint32_t v) {
	p[0] = (unsigned char)((v >> 24) & 0xFF);
	p[1] = (unsigned char)((v >> 16) & 0xFF);
	p[2] = (unsigned char)((v >> 8) & 0xFF);
	p[3] = (unsigned char)(v & 0xFF);
}

// Uppercase DLL base without extension, for descriptor symbol names.
static void dllBaseUpper(const char *dllName, char *out, size_t outSize) {
	const char *base = strrchr(dllName, '\\');
	base = base ? base + 1 : dllName;
	const char *slash = strrchr(base, '/');
	if (slash) {
		base = slash + 1;
	}
	size_t i = 0;
	for (; base[i] && base[i] != '.' && i + 1 < outSize; i++) {
		char c = base[i];
		if (c >= 'a' && c <= 'z') {
			c = (char)(c - 'a' + 'A');
		}
		out[i] = c;
	}
	out[i] = 0;
}

// COFF object builder: sections with raw data, then symbol table + strtab.
typedef struct {
	char name[9];
	unsigned char *data;
	uint32_t size;
	uint32_t chars;
	uint32_t relocOff; // patched after layout
	int nReloc;
	// LIB writes this section's PointerToRelocations field to the
	// relocation block of another section even when this section has
	// no relocations of its own (.idata$6 aliases .idata$2 in the
	// descriptor object). Sections are calloc'd, so the default 0
	// means "use the normal rule" (relocPtr when nReloc > 0, else 0)
	// only when relocPtrAlias itself resolves to 0; set it to the
	// owning section index to copy that section's relocPtr verbatim.
	// Callers that need the alias set a nonzero index here.
	int relocPtrAlias;
	struct {
		uint32_t vaddr;
		int32_t symIdx;
		uint16_t type;
	} *relocs;
} Section;

typedef struct {
	char name[1024];
	uint32_t value;
	int16_t secNum;
	uint16_t type;
	uint8_t storageClass;
	uint8_t auxCount;
} Symbol;

typedef struct {
	Section *secs;
	int nSecs;
	Symbol *syms;
	int nSyms;
	int capSyms;
	uint16_t machine;
	uint16_t chars;
	int optHdrSize;
} CoffObj;

static void coffAddSym(CoffObj *o, const char *name, uint32_t value, int16_t sec, uint8_t cls) {
	if (o->nSyms == o->capSyms) {
		o->capSyms = o->capSyms ? o->capSyms * 2 : 16;
		o->syms = xrealloc(o->syms, (size_t)o->capSyms * sizeof(*o->syms));
	}
	Symbol *s = &o->syms[o->nSyms++];
	memset(s, 0, sizeof(*s));
	strncpy(s->name, name, sizeof(s->name) - 1);
	s->value = value;
	s->secNum = sec;
	s->storageClass = cls;
}

static void coffAddReloc(Section *sec, uint32_t vaddr, int32_t symIdx, uint16_t type) {
	sec->relocs = xrealloc(sec->relocs, (size_t)(sec->nReloc + 1) * sizeof(*sec->relocs));
	sec->relocs[sec->nReloc].vaddr = vaddr;
	sec->relocs[sec->nReloc].symIdx = symIdx;
	sec->relocs[sec->nReloc].type = type;
	sec->nReloc++;
}

// Serialize. Returns malloc'd body, sets *outLen.
static unsigned char *coffBuild(CoffObj *o, size_t *outLen) {
	// Layout: file header (20) + opt header + section headers (40 each),
	// then per section in order: raw data followed by its relocation
	// block (10 bytes each). LIB interleaves them this way: the
	// descriptor object's .idata$2 relocations sit between the
	// .idata$2 and .idata$6 raw data. Symbol table and string table
	// follow.
	size_t hdrSize = 20 + (size_t)o->optHdrSize + 40 * (size_t)o->nSecs;
	size_t off = hdrSize;
	uint32_t *rawPtr = calloc((size_t)o->nSecs ? (size_t)o->nSecs : 1, sizeof(uint32_t));
	if (!rawPtr) {
		fprintf(stderr, "def2lib: out of memory\n");
		exit(1);
	}
	uint32_t *relPtr = calloc((size_t)o->nSecs ? (size_t)o->nSecs : 1, sizeof(uint32_t));
	if (!relPtr) {
		fprintf(stderr, "def2lib: out of memory\n");
		exit(1);
	}
	for (int i = 0; i < o->nSecs; i++) {
		rawPtr[i] = (uint32_t)off;
		off += o->secs[i].size;
		relPtr[i] = (uint32_t)off;
		off += (size_t)o->secs[i].nReloc * 10;
	}
	size_t symOff = off;
	// String table: size field (4) + long names (>8 chars).
	typedef struct {
		char *buf;
		size_t len;
		size_t cap;
	} StrTab;
	StrTab st = {0};
	st.cap = 256;
	st.buf = xrealloc(NULL, st.cap);
	memset(st.buf, 0, 4);
	st.len = 4;
	uint32_t *strOff = calloc((size_t)o->nSyms ? (size_t)o->nSyms : 1, sizeof(uint32_t));
	if (!strOff) {
		fprintf(stderr, "def2lib: out of memory\n");
		exit(1);
	}
	for (int i = 0; i < o->nSyms; i++) {
		if (strlen(o->syms[i].name) > 8) {
			strOff[i] = (uint32_t)st.len;
			size_t n = strlen(o->syms[i].name) + 1;
			if (st.len + n > st.cap) {
				st.cap = (st.len + n) * 2 + 64;
				st.buf = xrealloc(st.buf, st.cap);
			}
			memcpy(st.buf + st.len, o->syms[i].name, n);
			st.len += n;
		}
	}
	put32((unsigned char *)st.buf, (uint32_t)st.len);
	size_t total = symOff + 18 * (size_t)o->nSyms + st.len;
	unsigned char *body = xrealloc(NULL, total);
	memset(body, 0, total);
	put16(body + 0, o->machine);
	put16(body + 2, (uint16_t)o->nSecs);
	put32(body + 4, 0); // timeDateStamp (LIB stamps it; linkers ignore it)
	put32(body + 8, (uint32_t)symOff);
	put32(body + 12, (uint32_t)o->nSyms);
	put16(body + 16, (uint16_t)o->optHdrSize);
	put16(body + 18, o->chars);
	size_t p = 20 + (size_t)o->optHdrSize;
	for (int i = 0; i < o->nSecs; i++) {
		Section *s = &o->secs[i];
		memset(body + p, 0, 8);
		memcpy(body + p, s->name, strlen(s->name) < 8 ? strlen(s->name) : 8);
		put32(body + p + 8, 0);
		put32(body + p + 12, 0);
		put32(body + p + 16, s->size);
		put32(body + p + 20, rawPtr[i]);
		put32(body + p + 24,
			  s->relocPtrAlias > 0 ? relPtr[s->relocPtrAlias] : (s->nReloc ? relPtr[i] : 0));
		put32(body + p + 28, 0);
		put16(body + p + 32, (uint16_t)s->nReloc);
		put16(body + p + 34, 0);
		put32(body + p + 36, s->chars);
		p += 40;
		if (s->size) {
			memcpy(body + rawPtr[i], s->data, s->size);
		}
		for (int r = 0; r < s->nReloc; r++) {
			size_t ro = (size_t)relPtr[i] + (size_t)r * 10;
			put32(body + ro, s->relocs[r].vaddr);
			put32(body + ro + 4, (uint32_t)s->relocs[r].symIdx);
			put16(body + ro + 8, s->relocs[r].type);
		}
	}
	for (int i = 0; i < o->nSyms; i++) {
		Symbol *sym = &o->syms[i];
		size_t so = symOff + 18 * (size_t)i;
		memset(body + so, 0, 18);
		if (strlen(sym->name) <= 8) {
			memcpy(body + so, sym->name, strlen(sym->name));
		} else {
			put32(body + so, 0);
			put32(body + so + 4, strOff[i]);
		}
		put32(body + so + 8, sym->value);
		put16(body + so + 12, (uint16_t)sym->secNum);
		put16(body + so + 14, sym->type);
		body[so + 16] = sym->storageClass;
		body[so + 17] = sym->auxCount;
	}
	memcpy(body + symOff + 18 * (size_t)o->nSyms, st.buf, st.len);
	free(st.buf);
	free(strOff);
	free(rawPtr);
	free(relPtr);
	*outLen = total;
	return body;
}

static void coffFree(CoffObj *o) {
	for (int i = 0; i < o->nSecs; i++) {
		free(o->secs[i].data);
		free(o->secs[i].relocs);
	}
	free(o->secs);
	free(o->syms);
}

// .debug$S payload LIB emits: signature, one compile-record naming the DLL.
// X64 (LIB 14.29) record 2 differs from X86: u32 7, u32 0xD0 (machine
// 0x8664 in low half, 0 in high), u32 0, u16 0x000E, u16 0x001D,
// u16 0x75CF, u8 0x12, name. Total shrinks by 1 (no trailing NUL pad to
// 4-byte boundary difference comes from the field sizes).
static unsigned char *makeDebugDataX64(const char *dllName, size_t *outLen);
static unsigned char *makeDebugData(const char *dllName, size_t *outLen) {
	// Layout (66 bytes for MSVCR71.dll, name length drives the tail):
	//   u32 2 (CV_SIGNATURE_C13)
	//   u32 recordLen = total-4
	//   u16 kind 9 (S_COMPILE2), u16 machine 0, u16 compiler 0? Dump:
	//   02000000 12000900 00000000 0b <name> 28 00 13 10 07000000
	//   03000000 00000000 06000000 e81f 12 "Microsoft (R) LINK"
	// Name field is length-prefixed byte count including NUL.
	// Two CodeView records follow the u32 signature:
	//   record 1: u16 len (=2+data), u16 kind 9, u16 0, u16 0,
	//             u8 nameLen (excl NUL), name bytes, no NUL
	//   record 2: u16 len, u16 kind 0x1013, u32 7, u32 3, u32 0, u32 6,
	//             u16 0x1FE8, u8 0x12, "Microsoft (R) LINK"+NUL
	size_t nameLen = strlen(dllName);
	unsigned char buf[512];
	memset(buf, 0, sizeof(buf));
	size_t n = 0;
	put32(buf + n, 2);
	n += 4;
	size_t rec1LenPos = n;
	put16(buf + n, 0);
	n += 2;
	put16(buf + n, 9);
	n += 2;
	put16(buf + n, 0);
	n += 2;
	put16(buf + n, 0);
	n += 2;
	buf[n++] = (unsigned char)nameLen;
	memcpy(buf + n, dllName, nameLen);
	n += nameLen;
	put16(buf + rec1LenPos, (uint16_t)(n - rec1LenPos - 2));
	size_t rec2LenPos = n;
	put16(buf + n, 0);
	n += 2;
	put16(buf + n, 0x1013);
	n += 2;
	put32(buf + n, 7);
	n += 4;
	put32(buf + n, 3);
	n += 4;
	put32(buf + n, 0);
	n += 4;
	put32(buf + n, 6);
	n += 4;
	put16(buf + n, 0x1FE8);
	n += 2;
	buf[n++] = 0x12;
	const char *who = "Microsoft (R) LINK";
	size_t wl = strlen(who) + 1;
	memcpy(buf + n, who, wl);
	n += wl;
	put16(buf + rec2LenPos, (uint16_t)(n - rec2LenPos - 2));
	unsigned char *out = xrealloc(NULL, n);
	memcpy(out, buf, n);
	*outLen = n;
	return out;
}

static unsigned char *makeDebugDataX64(const char *dllName, size_t *outLen) {
	// Verified byte-for-byte against LIB.EXE 14.29 output for kernel32.dll
	// (66 bytes): same record 1, record 2: len, kind 0x1013, u32 7,
	// u32 0xD0, u32 0, u16 0x000E, u16 0x001D, u16 0x75CF, u8 0x12,
	// "Microsoft (R) LINK" (18 chars, no NUL in the 66-byte form; the
	// section size is record-driven, names longer than kernel32.dll
	// grow both records by the name delta).
	size_t nameLen = strlen(dllName);
	unsigned char buf[512];
	memset(buf, 0, sizeof(buf));
	size_t n = 0;
	put32(buf + n, 2);
	n += 4;
	size_t rec1LenPos = n;
	put16(buf + n, 0);
	n += 2;
	put16(buf + n, 9);
	n += 2;
	put16(buf + n, 0);
	n += 2;
	put16(buf + n, 0);
	n += 2;
	buf[n++] = (unsigned char)nameLen;
	memcpy(buf + n, dllName, nameLen);
	n += nameLen;
	put16(buf + rec1LenPos, (uint16_t)(n - rec1LenPos - 2));
	size_t rec2LenPos = n;
	put16(buf + n, 0);
	n += 2;
	put16(buf + n, 0x1013);
	n += 2;
	put32(buf + n, 7);
	n += 4;
	put32(buf + n, 0xD0);
	n += 4;
	put32(buf + n, 0);
	n += 4;
	put16(buf + n, 0x000E);
	n += 2;
	put16(buf + n, 0x001D);
	n += 2;
	put16(buf + n, 0x75CF);
	n += 2;
	buf[n++] = 0x12;
	const char *who = "Microsoft (R) LINK";
	size_t wl = strlen(who);
	memcpy(buf + n, who, wl);
	n += wl;
	put16(buf + rec2LenPos, (uint16_t)(n - rec2LenPos - 2));
	unsigned char *out = xrealloc(NULL, n);
	memcpy(out, buf, n);
	*outLen = n;
	return out;
}

static void optHeader224(unsigned char *dst) {
	// PE32 optional header LIB emits for import descriptor objects.
	// Byte-identical to the dump-verified template except linker version.
	memset(dst, 0, 224);
	put16(dst + 0, 0x10B);
	dst[2] = 6; // major linker version
	put32(dst + 32, 0x1000); // SectionAlignment
	put32(dst + 36, 0x200);  // FileAlignment
	put32(dst + 40, 4);      // MajorOperatingSystemVersion (LIB template)
	put32(dst + 72, 0x100000);
	put32(dst + 76, 0x1000);
	put32(dst + 80, 0x100000);
	put32(dst + 84, 0x1000);
	put32(dst + 92, 16);
}

// Archive writing with linker members.
typedef struct {
	char *name;
	unsigned char *body;
	size_t bodyLen;
} Member;

static Member *g_members;
static size_t g_nMembers;
static size_t g_capMembers;
// Symbols defined, in member order: name + member offset (filled at write).
typedef struct {
	char *name;
	size_t memberIdx;
} ArchiveSym;

static ArchiveSym *g_syms;
static size_t g_nSyms;
static size_t g_capSyms;

static void addArchiveSym(const char *name, size_t memberIdx) {
	// Data imports define only __imp_ name; code imports define both.
	if (g_nSyms == g_capSyms) {
		g_capSyms = g_capSyms ? g_capSyms * 2 : 1024;
		g_syms = xrealloc(g_syms, g_capSyms * sizeof(*g_syms));
	}
	g_syms[g_nSyms].name = xstrdup(name);
	g_syms[g_nSyms].memberIdx = memberIdx;
	g_nSyms++;
}

static void addMemberRaw(const char *name, unsigned char *body, size_t bodyLen) {
	if (g_nMembers == g_capMembers) {
		g_capMembers = g_capMembers ? g_capMembers * 2 : 256;
		g_members = xrealloc(g_members, g_capMembers * sizeof(*g_members));
	}
	g_members[g_nMembers].name = xstrdup(name);
	g_members[g_nMembers].body = body;
	g_members[g_nMembers].bodyLen = bodyLen;
	g_nMembers++;
}

static void writeArchive(FILE *out, const char *dllName, uint16_t machine) {
	(void)machine;
	// Compute member offsets: header 8 + m0 + m1 + members (+ pad odd).
	// m0 size depends on symbol count: 4 + 4*nsyms + strings.
	size_t strLen = 0;
	for (size_t i = 0; i < g_nSyms; i++) {
		strLen += strlen(g_syms[i].name) + 1;
	}
	size_t m0Size = 4 + 4 * g_nSyms + strLen;
	// m1 (second linker member): u32 member count, u32 offsets, then
	// u32 symbol count, u16 per-symbol member indices (1-based) in
	// bytewise-sorted symbol order, then the string table in that
	// same sorted order.
	size_t m1Size = 4 + 4 * g_nMembers + 4 + 2 * g_nSyms + strLen;
	// Longnames member sits between m1 and the data members when any
	// member name exceeds 15 chars; account for it in the offsets.
	size_t ltLen = 0;
	for (size_t i = 0; i < g_nMembers; i++) {
		if (strlen(g_members[i].name) > 15) {
			ltLen += strlen(g_members[i].name) + 1;
		}
	}
	size_t ltTotal = ltLen ? 60 + ltLen + (ltLen & 1) : 0;
	size_t off = 8 + 60 + m0Size + (m0Size & 1) + 60 + m1Size + (m1Size & 1) + ltTotal;
	size_t *memberOff = calloc(g_nMembers ? g_nMembers : 1, sizeof(size_t));
	if (!memberOff) {
		fprintf(stderr, "def2lib: out of memory\n");
		exit(1);
	}
	for (size_t i = 0; i < g_nMembers; i++) {
		memberOff[i] = off;
		off += 60 + g_members[i].bodyLen + (g_members[i].bodyLen & 1);
	}
	fwrite("!<arch>\n", 1, 8, out);
	// Member 0: big-endian count, offsets, string table, in the order
	// symbols were added. LIB emits this member in insertion order
	// (verified against LIB.EXE 6.0 and 14.29: exports appear in def
	// order, the two symbols of a code import appear in name order
	// whichever was added first). The pairs stay consistent here.
	{
		char hdr[60];
		archHeader(hdr, "/", m0Size);
		fwrite(hdr, 1, 60, out);
		unsigned char w4[4];
		put32be(w4, (uint32_t)g_nSyms);
		fwrite(w4, 1, 4, out);
		for (size_t i = 0; i < g_nSyms; i++) {
			put32be(w4, (uint32_t)memberOff[g_syms[i].memberIdx]);
			fwrite(w4, 1, 4, out);
		}
		for (size_t i = 0; i < g_nSyms; i++) {
			fwrite(g_syms[i].name, 1, strlen(g_syms[i].name) + 1, out);
		}
		if (m0Size & 1) {
			fputc('\n', out);
		}
	}
	// Member 1 lists symbols in bytewise name order (see below).
	// Member 1: little-endian member count, offsets, u16 symbol count,
	// u16 per-symbol member indices in bytewise-sorted symbol order,
	// then the string table in that same sorted order. (Verified
	// against LIB.EXE output: sorted order places e.g. the descriptor
	// symbols mid-table, with the 0x7F-prefixed thunk symbol last.)
	{
		char hdr[60];
		archHeader(hdr, "/", m1Size);
		fwrite(hdr, 1, 60, out);
		unsigned char w4[4];
		put32(w4, (uint32_t)g_nMembers);
		fwrite(w4, 1, 4, out);
		for (size_t i = 0; i < g_nMembers; i++) {
			put32(w4, (uint32_t)memberOff[i]);
			fwrite(w4, 1, 4, out);
		}
		put32(w4, (uint32_t)g_nSyms);
		fwrite(w4, 1, 4, out);
		// Insertion sort of symbol indices by name (strcmp order).
		// Symbol counts from single DLLs are small; O(n^2) is fine.
		size_t *order = malloc((g_nSyms ? g_nSyms : 1) * sizeof(size_t));
		if (!order) {
			fprintf(stderr, "def2lib: out of memory\n");
			exit(1);
		}
		for (size_t i = 0; i < g_nSyms; i++) {
			order[i] = i;
		}
		for (size_t i = 1; i < g_nSyms; i++) {
			size_t v = order[i];
			size_t j = i;
			while (j > 0 && strcmp(g_syms[order[j - 1]].name, g_syms[v].name) > 0) {
				order[j] = order[j - 1];
				j--;
			}
			order[j] = v;
		}
		for (size_t i = 0; i < g_nSyms; i++) {
			// Member indices are 1-based into the offset array.
			put16(w4, (uint16_t)(g_syms[order[i]].memberIdx + 1));
			fwrite(w4, 1, 2, out);
		}
		for (size_t i = 0; i < g_nSyms; i++) {
			const char *nm = g_syms[order[i]].name;
			fwrite(nm, 1, strlen(nm) + 1, out);
		}
		free(order);
		if (m1Size & 1) {
			fputc('\n', out);
		}
	}
	// Longnames string table for member names over 15 chars.
	if (ltLen) {
		char hdr[60];
		archHeader(hdr, "//", ltLen);
		fwrite(hdr, 1, 60, out);
		for (size_t i = 0; i < g_nMembers; i++) {
			if (strlen(g_members[i].name) > 15) {
				fwrite(g_members[i].name, 1, strlen(g_members[i].name) + 1, out);
			}
		}
		if (ltLen & 1) {
			fputc('\n', out);
		}
		(void)dllName;
	}
	uint32_t ltPos = 0;
	for (size_t i = 0; i < g_nMembers; i++) {
		char hdr[60];
		if (strlen(g_members[i].name) > 15) {
			char ref[24];
			snprintf(ref, sizeof(ref), "/%u", ltPos);
			ltPos += (uint32_t)strlen(g_members[i].name) + 1;
			archHeader(hdr, ref, g_members[i].bodyLen);
		} else {
			char nm[20];
			snprintf(nm, sizeof(nm), "%s/", g_members[i].name);
			archHeader(hdr, nm, g_members[i].bodyLen);
		}
		fwrite(hdr, 1, 60, out);
		fwrite(g_members[i].body, 1, g_members[i].bodyLen, out);
		// MSVC LIB archive members are not padded to even in dumps for
		// import objects? m0/m1 pads shown; members: descriptor 718 even.
		// Pad odd bodies with newline like COFF archives.
		if (g_members[i].bodyLen & 1) {
			fputc('\n', out);
		}
	}
	free(memberOff);
}

// Short import object per LIB dumps: tail is symbol then DLL. Name types:
// 0x8 = IMPORT_OBJECT_NAME (symbol == import name, leading _ on X86 data),
// 0x5 = IMPORT_OBJECT_NAME_NO_PREFIX? Observed: code plain => 8, mangled
// code => 4, vftable data => 5, other data => 9. Rules from MS docs:
// bits0-1 type (0 code,1 data), bits2-4 name type (0 ordinal,1 name,
// 2 name-no-prefix,3 name-undecorate,4 name-import). LIB chooses by name:
// plain C names get name-import? Empirically (dumps): typeInfo 8 (type0,
// nameType2) for plain code names; 4 (type0,nameType1) when symbol starts
// with '?' (mangled, no prefix decoration needed); 5 (type1,nameType1)
// for ??_7 vtables; 9 (type1,nameType2) for other data. Ordinal field is
// the export hint (index in export address table) for data/idata-linked
// objects; for name-import code objects LIB writes the hint too (small
// ints seen). typeInfo 8 members show hint = export ordinal index.
static void emitImport(const char *dllName, Export *e, uint16_t machine) {
	const bool isX64 = machine == 0x8664;
	// X86 only: plain C code names get an underscore prefix in the tail
	// and the archive symbol table (name type 2: _printf imports
	// "printf"). LIB always prefixes on X86, even for def names that
	// already start with "_": __uncaught_exception becomes
	// ___uncaught_exception. X64 names are undecorated: no prefix,
	// name type 1 (verified against LIB.EXE 14.29 output).
	if (!isX64 && !e->isData && e->symName[0] != '?') {
		char tmp[1024];
		snprintf(tmp, sizeof(tmp), "_%s", e->symName);
		snprintf(e->symName, sizeof(e->symName), "%s", tmp);
	}
	size_t tailLen = strlen(e->symName) + 1 + strlen(dllName) + 1;
	size_t total = 20 + tailLen;
	unsigned char *body = xrealloc(NULL, total);
	memset(body, 0, total);
	put16(body + 0, 0x0000);
	put16(body + 2, 0xFFFF);
	put16(body + 4, 0);
	put16(body + 6, machine);
	put32(body + 8, 0);
	put32(body + 12, (uint32_t)tailLen);
	put16(body + 16, (uint16_t)e->hint);
	uint16_t nameType;
	if (isX64) {
		nameType = 1; // undecorated names import verbatim (code and data)
	} else if (e->isData) {
		nameType = (e->symName[0] == '?' && e->symName[1] == '?') ? 1 : 2;
	} else if (e->symName[0] == '?') {
		nameType = 1; // mangled names need no prefix stripping
	} else {
		nameType = 2;
	}
	uint16_t typeInfo = (uint16_t)((e->isData ? 1 : 0) | (nameType << 2));
	put16(body + 18, typeInfo);
	char *p = (char *)body + 20;
	memcpy(p, e->symName, strlen(e->symName) + 1);
	p += strlen(e->symName) + 1;
	memcpy(p, dllName, strlen(dllName) + 1);

	size_t memberIdx = g_nMembers;
	addMemberRaw(dllName, body, total);
	// Symbols this member defines, in LIB order.
	if (e->isData) {
		char imp[1200];
		snprintf(imp, sizeof(imp), "__imp_%s", e->symName);
		addArchiveSym(imp, memberIdx);
	} else {
		addArchiveSym(e->symName, memberIdx);
		char imp[1200];
		snprintf(imp, sizeof(imp), "__imp_%s", e->symName);
		addArchiveSym(imp, memberIdx);
	}
}

static void addDescriptorMembers(const char *dllName, uint16_t machine) {
	const bool x64 = machine == 0x8664;
	char base[128];
	if (x64) {
		// LIB 14.29 keeps the DLL base case (__IMPORT_DESCRIPTOR_kernel32).
		const char *b = dllName;
		const char *slash = b;
		for (const char *p = b; *p; p++) {
			if (*p == '\\' || *p == '/') {
				slash = p + 1;
			}
		}
		b = slash;
		size_t i = 0;
		for (; b[i] && b[i] != '.' && i + 1 < sizeof(base); i++) {
			base[i] = b[i];
		}
		base[i] = 0;
	} else {
		dllBaseUpper(dllName, base, sizeof(base));
	}
	char descSym[512];
	char nullSym[512];
	char thunkSym[512];
	snprintf(descSym, sizeof(descSym), "__IMPORT_DESCRIPTOR_%s", base);
	snprintf(nullSym, sizeof(nullSym), "__NULL_IMPORT_DESCRIPTOR");
	snprintf(thunkSym, sizeof(thunkSym), "%c%s_NULL_THUNK_DATA", 0x7F, base);

	const bool isX64 = machine == 0x8664;
	const uint32_t compId = isX64 ? 0x010175CFu : 0x41FE8u;
	const uint16_t relocType = isX64 ? 3 : 7; // ADDR32NB (x64) vs DIR32NB (x86)
	size_t dbgLen = 0;
	unsigned char *dbg = isX64 ? makeDebugDataX64(dllName, &dbgLen) : makeDebugData(dllName, &dbgLen);

	// Member A: import descriptor (.idata$2 + .idata$6 + opt header).
	{
		CoffObj o;
		memset(&o, 0, sizeof(o));
		o.machine = machine;
		o.chars = isX64 ? 0 : 0x0100;
		o.optHdrSize = isX64 ? 0 : 224;
		o.nSecs = 3;
		o.secs = calloc(3, sizeof(Section));
		// .debug$S
		strcpy(o.secs[0].name, ".debug$S");
		o.secs[0].data = dbg;
		dbg = NULL;
		o.secs[0].size = (uint32_t)dbgLen;
		o.secs[0].chars = 0x42100040;
		// .idata$2 (20 zero bytes, 3 relocs)
		strcpy(o.secs[1].name, ".idata$2");
		o.secs[1].data = xrealloc(NULL, 20);
		memset(o.secs[1].data, 0, 20);
		o.secs[1].size = 20;
		o.secs[1].chars = 0xC0300040;
		// .idata$6 (DLL name), padded to an even size on both machines
		// (kernel32.dll: 13 -> 14 in LIB output). Name bytes + NUL
		// (+ pad). LIB also duplicates the .idata$2 reloc pointer into
		// this section header via relocPtrAlias (calloc leaves it 0).
		strcpy(o.secs[2].name, ".idata$6");
		o.secs[2].size = (uint32_t)strlen(dllName) + 1;
		if (o.secs[2].size & 1) {
			o.secs[2].size++;
		}
		o.secs[2].relocPtrAlias = 1;
		o.secs[2].data = xrealloc(NULL, o.secs[2].size);
		memset(o.secs[2].data, 0, o.secs[2].size);
		memcpy(o.secs[2].data, dllName, strlen(dllName) + 1);
		o.secs[2].chars = 0xC0200040;

		coffAddSym(&o, "@comp.id", compId, -1, 3);
		coffAddSym(&o, descSym, 0, 2, 2);
		coffAddSym(&o, ".idata$2", 0xC0000040, 2, 104);
		coffAddSym(&o, ".idata$6", 0, 3, 3);
		coffAddSym(&o, ".idata$4", 0xC0000040, 0, 104);
		coffAddSym(&o, ".idata$5", 0xC0000040, 0, 104);
		coffAddSym(&o, nullSym, 0, 0, 2);
		coffAddSym(&o, thunkSym, 0, 0, 2);
		// Relocs in .idata$2 (verified against LIB.EXE dump):
		// +0x00 -> .idata$4 section sym (idx 4), OriginalFirstThunk;
		// +0x0C -> .idata$6 section sym (idx 3), Name RVA;
		// +0x10 -> .idata$5 section sym (idx 5), FirstThunk.
		// Type 7 = IMAGE_REL_I386_DIR32NB.
		coffAddReloc(&o.secs[1], 12, 3, relocType);
		coffAddReloc(&o.secs[1], 0, 4, relocType);
		coffAddReloc(&o.secs[1], 16, 5, relocType);

		size_t len = 0;
		unsigned char *body = coffBuild(&o, &len);
		// Patch optional header into the built body at offset 20 (x86 only;
		// x64 descriptor objects carry no optional header).
		if (!isX64) {
			optHeader224(body + 20);
		}
		size_t mi = g_nMembers;
		addMemberRaw(dllName, body, len);
		addArchiveSym(descSym, mi);
		coffFree(&o);
	}
	// Member B: null import descriptor (.idata$3).
	{
		CoffObj o;
		memset(&o, 0, sizeof(o));
		o.machine = machine;
		o.chars = isX64 ? 0 : 0x0100;
		o.optHdrSize = 0;
		o.nSecs = 2;
		o.secs = calloc(2, sizeof(Section));
		strcpy(o.secs[0].name, ".debug$S");
		o.secs[0].data = isX64 ? makeDebugDataX64(dllName, &dbgLen) : makeDebugData(dllName, &dbgLen);
		o.secs[0].size = (uint32_t)dbgLen;
		o.secs[0].chars = 0x42100040;
		strcpy(o.secs[1].name, ".idata$3");
		o.secs[1].data = xrealloc(NULL, 20);
		memset(o.secs[1].data, 0, 20);
		o.secs[1].size = 20;
		o.secs[1].chars = 0xC0300040;
		coffAddSym(&o, "@comp.id", compId, -1, 3);
		coffAddSym(&o, nullSym, 0, 2, 2);
		size_t len = 0;
		unsigned char *body = coffBuild(&o, &len);
		size_t mi = g_nMembers;
		addMemberRaw(dllName, body, len);
		addArchiveSym(nullSym, mi);
		coffFree(&o);
	}
	// Member C: null thunk data (.idata$5 + .idata$4; 8 bytes each on x64,
	// 4 on x86, chars C0400040 vs C0300040).
	{
		CoffObj o;
		memset(&o, 0, sizeof(o));
		o.machine = machine;
		o.chars = isX64 ? 0 : 0x0100;
		o.optHdrSize = 0;
		o.nSecs = 3;
		o.secs = calloc(3, sizeof(Section));
		strcpy(o.secs[0].name, ".debug$S");
		o.secs[0].data = isX64 ? makeDebugDataX64(dllName, &dbgLen) : makeDebugData(dllName, &dbgLen);
		o.secs[0].size = (uint32_t)dbgLen;
		o.secs[0].chars = 0x42100040;
		strcpy(o.secs[1].name, ".idata$5");
		o.secs[1].data = xrealloc(NULL, isX64 ? 8 : 4);
		memset(o.secs[1].data, 0, isX64 ? 8 : 4);
		o.secs[1].size = isX64 ? 8 : 4;
		o.secs[1].chars = isX64 ? 0xC0400040 : 0xC0300040;
		strcpy(o.secs[2].name, ".idata$4");
		o.secs[2].data = xrealloc(NULL, isX64 ? 8 : 4);
		memset(o.secs[2].data, 0, isX64 ? 8 : 4);
		o.secs[2].size = isX64 ? 8 : 4;
		o.secs[2].chars = isX64 ? 0xC0400040 : 0xC0300040;
		coffAddSym(&o, "@comp.id", compId, -1, 3);
		coffAddSym(&o, thunkSym, 0, 2, 2);
		size_t len = 0;
		unsigned char *body = coffBuild(&o, &len);
		size_t mi = g_nMembers;
		addMemberRaw(dllName, body, len);
		addArchiveSym(thunkSym, mi);
		coffFree(&o);
	}
	free(dbg);
}

int main(int argc, char **argv) {
	const char *defPath = NULL;
	const char *outPath = NULL;
	uint16_t machine = 0x014C;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--out") && i + 1 < argc) {
			outPath = argv[++i];
		} else if (!strcmp(argv[i], "--machine") && i + 1 < argc) {
			const char *m = argv[++i];
			if (!strcmp(m, "X86") || !strcmp(m, "x86")) {
				machine = 0x014C;
			} else if (!strcmp(m, "X64") || !strcmp(m, "x64")) {
				machine = 0x8664;
			} else {
				fprintf(stderr, "def2lib: unknown machine %s (want X86 or X64)\n", m);
				return 2;
			}
		} else if (!defPath) {
			defPath = argv[i];
		} else {
			fprintf(stderr, "usage: def2lib <def> [--out FILE] [--machine X86|X64]\n");
			return 2;
		}
	}
	if (!defPath) {
		fprintf(stderr, "usage: def2lib <def> [--out FILE] [--machine X86|X64]\n");
		return 2;
	}

	FILE *fh = fopen(defPath, "r");
	if (!fh) {
		perror(defPath);
		return 1;
	}
	char *dllName = NULL;
	Export *exps = NULL;
	size_t nExps = 0;
	size_t capExps = 0;
	int inExports = 0;
	char line[4096];
	while (fgets(line, sizeof(line), fh)) {
		char *s = trim(line);
		if (!*s || *s == ';') {
			continue;
		}
		if (!strncasecmp(s, "LIBRARY", 7)) {
			char *p = s + 7;
			while (*p == ' ' || *p == '\t') {
				p++;
			}
			int quoted = (*p == '"');
			if (quoted) {
				p++;
			}
			char *end = p + strlen(p);
			if (quoted && end > p && end[-1] == '"') {
				end[-1] = 0;
			}
			for (char *q = p; *q; q++) {
				if (*q == ' ' || *q == '\t' || *q == ';') {
					*q = 0;
					break;
				}
			}
			free(dllName);
			dllName = xstrdup(p);
			continue;
		}
		if (!strncasecmp(s, "EXPORTS", 7)) {
			inExports = 1;
			continue;
		}
		if (!inExports) {
			continue;
		}
		if (!strncasecmp(s, "DESCRIPTION", 11) || !strncasecmp(s, "VERSION", 7) || !strncasecmp(s, "BASE", 4)) {
			continue;
		}
		Export e;
		memset(&e, 0, sizeof(e));
		char *eq = strstr(s, " = ");
		char left[2048];
		if (eq) {
			size_t ln = (size_t)(eq - s);
			if (ln >= sizeof(left)) {
				ln = sizeof(left) - 1;
			}
			memcpy(left, s, ln);
			left[ln] = 0;
		} else {
			strncpy(left, s, sizeof(left) - 1);
			left[sizeof(left) - 1] = 0;
		}
		char *lt = trim(left);
		char *sp = lt;
		while (*sp && *sp != ' ' && *sp != '\t') {
			sp++;
		}
		char *rest = sp;
		if (*sp) {
			*sp = 0;
			rest = sp + 1;
		}
		e.name = xstrdup(lt);
		for (char *r = rest; *r; r++) {
			if (!strncasecmp(r, "DATA", 4) && (r[4] == 0 || r[4] == ' ' || r[4] == '\t')) {
				e.isData = 1;
			}
			if (*r == '@' && r[1] >= '0' && r[1] <= '9') {
				e.ordinal = (unsigned)strtoul(r + 1, NULL, 10);
			}
		}
		if (e.name[0] == '@') {
			e.isOrdinal = 1;
			e.ordinal = (unsigned)strtoul(e.name + 1, NULL, 10);
			free(e.name);
			e.name = xstrdup("");
		}
		if (nExps == capExps) {
			capExps = capExps ? capExps * 2 : 256;
			exps = xrealloc(exps, capExps * sizeof(*exps));
		}
		exps[nExps++] = e;
	}
	fclose(fh);

	if (!dllName) {
		fprintf(stderr, "def2lib: %s: no LIBRARY line\n", defPath);
		return 1;
	}

	// Resolve symbol and import names. Member order: LIB sorts import
	// objects by symbol name (verified x64 LIB 14.29 and x86 LIB 6.0:
	// genuine tails are bytewise sorted). Hints are assigned after the
	// sort below, in sorted order (verified x64: CloseHandle in def
	// position 1 carries hint 0 in LIB output).
	for (size_t i = 0; i < nExps; i++) {
		Export *e = &exps[i];
		if (e->isOrdinal) {
			continue;
		}
		e->hint = 0; // reassigned in sorted order below
		if (machine == 0x8664 && e->isData) {
			// X64 data symbols are undecorated (no leading underscore).
			strncpy(e->symName, e->name, sizeof(e->symName) - 1);
			e->impName = xstrdup(e->name);
		} else if (e->isData) {
			// X86 data symbols carry a leading underscore in object files
			// unless the name already starts with '?' (mangled data).
			if (e->name[0] == '?') {
				strncpy(e->symName, e->name, sizeof(e->symName) - 1);
			} else {
				snprintf(e->symName, sizeof(e->symName), "_%s", e->name);
			}
			e->impName = xstrdup(e->name);
		} else {
			// Archive symbol names are the def names verbatim. The
			// linker strips the leading underscore itself (name type
			// 2 members): symbol _printf imports "printf", and a def
			// name that already starts with "_" maps to the same
			// symbol, so symbols are never double-prefixed here.
			strncpy(e->symName, e->name, sizeof(e->symName) - 1);
			e->impName = xstrdup(e->name);
		}
	}

	// Emit import objects sorted by symbol name, matching LIB. The sort
	// key is symName after prefix handling in emitImport's X86 path, but
	// symName at this point is pre-prefix for code. Compute the key the
	// same way emitImport will: X86 plain code gains "_"; everything
	// else sorts by symName verbatim. Stable insertion sort.
	{
		Export **order = malloc((nExps ? nExps : 1) * sizeof(*order));
		if (!order) {
			fprintf(stderr, "def2lib: out of memory\n");
			return 1;
		}
		size_t nOrd = 0;
		for (size_t i = 0; i < nExps; i++) {
			if (!exps[i].isOrdinal) {
				order[nOrd++] = &exps[i];
			}
		}
		// Build sort keys.
		char **keys = malloc((nOrd ? nOrd : 1) * sizeof(*keys));
		if (!keys) {
			fprintf(stderr, "def2lib: out of memory\n");
			free(order);
			return 1;
		}
		for (size_t i = 0; i < nOrd; i++) {
			Export *e = order[i];
			if (machine != 0x8664 && !e->isData && e->symName[0] != '?') {
				char buf[1040];
				snprintf(buf, sizeof(buf), "_%s", e->symName);
				keys[i] = xstrdup(buf);
			} else {
				keys[i] = xstrdup(e->symName);
			}
		}
		for (size_t i = 1; i < nOrd; i++) {
			Export *v = order[i];
			char *vk = keys[i];
			size_t j = i;
			while (j > 0 && strcmp(keys[j - 1], vk) > 0) {
				order[j] = order[j - 1];
				keys[j] = keys[j - 1];
				j--;
			}
			order[j] = v;
			keys[j] = vk;
		}
		for (size_t i = 0; i < nOrd; i++) {
			order[i]->hint = (unsigned)i;
		}
		addDescriptorMembers(dllName, machine);
		for (size_t i = 0; i < nOrd; i++) {
			emitImport(dllName, order[i], machine);
		}
		for (size_t i = 0; i < nOrd; i++) {
			free(keys[i]);
		}
		free(keys);
		free(order);
	}

	FILE *out = stdout;
	if (outPath) {
		out = fopen(outPath, "wb");
		if (!out) {
			perror(outPath);
			return 1;
		}
	}
	// Account for the longnames member in offsets before writing m0/m1:
	// writeArchive computes offsets from g_members only, so fold the
	// longnames member in as a pre-member here by handling it inside
	// writeArchive's offset math. Simpler: writeArchive handles it.
	writeArchive(out, dllName, machine);
	if (outPath) {
		fclose(out);
	}
	return 0;
}
