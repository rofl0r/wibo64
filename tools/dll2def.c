/*
 * dll2def: writes a module-definition file for a DLL from its PE export table.
 *
 * Usage: dll2def <dll> [--out FILE]
 *
 * The .def lists every named export. An export whose RVA lands outside the
 * executable sections (.text) is marked DATA, so LIB.EXE builds the import
 * library with a pointer-sized import for it. Forwarded exports are listed
 * by name only; LIB.EXE records the forwarding string in the import library.
 * Ordinal-only exports (no name) are listed by ordinal.
 *
 * Output goes to stdout unless --out FILE is given. LIBRARY is the DLL's
 * own export directory name.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t rd16(const unsigned char *p, size_t off) {
	uint16_t v;
	memcpy(&v, p + off, sizeof(v));
	return v;
}

static uint32_t rd32(const unsigned char *p, size_t off) {
	uint32_t v;
	memcpy(&v, p + off, sizeof(v));
	return v;
}

typedef struct {
	uint32_t va;
	uint32_t vsize;
	uint32_t rawSize;
	uint32_t rawPtr;
	uint32_t chars;
} Section;

static const Section *sectionForRva(const Section *secs, int nsecs, uint32_t rva) {
	for (int i = 0; i < nsecs; i++) {
		uint32_t size = secs[i].vsize > secs[i].rawSize ? secs[i].vsize : secs[i].rawSize;
		if (rva >= secs[i].va && rva < secs[i].va + size) {
			return &secs[i];
		}
	}
	return NULL;
}

static size_t rvaToOff(const Section *secs, int nsecs, uint32_t rva) {
	const Section *s = sectionForRva(secs, nsecs, rva);
	if (!s) {
		return (size_t)-1;
	}
	return (size_t)(s->rawPtr + (rva - s->va));
}

int main(int argc, char **argv) {
	const char *dllPath = NULL;
	const char *outPath = NULL;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--out") && i + 1 < argc) {
			outPath = argv[++i];
		} else if (!dllPath) {
			dllPath = argv[i];
		} else {
			fprintf(stderr, "usage: dll2def <dll> [--out FILE]\n");
			return 2;
		}
	}
	if (!dllPath) {
		fprintf(stderr, "usage: dll2def <dll> [--out FILE]\n");
		return 2;
	}

	FILE *fh = fopen(dllPath, "rb");
	if (!fh) {
		perror(dllPath);
		return 1;
	}
	fseek(fh, 0, SEEK_END);
	long fsize = ftell(fh);
	fseek(fh, 0, SEEK_SET);
	if (fsize < 0) {
		perror("ftell");
		fclose(fh);
		return 1;
	}
	unsigned char *data = malloc((size_t)fsize);
	if (!data) {
		fprintf(stderr, "dll2def: out of memory\n");
		fclose(fh);
		return 1;
	}
	if (fread(data, 1, (size_t)fsize, fh) != (size_t)fsize) {
		perror("fread");
		free(data);
		fclose(fh);
		return 1;
	}
	fclose(fh);

	if (fsize < 0x40 || rd16(data, 0) != 0x5A4D) {
		fprintf(stderr, "dll2def: %s: not a PE file (no MZ)\n", dllPath);
		free(data);
		return 1;
	}
	uint32_t peOff = rd32(data, 0x3C);
	if (peOff + 24 > (uint32_t)fsize || rd32(data, peOff) != 0x00004550) {
		fprintf(stderr, "dll2def: %s: no PE signature\n", dllPath);
		free(data);
		return 1;
	}
	uint16_t nsecs = rd16(data, peOff + 6);
	uint16_t optSize = rd16(data, peOff + 20);
	size_t optOff = (size_t)peOff + 24;
	uint16_t magic = rd16(data, optOff);
	int is64 = (magic == 0x20B);
	if (magic != 0x10B && !is64) {
		fprintf(stderr, "dll2def: %s: bad optional header magic 0x%x\n", dllPath, magic);
		free(data);
		return 1;
	}
	size_t expDirOff = optOff + (is64 ? 112 : 96);
	uint32_t expRva = rd32(data, expDirOff);
	uint32_t expSize = rd32(data, expDirOff + 4);
	if (!expRva) {
		fprintf(stderr, "dll2def: %s: no export directory\n", dllPath);
		free(data);
		return 1;
	}

	Section *secs = calloc(nsecs ? nsecs : 1, sizeof(*secs));
	if (!secs) {
		fprintf(stderr, "dll2def: out of memory\n");
		free(data);
		return 1;
	}
	size_t secOff = optOff + optSize;
	for (int i = 0; i < nsecs; i++) {
		size_t o = secOff + (size_t)i * 40;
		secs[i].vsize = rd32(data, o + 8);
		secs[i].va = rd32(data, o + 12);
		secs[i].rawSize = rd32(data, o + 16);
		secs[i].rawPtr = rd32(data, o + 20);
		secs[i].chars = rd32(data, o + 36);
	}

	size_t expOff = rvaToOff(secs, nsecs, expRva);
	if (expOff == (size_t)-1) {
		fprintf(stderr, "dll2def: %s: export directory out of range\n", dllPath);
		free(secs);
		free(data);
		return 1;
	}
	uint32_t nameRva = rd32(data, expOff + 12);
	uint32_t base = rd32(data, expOff + 16);
	uint32_t nFuncs = rd32(data, expOff + 20);
	uint32_t nNames = rd32(data, expOff + 24);
	uint32_t funcsRva = rd32(data, expOff + 28);
	uint32_t namesRva = rd32(data, expOff + 32);
	uint32_t ordsRva = rd32(data, expOff + 36);

	FILE *out = stdout;
	if (outPath) {
		out = fopen(outPath, "w");
		if (!out) {
			perror(outPath);
			free(secs);
			free(data);
			return 1;
		}
	}

	size_t nameOff = rvaToOff(secs, nsecs, nameRva);
	const char *dllName = (nameOff != (size_t)-1) ? (const char *)data + nameOff : dllPath;
	fprintf(out, "LIBRARY %s\nEXPORTS\n", dllName);

	// Map ordinal index -> name. Names are sorted by DLL convention, funcs by ordinal.
	const char **nameByOrd = calloc(nFuncs ? nFuncs : 1, sizeof(*nameByOrd));
	if (!nameByOrd) {
		fprintf(stderr, "dll2def: out of memory\n");
		if (outPath) {
			fclose(out);
		}
		free(secs);
		free(data);
		return 1;
	}
	for (uint32_t i = 0; i < nNames; i++) {
		size_t noff = rvaToOff(secs, nsecs, namesRva + 4 * i);
		size_t ooff = rvaToOff(secs, nsecs, ordsRva + 2 * i);
		if (noff == (size_t)-1 || ooff == (size_t)-1) {
			continue;
		}
		uint32_t nrva = rd32(data, noff);
		size_t soff = rvaToOff(secs, nsecs, nrva);
		uint16_t oi = rd16(data, ooff);
		if (soff != (size_t)-1 && oi < nFuncs) {
			nameByOrd[oi] = (const char *)data + soff;
		}
	}

	for (uint32_t oi = 0; oi < nFuncs; oi++) {
		size_t foff = rvaToOff(secs, nsecs, funcsRva + 4 * oi);
		if (foff == (size_t)-1) {
			continue;
		}
		uint32_t frva = rd32(data, foff);
		if (!frva) {
			continue;
		}
		int forwarded = (frva >= expRva && frva < expRva + expSize);
		const Section *s = sectionForRva(secs, nsecs, frva);
		int isData = 0;
		if (s && !forwarded) {
			// Executable sections carry IMAGE_SCN_MEM_EXECUTE (0x20000000).
			// Anything else holding code-page data is a data export.
			isData = !(s->chars & 0x20000000u);
		}
		if (nameByOrd[oi]) {
			if (forwarded) {
				size_t soff = rvaToOff(secs, nsecs, frva);
				fprintf(out, "    %s = %s\n", nameByOrd[oi], soff != (size_t)-1 ? (const char *)data + soff : "");
			} else if (isData) {
				fprintf(out, "    %s DATA\n", nameByOrd[oi]);
			} else {
				fprintf(out, "    %s\n", nameByOrd[oi]);
			}
		} else if (!forwarded) {
			// Ordinal-only export: no name exists to mark. DATA has no
			// effect without a name, so emit the ordinal alone.
			fprintf(out, "    @%u\n", base + oi);
			(void)isData;
		}
	}

	free(nameByOrd);
	if (outPath) {
		fclose(out);
	}
	free(secs);
	free(data);
	return 0;
}
