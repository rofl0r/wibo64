#include "imagehlp.h"

#include "common.h"
#include "context.h"
#include "files.h"
#include "modules.h"
#include "strutil.h"

// Minimal IMAGEHLP: header lookup and PE checksum, the parts editbin and
// dumpbin call. The checksum walks the mapped image skipping its own field,
// as the PE specification computes it.

typedef struct {
	uint32_t signature;
	uint16_t machine;
	uint16_t numberOfSections;
	uint32_t timeDateStamp;
	uint32_t pointerToSymbolTable;
	uint32_t numberOfSymbols;
	uint16_t sizeOfOptionalHeader;
	uint16_t characteristics;
} ImageFileHeader;

typedef struct {
	uint16_t magic;
	uint8_t majorLinkerVersion;
	uint8_t minorLinkerVersion;
	uint32_t sizeOfCode;
	uint32_t sizeOfInitializedData;
	uint32_t sizeOfUninitializedData;
	uint32_t addressOfEntryPoint;
	uint32_t baseOfCode;
	// PE32 and PE32+ differ after BaseOfCode. CheckSum sits at a fixed offset
	// from the optional header start on both (64 bytes), handled by offset.
} ImageOptionalHeaderPrefix;

static uint32_t *checksumField(const unsigned char *base) {
	const uint16_t *dosMagic = (const uint16_t *)base;
	if (dosMagic[0] != 0x5A4D) {
		return NULL;
	}
	uint32_t peOffset = *(const uint32_t *)(const void *)(base + 0x3C);
	const unsigned char *pe = base + peOffset;
	if (memcmp(pe, "PE\0\0", 4) != 0) {
		return NULL;
	}
	return (uint32_t *)(void *)(pe + sizeof(ImageFileHeader) + 64);
}

PVOID WINAPI ImageNtHeader(PVOID base) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("ImageNtHeader(%p)\n", base);
	if (!base) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	const unsigned char *bytes = (const unsigned char *)base;
	if (*(const uint16_t *)bytes != 0x5A4D) {
		return NULL;
	}
	uint32_t peOffset = *(const uint32_t *)(const void *)(bytes + 0x3C);
	return (PVOID)(void *)(bytes + peOffset);
}

static uint32_t computeChecksum(const unsigned char *base, DWORD fileLength, const uint32_t *field) {
	// Per-word end-around carry fold, skipping the checksum word itself.
	uint64_t sum = 0;
	size_t words = fileLength / sizeof(uint32_t);
	for (size_t i = 0; i < words; i++) {
		const uint32_t *word = (const uint32_t *)(const void *)(base + i * sizeof(uint32_t));
		if (word == field) {
			continue;
		}
		sum += *word;
		sum = (sum & 0xFFFF) + (sum >> 16);
	}
	size_t rem = fileLength % sizeof(uint32_t);
	if (rem) {
		uint32_t last = 0;
		memcpy(&last, base + words * sizeof(uint32_t), rem);
		sum += last;
		sum = (sum & 0xFFFF) + (sum >> 16);
	}
	sum += fileLength;
	return (uint32_t)sum;
}

PVOID WINAPI CheckSumMappedFile(PVOID baseAddress, DWORD fileLength, PDWORD headerSum, PDWORD checksum) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("CheckSumMappedFile(%p, %u, %p, %p)\n", baseAddress, fileLength, headerSum, checksum);
	if (!baseAddress || !fileLength) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	uint32_t *field = checksumField((const unsigned char *)baseAddress);
	if (!field) {
		kernel32_setLastError(ERROR_BAD_EXE_FORMAT);
		return NULL;
	}
	uint32_t sum = computeChecksum((const unsigned char *)baseAddress, fileLength, field);
	if (headerSum) {
		*headerSum = *field;
	}
	if (checksum) {
		*checksum = sum;
	}
	return ImageNtHeader(baseAddress);
}

static DWORD mapFileAndCheckSum(char *path, PDWORD headerSum, PDWORD checksum) {
	FILE *f = fopen(path, "rb");
	if (!f) {
		return ERROR_FILE_NOT_FOUND;
	}
	if (fseek(f, 0, SEEK_END) != 0) {
		fclose(f);
		return ERROR_INVALID_PARAMETER;
	}
	long lengthLong = ftell(f);
	if (lengthLong <= 0) {
		fclose(f);
		return ERROR_INVALID_PARAMETER;
	}
	if (fseek(f, 0, SEEK_SET) != 0) {
		fclose(f);
		return ERROR_INVALID_PARAMETER;
	}
	DWORD fileLength = (DWORD)lengthLong;
	unsigned char *data = (unsigned char *)malloc(fileLength);
	if (!data) {
		fclose(f);
		return ERROR_NOT_ENOUGH_MEMORY;
	}
	if (fread(data, 1, fileLength, f) != fileLength) {
		free(data);
		fclose(f);
		return ERROR_READ_FAULT;
	}
	fclose(f);
	uint32_t *field = checksumField(data);
	if (!field) {
		free(data);
		return ERROR_BAD_EXE_FORMAT;
	}
	uint32_t sum = computeChecksum(data, fileLength, field);
	if (headerSum) {
		*headerSum = *field;
	}
	if (checksum) {
		*checksum = sum;
	}
	free(data);
	return ERROR_SUCCESS;
}

DWORD WINAPI MapFileAndCheckSumA(LPCSTR filename, PDWORD headerSum, PDWORD checksum) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("MapFileAndCheckSumA(%s)\n", filename ? filename : "(null)");
	if (!filename) {
		return ERROR_INVALID_PARAMETER;
	}
	char *path = files_pathFromWindows(filename);
	DWORD rc = mapFileAndCheckSum(path, headerSum, checksum);
	free(path);
	return rc;
}

DWORD WINAPI MapFileAndCheckSumW(LPCWSTR filename, PDWORD headerSum, PDWORD checksum) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("MapFileAndCheckSumW(%p)\n", filename);
	if (!filename) {
		return ERROR_INVALID_PARAMETER;
	}
	char *narrow = wideStringToString(filename, -1);
	char *path = files_pathFromWindows(narrow);
	free(narrow);
	DWORD rc = mapFileAndCheckSum(path, headerSum, checksum);
	free(path);
	return rc;
}

BOOL WINAPI ImageGetDigestSubtraction(PVOID base, DWORD fileLength, DWORD checksum) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("ImageGetDigestSubtraction(%p, %u, %u)\n", base, fileLength, checksum);
	(void)base;
	(void)fileLength;
	(void)checksum;
	return FALSE;
}

#include "imagehlp_trampolines.h"

const ModuleStub lib_imagehlp = {
	.names =
		(const char *[]){
			"imagehlp",
			NULL,
		},
	.byName = imagehlpThunkByName,
};
