#pragma once

#include "types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Converts between a Windows code page and UTF-16. Both functions write at most dstCapacity units and return the number
// that the full result needs. *invalid is set if the source holds a sequence the target cannot represent.
size_t kernel32_codePageToWide(UINT codePage, const uint8_t *src, size_t srcLen, uint16_t *dst, size_t dstCapacity,
							   bool *invalid);
size_t kernel32_wideToCodePage(UINT codePage, const uint16_t *src, size_t srcLen, char *dst, size_t dstCapacity,
							   char defaultChar, bool *invalid);

// True for the double-byte code pages. IsDBCSLeadByteEx reports their lead bytes.
bool kernel32_isDoubleByteCodePage(UINT codePage);
