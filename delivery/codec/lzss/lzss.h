#ifndef BRIDGE_LZSS_H
#define BRIDGE_LZSS_H
#include <stddef.h>
#include <stdint.h>

/* Decompress LZSS (see delivery/codec/lzss/lzss.py for the byte-exact format contract).
 * Returns the output length, or (size_t)-1 on error/truncation/overflow.
 * dst_cap bounds the output. Decompression copies byte-by-byte so overlapping
 * matches (offset < length, e.g. run-length) are reproduced correctly. */
size_t lzss_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap);

#endif
