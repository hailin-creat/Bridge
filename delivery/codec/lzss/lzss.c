#include "lzss.h"

/* LZSS decompressor (device + host-buildable). Byte-exact with delivery/codec/lzss/lzss.py.
 * Format: groups of (1 flag byte + up to 8 items); flag bit i (LSB first):
 *   0 = literal (1 byte); 1 = match (2 LE bytes m: offset=(m&0xFFF)+1, length=((m>>12)&0xF)+3). */
size_t lzss_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    size_t i = 0, out = 0;
    while (i < src_len) {
        uint8_t flag = src[i++];
        for (int bit = 0; bit < 8; bit++) {
            if (i >= src_len) return out;              /* clean end (last partial group) */
            if (flag & (1 << bit)) {                   /* match */
                if (i + 1 >= src_len) return (size_t)-1;   /* truncated 2-byte match */
                uint16_t m = (uint16_t)src[i] | ((uint16_t)src[i + 1] << 8);
                i += 2;
                size_t off = (m & 0x0FFFu) + 1;
                size_t ln  = ((m >> 12) & 0x000Fu) + 3;
                if (off > out) return (size_t)-1;      /* offset past current output */
                size_t base = out - off;
                for (size_t k = 0; k < ln; k++) {
                    if (out >= dst_cap) return (size_t)-1;  /* overflow */
                    dst[out] = dst[base + k];           /* overlap-safe (byte-by-byte) */
                    out++;
                }
            } else {                                    /* literal */
                if (out >= dst_cap) return (size_t)-1;
                dst[out++] = src[i++];
            }
        }
    }
    return out;
}
