/* Host test driver for LZSS C decompressor: argv[1] = hex(src) -> stdout hex(dst).
 * Built by delivery/codec/lzss/test_lzss.py to check Python compress -> C decompress. */
#include "lzss.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    size_t n = strlen(argv[1]) / 2;
    static unsigned char src[1 << 16];
    if (n > sizeof(src)) { fprintf(stderr, "src too long\n"); return 1; }
    for (size_t i = 0; i < n; i++) {
        unsigned int b;
        if (sscanf(argv[1] + 2 * i, "%2x", &b) != 1) { fprintf(stderr, "hex parse\n"); return 1; }
        src[i] = (unsigned char)b;
    }
    static unsigned char dst[1 << 16];
    size_t o = lzss_decompress(src, n, dst, sizeof dst);
    if (o == (size_t)-1) { fprintf(stderr, "decompress error\n"); return 1; }
    for (size_t i = 0; i < o; i++) printf("%02x", dst[i]);
    printf("\n");
    return 0;
}
