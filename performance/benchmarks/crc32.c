/* crc32: table-driven CRC32 over a 256-byte buffer (realistic IoT checksum).
 * Blocky loop, no function calls. */
#include "semihost.h"
#include "bench.h"
#include <stdint.h>

#define K 20000
static uint8_t buf[256];
static uint32_t crctab[256];

int main(void){
    for (int i = 0; i < 256; i++){
        uint32_t c = (uint32_t)i;
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ ((c & 1u) ? 0xEDB88320u : 0u);
        crctab[i] = c;
    }
    for (int i = 0; i < 256; i++) buf[i] = (uint8_t)(i * 5 + 1);
    uint32_t cs = 0;
    for (int iter = 0; iter < K; iter++){
        uint32_t crc = 0xFFFFFFFFu;
        for (int i = 0; i < 256; i++)
            crc = (crc >> 8) ^ crctab[(crc ^ buf[i]) & 0xff];
        cs += crc ^ 0xFFFFFFFFu;
    }
    print_result("crc32", cs);
    return 0;
}
