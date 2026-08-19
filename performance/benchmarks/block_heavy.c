/* block-heavy: bit-by-bit CRC32 over a 64-byte buffer in a loop.
 * Many small basic blocks (the per-bit `if`), NO function calls.
 * -> stresses per-block integrity (Speck + FNV per block execution). */
#include "semihost.h"
#include "bench.h"
#include <stdint.h>

#define K 2000              /* iterations -- tune so a run is ~0.5-2 s */
static volatile uint8_t data[64];

int main(void){
    for (int i = 0; i < 64; i++) data[i] = (uint8_t)(i * 7 + 3);
    uint32_t cs = 0;
    for (int iter = 0; iter < K; iter++){
        uint32_t crc = 0xFFFFFFFFu;
        for (int i = 0; i < 64; i++){
            crc ^= data[i];
            for (int b = 0; b < 8; b++){
                if (crc & 1u) crc = (crc >> 1) ^ 0xEDB88320u; else crc >>= 1;  /* branch */
            }
        }
        cs += crc ^ 0xFFFFFFFFu;
    }
    print_result("block_heavy", cs);
    return 0;
}
