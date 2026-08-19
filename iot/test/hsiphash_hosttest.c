/* Host cross-check: C hsiphash_block vs Python block_tag over the same
 * (key, off, content) triples. Prints "key off tag" lines to diff vs Python. */
#include <stdio.h>
#include <stdint.h>
#include "hsiphash.h"

typedef struct { uint32_t k[4]; uint32_t off; const uint8_t *content; uint32_t clen; } triple_t;

static const uint8_t c_empty[] = "";
static const uint8_t c_hello[] = "hello world";
static const uint8_t c_0_63[64] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63};
static const uint8_t c_3[] = {0xaa, 0xbb, 0xcc};

static const triple_t T[] = {
    {{0,0,0,0}, 0, c_empty, 0},
    {{0x00010203,0x04050607,0x08090a0b,0x0c0d0e0f}, 0, c_empty, 0},
    {{0x00010203,0x04050607,0x08090a0b,0x0c0d0e0f}, 0x40, c_hello, 11},
    {{0xdeadbeef,0xcafebabe,0x12345678,0x9abcdef0}, 1, c_0_63, 64},
    {{0x11111111,0x22222222,0x33333333,0x44444444}, 0x100, c_3, 3},
};

int main(void){
    unsigned i;
    for (i = 0; i < sizeof(T)/sizeof(T[0]); i++)
        printf("%08x%08x%08x%08x %08x %08x\n",
               T[i].k[0], T[i].k[1], T[i].k[2], T[i].k[3], T[i].off,
               hsiphash_block(T[i].off, (const uint8_t*)0, 0, T[i].k) ^ fnv32(T[i].content, T[i].clen));
    return 0;
}
