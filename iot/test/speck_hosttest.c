#include <stdio.h>
#include <stdint.h>
#include "speck.h"

typedef struct { uint32_t k[4]; uint64_t counter; uint32_t off; } triple_t;
static const triple_t TRIPLES[] = {
    {{0, 0, 0, 0}, 0, 0},
    {{0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f}, 0, 0},
    {{0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f}, 0x1122334455667788ULL, 0x40},
    {{0xdeadbeef, 0xcafebabe, 0x12345678, 0x9abcdef0}, 1, 100},
};

int main(void) {
    for (unsigned i = 0; i < sizeof(TRIPLES) / sizeof(TRIPLES[0]); i++) {
        speck_ctx_t ctx;
        speck_init(&ctx, TRIPLES[i].k);
        uint64_t plain = (TRIPLES[i].counter + TRIPLES[i].off) & 0xFFFFFFFFFFFFFFFFULL;
        uint64_t c = speck_encrypt(&ctx, plain);
        printf("%08x%08x%08x%08x %016llx %016llx\n",
               TRIPLES[i].k[0], TRIPLES[i].k[1], TRIPLES[i].k[2], TRIPLES[i].k[3],
               (unsigned long long)TRIPLES[i].counter, (unsigned long long)c);
    }
    return 0;
}
