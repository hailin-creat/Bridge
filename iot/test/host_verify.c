/* Host diagnostic: compute block N's tag exactly as the ARM runtime does
 * (C speck + C fnv + C xorfold, reading content bytes from the ELF .text),
 * printing prf / hash / tag so they can be compared against the Python
 * generator component-by-component. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "speck.h"

static uint64_t fnv1a64(const uint8_t *p, unsigned len){
    uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned i=0;i<len;i++){ h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}
static uint32_t xorfold(uint64_t v, unsigned n){
    uint64_t mask = (n>=64)?~0ULL:((1ULL<<n)-1);
    uint64_t r=0, x=v;
    while (x){ r ^= (x & mask); x >>= n; }
    return (uint32_t)r;
}
static uint32_t hexnyb(char c){ return (c<='9')?(c-'0'):( (c|0x20)-'a'+10 ); }

int main(int argc, char **argv){
    if (argc < 5){ fprintf(stderr,"usage: %s app.elf text_off block_off clen\n", argv[0]); return 2; }
    long text_off = atol(argv[2]);
    uint32_t off = (uint32_t)atol(argv[3]);
    unsigned clen = (unsigned)atoi(argv[4]);

    FILE *f = fopen(argv[1], "rb");
    fseek(f, text_off + off + 4, SEEK_SET);
    static uint8_t content[8192];
    unsigned got = fread(content, 1, clen, f);
    fclose(f);
    printf("content_len=%u got=%u content[0:8]=", clen, got);
    for (unsigned i=0;i<8 && i<got;i++) printf("%02x", content[i]);
    printf("\n");

    /* parse parameter.txt like the runtime */
    FILE *p = fopen("parameter.txt","r");
    static char buf[160]; unsigned n = fread(buf,1,sizeof(buf)-1,p); buf[n]=0; fclose(p);
    const char *q = buf;
    while (*q && *q != 'C') q++;
    while (*q && !(*q>='0'&&*q<='9')) q++;
    uint64_t counter = 0;
    while (*q>='0'&&*q<='9'){ counter=counter*10+(*q-'0'); q++; }
    while (*q && *q != 'K') q++;
    while (*q && *q != ':') q++;
    q++;
    while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
    uint8_t bytes[16];
    for (int i=0;i<16;i++) bytes[i] = (uint8_t)((hexnyb(q[2*i])<<4)|hexnyb(q[2*i+1]));
    uint32_t k[4];
    for (int i=0;i<4;i++)
        k[i] = (uint32_t)bytes[4*i] | ((uint32_t)bytes[4*i+1]<<8) |
               ((uint32_t)bytes[4*i+2]<<16) | ((uint32_t)bytes[4*i+3]<<24);

    speck_ctx_t ctx; speck_init(&ctx, k);
    uint64_t prf = speck_encrypt(&ctx, counter + off);
    uint64_t h = fnv1a64(content, clen);
    uint32_t tag = xorfold(prf ^ h, 32);
    printf("key=[%08x %08x %08x %08x] counter=%llu\n", k[0],k[1],k[2],k[3],
           (unsigned long long)counter);
    printf("prf=%016llx hash=%016llx tag=%08x\n",
           (unsigned long long)prf, (unsigned long long)h, tag);
    return 0;
}
