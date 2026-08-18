#ifndef BENCH_H
#define BENCH_H
#include "semihost.h"
#include <stdint.h>

/* Each benchmark prints "NAME cs=HEX\n" where cs is a checksum of the work,
 * so the harness can (a) prevent the work being DCE'd, (b) verify baseline and
 * instrumented produce identical results. */
static void put_u32_hex(char *p, uint32_t v){
    const char *h = "0123456789abcdef";
    for (int i = 7; i >= 0; i--){ p[i] = h[v & 0xf]; v >>= 4; }
}
static void print_result(const char *name, uint32_t cs){
    char buf[64]; char *p = buf;
    while (*name) *p++ = *name++;
    *p++ = ' '; *p++ = 'c'; *p++ = 's'; *p++ = '=';
    put_u32_hex(p, cs); p += 8;
    *p++ = '\n'; *p = 0;
    sh_write0(buf);
}
#endif
