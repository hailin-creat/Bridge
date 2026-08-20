/* BRIDGE Embench harness shim.
 *
 * main() drives one Embench benchmark through its standard interface
 * (initialise_benchmark -> benchmark -> verify_benchmark), prints the result
 * via semihosting, then exits QEMU via semihost SYS_EXIT so the harness can
 * time the run (wall-clock, min-of-N -- same methodology as CoreMark).
 *
 * Also provides the freestanding libc shims the benchmarks need (they are
 * no-libc by design, but still call string.h/stdio.h/ctype.h functions), and
 * a minimal soft-float corner for wikisort (sqrt + int<->double conversions --
 * this host has no armv7m compiler-rt, so all of it is pure integer
 * bit-twiddling that generates no further soft-float libcalls).
 *
 * warm_caches() is deliberately not called: under QEMU there is no cache to
 * warm; Embench only uses it to heat caches on real hardware.
 */
#include "semihost.h"
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include "string.h"
#include "stdlib.h"
#include "stdio.h"
#include "ctype.h"
#include "math.h"

/* ---- Embench benchmark interface (support/support.h) ---- */
void initialise_board (void);
void initialise_benchmark (void);
int  benchmark (void) __attribute__((noinline));
int  verify_benchmark (int result);

void initialise_board (void){}

static void sh_hex(uint32_t v){
    static const char h[] = "0123456789abcdef";
    char b[9];
    b[8] = 0;
    for (int i = 7; i >= 0; i--){ b[i] = h[v & 0xf]; v >>= 4; }
    sh_write0(b);
}

int main(void){
    initialise_board ();
    initialise_benchmark ();
    int r = benchmark ();
    int v = verify_benchmark (r);          /* 0 = correct, -1 = no check */
    sh_write0("RES=0x"); sh_hex((uint32_t)r); sh_write0("\n");
    sh_write0("VERIFY=0x"); sh_hex((uint32_t)v); sh_write0("\n");
    sh_write0("BENCH_DONE\n");
    sh_exit(0);                            /* exit QEMU cleanly (wall-clock timing) */
    return 0;
}

/* ---- freestanding memory/string shims ---- */

__attribute__((noinline))
void *memcpy(void *dst, const void *src, size_t n){
    uint8_t *d = dst; const uint8_t *s = src;
    if ((((uintptr_t)d | (uintptr_t)s) & 3u) == 0u){
        uint32_t *dw = (uint32_t *)d; const uint32_t *sw = (const uint32_t *)s;
        size_t nw = n >> 2;
        for (size_t i = 0; i < nw; i++) dw[i] = sw[i];
        size_t done = n & ~3u;
        d += done; s += done; n &= 3u;
    }
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

__attribute__((noinline))
void *memmove(void *dst, const void *src, size_t n){
    uint8_t *d = dst; const uint8_t *s = src;
    if (d < s){ while (n--) *d++ = *s++; }
    else if (d > s){ d += n; s += n; while (n--) *--d = *--s; }
    return dst;
}

__attribute__((noinline))
void *memset(void *dst, int c, size_t n){
    uint8_t *d = dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

__attribute__((noinline))
int memcmp(const void *a, const void *b, size_t n){
    const uint8_t *x = a, *y = b;
    for (size_t i = 0; i < n; i++)
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}

__attribute__((noinline))
size_t strlen(const char *s){ size_t n = 0; while (s[n]) n++; return n; }

__attribute__((noinline))
char *strcpy(char *d, const char *s){ char *r = d; while ((*d++ = *s++)) ; return r; }

__attribute__((noinline))
char *strncpy(char *d, const char *s, size_t n){
    char *r = d;
    while (n && (*d++ = *s++)) n--;
    while (n--) *d++ = 0;
    return r;
}

__attribute__((noinline))
char *strcat(char *d, const char *s){ char *r = d; while (*d) d++; while ((*d++ = *s++)) ; return r; }

__attribute__((noinline))
int strcmp(const char *a, const char *b){
    while (*a && *a == *b){ a++; b++; }
    return (int)*(const unsigned char *)a - (int)*(const unsigned char *)b;
}

__attribute__((noinline))
int strncmp(const char *a, const char *b, size_t n){
    if (!n) return 0;
    while (n && *a && *a == *b){ a++; b++; n--; }
    return n ? (int)*(const unsigned char *)a - (int)*(const unsigned char *)b : 0;
}

__attribute__((noinline))
char *strchr(const char *s, int c){
    for (; *s; s++) if (*s == (char)c) return (char *)s;
    return (char)c == 0 ? (char *)s : 0;
}

__attribute__((noinline))
char *strstr(const char *h, const char *n){
    size_t l = strlen(n);
    if (!l) return (char *)h;
    for (; *h; h++) if (*h == *n && !strncmp(h, n, l)) return (char *)h;
    return 0;
}

__attribute__((noinline))
char *strrchr(const char *s, int c){
    const char *r = 0;
    for (; *s; s++) if (*s == (char)c) r = s;
    return (char)c == 0 ? (char *)s : (char *)r;
}

__attribute__((noinline))
char *strncat(char *d, const char *s, size_t n){
    char *r = d;
    while (*d) d++;
    while (n-- && *s) *d++ = *s++;
    *d = 0;
    return r;
}

/* ---- ctype shims ---- */

int isspace(int c){ return c == ' ' || (c >= 9 && c <= 13); }
int isdigit(int c){ return c >= '0' && c <= '9'; }
int isxdigit(int c){ return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int isupper(int c){ return c >= 'A' && c <= 'Z'; }
int islower(int c){ return c >= 'a' && c <= 'z'; }
int isalpha(int c){ return isupper(c) || islower(c); }
int isalnum(int c){ return isalpha(c) || isdigit(c); }
int isprint(int c){ return c >= 32 && c < 127; }
int tolower(int c){ return isupper(c) ? c + 32 : c; }
int toupper(int c){ return islower(c) ? c - 32 : c; }

/* ---- stdio shims (semihosting-backed; diagnostic paths only) ---- */

static char g_pbuf[256];

static char *u32dec(char *p, char *end, unsigned v){
    char tmp[11]; int n = 0;
    do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n && p < end) *p++ = tmp[--n];
    return p;
}

static char *u32hex(char *p, char *end, unsigned v){
    static const char h[] = "0123456789abcdef";
    char tmp[8]; int n = 0;
    do { tmp[n++] = h[v & 0xf]; v >>= 4; } while (v);
    while (n && p < end) *p++ = tmp[--n];
    return p;
}

__attribute__((noinline))
int puts(const char *s){ sh_write0(s); sh_write0("\n"); return 0; }

__attribute__((noinline))
int putchar(int c){ char b[2] = {(char)c, 0}; sh_write0(b); return c; }

/* Minimal printf: %s %c %d %i %u %x %X %p %%; width/precision flags skipped. */
__attribute__((noinline))
int printf(const char *fmt, ...){
    va_list ap;
    va_start(ap, fmt);
    char *p = g_pbuf;
    char *end = g_pbuf + sizeof(g_pbuf) - 1;
    for (; *fmt && p < end; fmt++){
        if (*fmt != '%'){ *p++ = *fmt; continue; }
        fmt++;
        while (*fmt && (*fmt == '0' || *fmt == '-' || *fmt == '+' || *fmt == ' ' ||
                        *fmt == '#' || *fmt == '.' || *fmt == 'l' ||
                        (*fmt >= '0' && *fmt <= '9'))) fmt++;
        if (!*fmt) break;
        switch (*fmt){
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            while (*s && p < end) *p++ = *s++;
            break; }
        case 'c': *p++ = (char)va_arg(ap, int); break;
        case 'd': case 'i': {
            int v = va_arg(ap, int);
            unsigned u;
            if (v < 0){ *p++ = '-'; u = (unsigned)(-(v + 1)) + 1u; } else u = (unsigned)v;
            p = u32dec(p, end, u);
            break; }
        case 'u': p = u32dec(p, end, va_arg(ap, unsigned)); break;
        case 'x': case 'X': case 'p': p = u32hex(p, end, va_arg(ap, unsigned)); break;
        case '%': *p++ = '%'; break;
        default: *p++ = *fmt;
        }
    }
    *p = 0;
    sh_write0(g_pbuf);
    va_end(ap);
    return 0;
}

/* ---- misc stdlib shims ---- */

void abort(void){ for (;;) ; }
void __assert_fail(void){ abort(); }

int abs(int x){ return x < 0 ? -x : x; }
long labs(long x){ return x < 0 ? -x : x; }

int atoi(const char *s){ return (int)strtol(s, 0, 10); }

long atol(const char *s){ return strtol(s, 0, 10); }

long strtol(const char *s, char **end, int base){
    long v = 0;
    int neg = 0;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '-'){ neg = 1; s++; } else if (*s == '+') s++;
    if (base == 0) base = (*s == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : 10;
    if (base == 16 && *s == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (;; s++){
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
        else break;
        if (d >= base) break;
        v = v * base + d;
    }
    if (end) *end = (char *)s;
    return neg ? -v : v;
}

extern int rand_beebs(void);
extern void srand_beebs(unsigned int new_seed);
int rand(void){ return rand_beebs(); }
void srand(unsigned int seed){ srand_beebs(seed); }

/* ---- minimal soft-float: wikisort's sqrt() + the int<->double conversions
 *      its call site needs.  Pure integer bit-twiddling -- no double
 *      arithmetic, so nothing here generates further libcalls. ---- */

typedef union { double d; uint64_t u; } dblu;

int __aeabi_d2iz(double x){
    dblu r; r.d = x;
    uint32_t e = (uint32_t)((r.u >> 52) & 0x7FFu);
    if (e < 1023u) return 0;                          /* |x| < 1 */
    uint32_t sh = e - 1023u;
    if (sh >= 31u) return 0x7fffffff;                 /* saturate (not hit by wikisort) */
    uint64_t m = (r.u & ((1ull << 52) - 1ull)) | (1ull << 52);
    uint32_t v = (uint32_t)(m >> (52u - sh));
    return (r.u >> 63) ? -(int)v : (int)v;
}

double __aeabi_i2d(int a){
    dblu r;
    if (a == 0){ r.u = 0; return r.d; }
    uint32_t s = ((uint32_t)a >> 31) & 1u;
    uint32_t av = s ? (uint32_t)(-a) : (uint32_t)a;
    uint32_t clz = 0;
    for (uint32_t t = 1u << 31; t; t >>= 1){ if (av & t) break; clz++; }
    uint64_t m = (uint64_t)av << (20u + clz);
    r.u = ((uint64_t)s << 63) | ((uint64_t)(1023u + 31u - clz) << 52)
        | (m & ((1ull << 52) - 1ull));
    return r.d;
}

/* Exact sqrt via the IEEE-754 bit pattern: value = m * 2^(e-1075) with
 * m in [2^52, 2^53).  Integer binary search for isqrt(m); exponent halved. */
double sqrt(double x){
    dblu r; r.d = x;
    uint64_t u = r.u;
    uint32_t e = (uint32_t)((u >> 52) & 0x7FFu);
    if (e == 0x7FFu) return x;                        /* inf / nan */
    if ((u >> 63) || e == 0u) return x;               /* x <= 0 or subnormal: not hit by wikisort */
    uint64_t m = (u & ((1ull << 52) - 1ull)) | (1ull << 52);
    uint32_t exp = e - 1023u;                         /* value exponent field = exp - 52 */

    uint64_t lo = 1ull << 26, hi = 1ull << 27;        /* isqrt(m) in [2^26, 2^27) */
    while (lo + 1 < hi){
        uint64_t mid = (lo + hi) >> 1;
        if (mid * mid <= m) lo = mid; else hi = mid;
    }
    uint64_t sm = lo;
    uint32_t ne;
    if ((exp - 52u) & 1u){                            /* odd: use sqrt(2m) */
        uint64_t m2 = m << 1;                         /* in [2^53, 2^54) */
        lo = 1ull << 26; hi = 1ull << 27;
        while (lo + 1 < hi){
            uint64_t mid = (lo + hi) >> 1;
            if (mid * mid <= m2) lo = mid; else hi = mid;
        }
        sm = lo;
        ne = 1049u + (exp - 52u - 1u) / 2u;
    } else {
        ne = 1049u + (exp - 52u) / 2u;
    }
    r.u = ((uint64_t)ne << 52) | ((sm << 26) & ((1ull << 52) - 1ull));
    return r.d;
}
