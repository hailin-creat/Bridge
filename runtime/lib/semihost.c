#include "semihost.h"
#include <stdint.h>

#define SH_OPEN   0x01
#define SH_CLOSE  0x02
#define SH_WRITE0 0x04
#define SH_WRITE  0x05
#define SH_READ   0x06
#define SH_EXIT   0x18
#define SH_EXIT_EXTENDED 0x20
#define ADP_Stopped_ApplicationExit 0x20026

static inline int semihost(int op, const void *arg) {
    register int r0 __asm("r0") = op;
    register const void *r1 __asm("r1") = arg;
    __asm__ volatile ("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}
static unsigned mylen(const char *s){ unsigned n=0; while(s[n]) n++; return n; }

__attribute__((section(".cfi"), noinline, used))
void sh_write0(const char *s){ semihost(SH_WRITE0, s); }

__attribute__((section(".cfi"), noinline, used))
int sh_open(const char *path, int mode){
    uint32_t a[3] = {(uint32_t)path, (uint32_t)mode, mylen(path)};
    return semihost(SH_OPEN, a);
}
__attribute__((section(".cfi"), noinline, used))
int sh_read(int fd, void *buf, unsigned n){
    uint32_t a[3] = {(uint32_t)fd, (uint32_t)buf, n};
    return semihost(SH_READ, a);
}
__attribute__((section(".cfi"), noinline, used))
void sh_write(int fd, const void *buf, unsigned n){
    uint32_t a[3] = {(uint32_t)fd, (uint32_t)buf, n};
    semihost(SH_WRITE, a);
}
__attribute__((section(".cfi"), noinline, used))
void sh_close(int fd){
    semihost(SH_CLOSE, (const void *)(uintptr_t)fd);
}
__attribute__((section(".cfi"), noinline, used, noreturn))
void sh_exit(int code){
    uint32_t a[2] = {ADP_Stopped_ApplicationExit, (uint32_t)code};
    semihost(SH_EXIT_EXTENDED, a);
    for(;;){}
}
