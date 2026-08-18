#include "semihost.h"
#include <stdint.h>

__attribute__((section(".text.cfi"), noinline))
static void put_hex(char *buf, uint32_t v){
    const char *h = "0123456789abcdef";
    for (int i = 7; i >= 0; i--){ buf[i] = h[v & 0xf]; v >>= 4; }
}

__attribute__((section(".text.cfi"), noinline, noreturn))
void cfi_fault(uint32_t id, uint32_t got, uint32_t exp){
    char msg[96];
    char *p = msg;
    const char *s = "BRIDGE FAULT id="; while (*s) *p++ = *s++;
    { char hx[9]; put_hex(hx, id);    for (int i=0;i<8;i++) *p++=hx[i]; }
    *p++=' '; *p++='g'; *p++='o'; *p++='t'; *p++='=';
    { char hx[9]; put_hex(hx, got);   for (int i=0;i<8;i++) *p++=hx[i]; }
    *p++=' '; *p++='e'; *p++='x'; *p++='p'; *p++='=';
    { char hx[9]; put_hex(hx, exp);   for (int i=0;i<8;i++) *p++=hx[i]; }
    *p++='\n'; *p = 0;
    sh_write0(msg);
    sh_exit(1);
}
