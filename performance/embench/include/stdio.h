/* Freestanding stdio.h stub for the BRIDGE Embench port (definitions in shim.c) */
#ifndef SHIM_STDIO_H
#define SHIM_STDIO_H
#include <stdarg.h>
#include <stddef.h>
int printf(const char *fmt, ...);
int puts(const char *s);
int putchar(int c);
#endif
