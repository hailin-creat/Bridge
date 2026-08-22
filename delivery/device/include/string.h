/* Freestanding string.h stubs (firmware -nostdlib; declares the symbols that the
 * compiler builtins or -fno-builtin call when libc is missing -- this firmware uses
 * memcpy/memcmp/memset/strlen, which clang expands to inline code under -O2). */
#ifndef BRIDGE_FW_STRING_H
#define BRIDGE_FW_STRING_H
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
#endif
