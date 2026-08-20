/* Freestanding string.h 桩（固件 -nostdlib；定义见编译器内建或 libc 缺失时
 * 由 -fno-builtin 调用的符号 —— 本固件用 memcpy/memcmp/memset/strlen，
 * 由 clang 在 -O2 下内建展开为内联代码）。 */
#ifndef BRIDGE_FW_STRING_H
#define BRIDGE_FW_STRING_H
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
#endif
