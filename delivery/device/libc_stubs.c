/* 固件最小 libc 定义（-nostdlib；monocypher/argon2 与固件自身需要）。
 * 简单字节循环即可 —— 关键路径不经过这里（AEAD/哈希均为批量调用）。 */
#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n){
    unsigned char *d = dst;
    const unsigned char *s = src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memmove(void *dst, const void *src, size_t n){
    unsigned char *d = dst;
    const unsigned char *s = src;
    if (d < s){ for (size_t i = 0; i < n; i++) d[i] = s[i]; }
    else if (d > s){ for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1]; }
    return dst;
}

void *memset(void *dst, int c, size_t n){
    unsigned char *d = dst;
    for (size_t i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n){
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; i++)
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}

size_t strlen(const char *s){
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
