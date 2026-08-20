/* Freestanding stdlib.h stub for the BRIDGE Embench port (definitions in shim.c) */
#ifndef SHIM_STDLIB_H
#define SHIM_STDLIB_H
#include <stddef.h>
#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
int rand(void);
void srand(unsigned int seed);
int atoi(const char *s);
long atol(const char *s);
long strtol(const char *s, char **end, int base);
int abs(int x);
long labs(long x);
void abort(void);
#endif
