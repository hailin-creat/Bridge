/* Freestanding assert.h stub for the BRIDGE Embench port. */
#ifndef SHIM_ASSERT_H
#define SHIM_ASSERT_H
#undef assert
#ifdef NDEBUG
#define assert(x) ((void)0)
#else
#define assert(x) ((x) ? (void)0 : __assert_fail())
#endif
void __assert_fail(void);
#endif
