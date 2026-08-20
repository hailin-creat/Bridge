/* AVR pgmspace.h shim for the BRIDGE Embench port (qrduino).
 * On ARM Cortex-M, program memory == data memory (unified address space),
 * so PROGMEM is a no-op and the pgm_read_* accessors are plain loads. */
#ifndef EMBENCH_PGMSPACE_STUB_H
#define EMBENCH_PGMSPACE_STUB_H

#include <stdint.h>
#include <string.h>

#define PROGMEM
#define PGM_P const char *

static inline uint8_t pgm_read_byte(const uint8_t *a){ return *a; }
static inline uint16_t pgm_read_word(const uint16_t *a){ return *a; }
static inline uint32_t pgm_read_dword(const uint32_t *a){ return *a; }

#define memcpy_P memcpy
#define strcpy_P strcpy

#endif
