# BRIDGE Basic-Block IoT (LLVM + QEMU Cortex-M) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port the BRIDGE instruction-integrity + backward-CFI mechanism to basic-block granularity on a Cortex-M3 bare-metal target (QEMU `lm3s6965evb`), instrumented by an LLVM pass and using Speck64/128 in place of PRESENT, with a 32-bit tag.

**Architecture:** Offline generator (Python, stdlib + llvm-objdump/readelf) computes a per-basic-block ledger (`tag = XORfold_32(Speck(counter+off) ⊕ FNV1a64(content))`) from the linked ELF; an LLVM new-PM module pass inserts `__bb_verify`/`__bb_verify_ret`/`__cfi_call` hooks; a freestanding C runtime (semihosting I/O) loads `parameter.txt`+`Ledger.txt`, recomputes tags from live SRAM `.text`, and runs a shadow return stack. Original two files (`Ledger_cfi.py`, `Ledger_generate.py`) stay untouched; all new work lives under `runtime/`.

**Tech Stack:** clang/LLVM 18.1.3 (`--target=armv7m-none-eabi -mcpu=cortex-m3`, `-fuse-ld=lld`, freestanding `-nostdlib`), cmake+ninja for the pass plugin (host x86-64 `.so` loaded via `clang -fpass-plugin=`), qemu-system-arm 8.2.2, Python 3.12.

**Spec:** `docs/superpowers/specs/2026-08-18-bridge-basic-block-iot-design.md`

## Global Constraints

- LLVM version is **18.1.3** (`llvm-config --version`); the pass plugin MUST be built against the same LLVM (cmake `find_package(LLVM 18.1.3)`). All LLVM tools (`opt`, `llvm-objdump`, `llvm-readelf`, `llvm-objcopy`) are at `/usr/bin`.
- Target triple: `armv7m-none-eabi`, CPU `cortex-m3`. Linker: `lld` via `-fuse-ld=lld`. **No libc/newlib** — freestanding, `-nostdlib -ffreestanding -fno-exceptions -fno-rtti`.
- Cipher: **Speck64/128** (64-bit block, 128-bit key, 27 rounds, α=8 β=3, ARX). The C and Python implementations MUST be byte-identical (cross-checked in Task 1).
- Tag width: **n = 32** (`XORfold_32`). Ledger entry: `{uint32_t off; uint16_t clen; uint32_t tag;}` (12 bytes padded).
- QEMU board: `lm3s6965evb` (Cortex-M3). Memory: vector table at `0x0`; `.text`+data+stack in **SRAM `0x20000000`..`0x20010000`** (so `.text` is writable → enables the code-tamper attack demo).
- Runtime functions live in section `.text.cfi` (`__attribute__((section(".text.cfi")))`) and are **skipped** by the pass (never self-instrumented).
- The instrumented app is built at **`-O2`** (the pass registers via the full-pipeline EP, which fires for `-O1/-O2/-O3`).
- Original files `Ledger_cfi.py`, `Ledger_generate.py` are **read-only** — do not modify.

## File Structure

```
BRIDGE/
  Ledger_cfi.py  Ledger_generate.py        # original, untouched
  runtime/
    pass/      CMakeLists.txt  BridgePass.cpp        # LLVM new-PM plugin (host)
    runtime/   speck.[ch] ledger.[ch] semihost.[ch] fault.[ch]  # Cortex-M C runtime
    app/       main.c  startup.s  link.ld            # sample app + vectors + linker
    gen/       speck_ref.py  gen_ledger.py           # Python Speck ref + ledger generator
    test/      speck_hosttest.c  check_speck.sh      # host Speck cross-check
    build.sh   run.sh  README.md
```

---

### Task 1: Speck64/128 cipher + host cross-check (correctness foundation)

**Files:**
- Create: `runtime/lib/speck.h`, `runtime/lib/speck.c`
- Create: `runtime/gen/speck_ref.py`
- Create: `runtime/test/speck_hosttest.c`, `runtime/test/check_speck.sh`

**Interfaces:**
- Produces (C): `typedef struct { uint32_t rk[27]; } speck_ctx_t; void speck_init(speck_ctx_t *ctx, const uint32_t key[4]); uint64_t speck_encrypt(const speck_ctx_t *ctx, uint64_t plain);`
- Produces (Python): `speck_ks(key4) -> rk27; speck_enc(rk, plain) -> int(64)`

- [ ] **Step 1: git init + create structure**

```bash
cd /home/whl/BRIDGE
git init && git add -A && git commit -m "chore: initial BRIDGE snapshot (original mechanism)"
mkdir -p runtime/pass runtime/lib runtime/app runtime/gen runtime/test
```

- [ ] **Step 2: write `runtime/lib/speck.h`**

```c
#ifndef BRIDGE_SPECK_H
#define BRIDGE_SPECK_H
#include <stdint.h>
/* Speck64/128: 64-bit block, 128-bit key, 27 rounds, alpha=8 beta=3 (ARX). */
typedef struct { uint32_t rk[27]; } speck_ctx_t;
void speck_init(speck_ctx_t *ctx, const uint32_t key[4]);
uint64_t speck_encrypt(const speck_ctx_t *ctx, uint64_t plain);
#endif
```

- [ ] **Step 3: write `runtime/lib/speck.c`** (identical algorithm to the Python ref)

```c
#include "speck.h"
#define ROR32(x, r) (((x) >> (r)) | ((x) << (32 - (r))))
#define ROL32(x, r) (((x) << (r)) | ((x) >> (32 - (r))))

void speck_init(speck_ctx_t *ctx, const uint32_t key[4]) {
    uint32_t k[27];
    uint32_t l[29];                 /* l[0..28]: m-1=3 aux words, then generated */
    k[0] = key[0];
    l[0] = key[1]; l[1] = key[2]; l[2] = key[3];
    for (uint32_t i = 0; i < 26; i++) {
        l[i + 3] = (ROR32(l[i], 8) + k[i]) ^ i;   /* add then XOR round-counter */
        k[i + 1] = l[i + 3];
    }
    for (uint32_t i = 0; i < 27; i++) ctx->rk[i] = k[i];
}

uint64_t speck_encrypt(const speck_ctx_t *ctx, uint64_t plain) {
    uint32_t x = (uint32_t)(plain >> 32);          /* high word */
    uint32_t y = (uint32_t)(plain & 0xFFFFFFFFu);  /* low word */
    for (uint32_t i = 0; i < 27; i++) {
        x = (ROR32(x, 8) + y) ^ ctx->rk[i];
        y = ROL32(y, 3) ^ x;
    }
    return ((uint64_t)x << 32) | (uint64_t)y;
}
```

- [ ] **Step 4: write `runtime/gen/speck_ref.py`** (identical algorithm to the C)

```python
"""Reference Speck64/128 — MUST be byte-identical to runtime/speck.c."""

def _ror(x, r, n=32):
    return ((x >> r) | (x << (n - r))) & ((1 << n) - 1)

def _rol(x, r, n=32):
    return ((x << r) | (x >> (n - r))) & ((1 << n) - 1)

def speck_ks(key):
    """key: list/tuple of 4 uint32 -> 27 round keys."""
    M = 0xFFFFFFFF
    k = [0] * 27
    l = [0] * 29
    k[0] = key[0] & M
    l[0] = key[1] & M; l[1] = key[2] & M; l[2] = key[3] & M
    for i in range(26):
        l[i + 3] = ((_ror(l[i], 8) + k[i]) & M) ^ (i & M)
        k[i + 1] = l[i + 3]
    return k

def speck_enc(rk, plain):
    M = 0xFFFFFFFF
    x = (plain >> 32) & M
    y = plain & M
    for i in range(27):
        x = ((_ror(x, 8) + y) & M) ^ rk[i]
        y = _rol(y, 3) ^ x
        y &= M; x &= M
    return ((x << 32) | y) & 0xFFFFFFFFFFFFFFFF

# Fixed input triples (key4, counter, offset) shared with speck_hosttest.c.
TRIPLES = [
    ([0, 0, 0, 0], 0, 0),
    ([0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f], 0, 0),
    ([0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f], 0x1122334455667788, 0x40),
    ([0xdeadbeef, 0xcafebabe, 0x12345678, 0x9abcdef0], 1, 100),
]

if __name__ == "__main__":
    for key, counter, off in TRIPLES:
        rk = speck_ks(key)
        plain = (counter + off) & 0xFFFFFFFFFFFFFFFF
        print("%08x%08x%08x%08x %016x %016x" % (key[0], key[1], key[2], key[3], counter, speck_enc(rk, plain)))
```

- [ ] **Step 5: write `runtime/test/speck_hosttest.c`** (host build; same TRIPLES)

```c
#include <stdio.h>
#include <stdint.h>
#include "speck.h"

typedef struct { uint32_t k[4]; uint64_t counter; uint32_t off; } triple_t;
static const triple_t TRIPLES[] = {
    {{0,0,0,0}, 0, 0},
    {{0x00010203,0x04050607,0x08090a0b,0x0c0d0e0f}, 0, 0},
    {{0x00010203,0x04050607,0x08090a0b,0x0c0d0e0f}, 0x1122334455667788ULL, 0x40},
    {{0xdeadbeef,0xcafebabe,0x12345678,0x9abcdef0}, 1, 100},
};

int main(void) {
    for (unsigned i = 0; i < sizeof(TRIPLES)/sizeof(TRIPLES[0]); i++) {
        speck_ctx_t ctx;
        speck_init(&ctx, TRIPLES[i].k);
        uint64_t plain = (TRIPLES[i].counter + TRIPLES[i].off) & 0xFFFFFFFFFFFFFFFFULL;
        uint64_t c = speck_encrypt(&ctx, plain);
        printf("%08x%08x%08x%08x %016llx %016llx\n",
               TRIPLES[i].k[0], TRIPLES[i].k[1], TRIPLES[i].k[2], TRIPLES[i].k[3],
               (unsigned long long)TRIPLES[i].counter, (unsigned long long)c);
    }
    return 0;
}
```

- [ ] **Step 6: write `runtime/test/check_speck.sh`** (build host test, run, diff vs Python)

```bash
#!/bin/bash
set -e
cd "$(dirname "$0")/.."
clang -O2 -I runtime/lib runtime/test/speck_hosttest.c runtime/lib/speck.c -o build/speck_hosttest
./build/speck_hosttest > build/speck_c.txt
python3 runtime/gen/speck_ref.py > build/speck_py.txt
if diff -u build/speck_c.txt build/speck_py.txt; then
  echo "SPECK CROSS-CHECK OK"; exit 0
else
  echo "SPECK CROSS-CHECK FAIL"; exit 1
fi
```

- [ ] **Step 7: run the cross-check — must pass**

```bash
cd /home/whl/BRIDGE && mkdir -p build && bash runtime/test/check_speck.sh
```
Expected: `SPECK CROSS-CHECK OK`. (C and Python outputs byte-identical.)

- [ ] **Step 8: commit**

```bash
git add runtime/lib/speck.h runtime/lib/speck.c runtime/gen/speck_ref.py runtime/test/
git commit -m "feat(speck): Speck64/128 cipher + host/Python cross-check"
```

---

### Task 2: Bare-metal harness — semihosting + startup + linker ("hello" on QEMU)

**Files:**
- Create: `runtime/lib/semihost.h`, `runtime/lib/semihost.c`
- Create: `runtime/app/startup.s`, `runtime/app/link.ld`, `runtime/app/hello.c` (throwaway proof)

**Interfaces:**
- Produces (C): `void sh_write0(const char *s); int sh_open(const char *path,int mode); int sh_read(int fd,void *buf,unsigned n); void sh_exit(int code) __attribute__((noreturn));`
- Produces (linker): symbols `__text_start__`, `_estack`, `_sbss`, `_ebss`; sections `.isr_vector` @0x0, `.text`/`.text.cfi`/`.data`/`.bss` @0x20000000.

- [ ] **Step 1: write `runtime/lib/semihost.h`**

```c
#ifndef BRIDGE_SEMIHOST_H
#define BRIDGE_SEMIHOST_H
void sh_write0(const char *s);
int  sh_open(const char *path, int mode);     /* mode: 1="rb" */
int  sh_read(int fd, void *buf, unsigned n);   /* returns #bytes NOT read (0=all) */
void sh_exit(int code) __attribute__((noreturn));
#endif
```

- [ ] **Step 2: write `runtime/lib/semihost.c`** (place in `.text.cfi`)

```c
#include "semihost.h"
#include <stdint.h>

#define SH_OPEN  0x01
#define SH_CLOSE 0x02
#define SH_WRITE0 0x04
#define SH_WRITE 0x05
#define SH_READ  0x06
#define SH_EXIT  0x18
#define ADP_Stopped_ApplicationExit 0x20026

static inline int semihost(int op, const void *arg) {
    register int r0 __asm("r0") = op;
    register const void *r1 __asm("r1") = arg;
    __asm__ volatile ("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}
static unsigned mylen(const char *s){ unsigned n=0; while(s[n]) n++; return n; }

__attribute__((section(".text.cfi"), noinline, used))
void sh_write0(const char *s){ semihost(SH_WRITE0, s); }

__attribute__((section(".text.cfi"), noinline, used))
int sh_open(const char *path, int mode){
    uint32_t a[3] = {(uint32_t)path, (uint32_t)mode, mylen(path)};
    return semihost(SH_OPEN, a);
}
__attribute__((section(".text.cfi"), noinline, used))
int sh_read(int fd, void *buf, unsigned n){
    uint32_t a[3] = {(uint32_t)fd, (uint32_t)buf, n};
    return semihost(SH_READ, a);
}
__attribute__((section(".text.cfi"), noinline, used, noreturn))
void sh_exit(int code){
    uint32_t a[2] = {ADP_Stopped_ApplicationExit, (uint32_t)code};
    semihost(SH_EXIT, a);
    for(;;){}
}
```

- [ ] **Step 3: write `runtime/app/startup.s`** (vector table + Reset_Handler)

```asm
.syntax unified
.cpu cortex-m3
.thumb
.section .isr_vector,"a",%progbits
.global g_pfnVectors
g_pfnVectors:
    .word _estack
    .word Reset_Handler
    .word NMI_Handler
    .word HardFault_Handler
    .word 0, 0, 0, 0, 0, 0, 0, 0     /* MemManage..UsageFault+reserved */
    .word SVC_Handler
    .word 0, 0
    .word PendSV_Handler
    .word SysTick_Handler

.section .text.startup,"ax",%progbits
.thumb_func
.global Reset_Handler
Reset_Handler:
    ldr r0, =_sbss
    ldr r1, =_ebss
    movs r2, #0
1:  cmp r0, r1
    bcs 2f
    stmia r0!, {r2}
    b 1b
2:  bl main
    movs r0, #0
    bl sh_exit
3:  b 3b

.thumb_func
.weak NMI_Handler
NMI_Handler:     b NMI_Handler
.weak HardFault_Handler
HardFault_Handler:b HardFault_Handler
.weak SVC_Handler
SVC_Handler:     b SVC_Handler
.weak PendSV_Handler
PendSV_Handler:  b PendSV_Handler
.weak SysTick_Handler
SysTick_Handler: b SysTick_Handler
```

- [ ] **Step 4: write `runtime/app/link.ld`**

```ld
ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 2K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K
}
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
    .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
    .text : {
        . = ALIGN(4);
        __text_start__ = .;
        *(.text.startup)
        *(.text)
        *(.text*)
        . = ALIGN(4);
        __text_end__ = .;
    } > RAM
    .text.cfi : { *(.text.cfi*) } > RAM
    .rodata : { *(.rodata*) } > RAM
    .data : { . = ALIGN(4); *(.data*) } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
```

- [ ] **Step 5: write throwaway `runtime/app/hello.c`**

```c
#include "../runtime/semihost.h"
int main(void){
    sh_write0("hello from cortex-m\n");
    return 0;
}
```

- [ ] **Step 6: build + run under QEMU — must print the banner and exit**

```bash
cd /home/whl/BRIDGE
clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -nostdlib -fuse-ld=lld -T runtime/app/link.ld \
  runtime/app/startup.s runtime/app/hello.c runtime/lib/semihost.c -o build/hello.elf
qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native \
  -kernel build/hello.elf
```
Expected: prints `hello from cortex-m` then exits (QEMU returns). If it hangs, press Ctrl-A then X to exit, and re-check the vector table / `sh_exit`.

- [ ] **Step 7: commit**

```bash
git add runtime/lib/semihost.* runtime/app/startup.s runtime/app/link.ld runtime/app/hello.c
git commit -m "feat(harness): bare-metal semihosting + startup + linker (hello on QEMU)"
```

---

### Task 3: Ledger runtime — FNV1a, table, verify/cfi hooks, shadow stack, loader, fault

**Files:**
- Create: `runtime/lib/ledger.h`, `runtime/lib/ledger.c`, `runtime/lib/fault.c`

**Interfaces:**
- Consumes: `speck_*`, `sh_*`, linker symbol `__text_start__`.
- Produces: `void bridge_init(void);` (called from `Reset_Handler` before `main`); `void __bb_verify(uint32_t id); void __bb_verify_ret(uint32_t id); void __cfi_call(uint32_t cont_id); void cfi_fault(uint32_t id, uint32_t got, uint32_t exp);`
- Ledger text format (file `Ledger.txt`): entries `tag (off, clen)` joined by `%`; `tag` = 8 hex digits; `off`,`clen` decimal. `parameter.txt`: `Counter: <dec>\nKey: <32 hex>\n`.

- [ ] **Step 1: write `runtime/lib/ledger.h`**

```c
#ifndef BRIDGE_LEDGER_H
#define BRIDGE_LEDGER_H
#include <stdint.h>
#define BRIDGE_TAG_BITS 32
#define BRIDGE_SHADOW_DEPTH 64
struct ledger_entry { uint32_t off; uint16_t clen; uint32_t tag; };
void bridge_init(void);                        /* load parameter.txt + Ledger.txt */
void __bb_verify(uint32_t id);
void __bb_verify_ret(uint32_t id);
void __cfi_call(uint32_t cont_id);
void cfi_fault(uint32_t id, uint32_t got, uint32_t exp);
#endif
```

- [ ] **Step 2: write `runtime/lib/fault.c`**

```c
#include "semihost.h"
#include <stdint.h>
__attribute__((section(".text.cfi"), noinline))
static void put_hex(char *buf, uint32_t v){
    const char *h="0123456789abcdef";
    for(int i=7;i>=0;i--){ buf[i]=h[v&0xf]; v>>=4; }
}
__attribute__((section(".text.cfi"), noinline, noreturn))
void cfi_fault(uint32_t id, uint32_t got, uint32_t exp){
    char msg[96];
    /* "BRIDGE FAULT id=.. got=.. exp=..\n" built by hand */
    char *p=msg;
    const char *s="BRIDGE FAULT id="; while(*s)*p++=*s++;
    { char hxp[9]; put_hex(hxp,id); for(int i=0;i<8;i++)*p++=hxp[i]; }
    *p++=' '; *p++='g'; *p++='o'; *p++='t'; *p++='=';
    { char hxp[9]; put_hex(hxp,got); for(int i=0;i<8;i++)*p++=hxp[i]; }
    *p++=' '; *p++='e'; *p++='x'; *p++='p'; *p++='=';
    { char hxp[9]; put_hex(hxp,exp); for(int i=0;i<8;i++)*p++=hxp[i]; }
    *p++='\n'; *p=0;
    sh_write0(msg);
    sh_exit(1);
}
```

- [ ] **Step 3: write `runtime/lib/ledger.c`**

```c
#include "ledger.h"
#include "semihost.h"
#include "speck.h"
#include <stdint.h>

extern char __text_start__;            /* linker symbol */
static const uint8_t *text_base = (const uint8_t*)&__text_start__;

static speck_ctx_t g_ctx;
static uint64_t g_counter;
static uint32_t g_nblocks;
static struct ledger_entry g_ledger[1024];     /* up to 1024 blocks */
static uint64_t g_shadow[BRIDGE_SHADOW_DEPTH];
static uint32_t g_depth;

static uint64_t fnv1a64(const uint8_t *p, unsigned len){
    uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned i=0;i<len;i++){ h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}
static uint32_t xorfold(uint64_t v, unsigned n){
    uint64_t mask = (n>=64)?~0ULL:((1ULL<<n)-1);
    uint64_t r=0, x=v;
    while (x){ r ^= (x & mask); x >>= n; }
    return (uint32_t)r;
}
static uint64_t prf_of(uint32_t off){
    return speck_encrypt(&g_ctx, (g_counter + off) & 0xFFFFFFFFFFFFFFFFULL);
}

/* ---- tiny parsers (no libc) ---- */
static int parse_dec(const char **pp){
    int v=0; while(**pp>='0'&&**pp<='9'){ v=v*10+(**pp-'0'); (*pp)++; } return v;
}
static uint32_t hexnyb(char c){ return (c<='9')?(c-'0'):( (c|0x20)-'a'+10 ); }
static uint32_t parse_hex32(const char **pp){
    uint32_t v=0; for(int i=0;i<8;i++){ v=(v<<4)|hexnyb(**pp); (*pp)++; } return v;
}

/* verify core: returns prf (also used for CFI). 0 = integrity ok. */
static uint64_t verify_block(uint32_t id){
    if (id >= g_nblocks) cfi_fault(id, 0xDEADu, 0xBEEFu);
    struct ledger_entry e = g_ledger[id];
    const uint8_t *cstart = text_base + e.off + 4;     /* skip the 4-byte verify call */
    uint64_t h = fnv1a64(cstart, e.clen);
    uint64_t prf = prf_of(e.off);
    uint32_t tag = xorfold(prf ^ h, BRIDGE_TAG_BITS);
    if (tag != e.tag) cfi_fault(id, tag, e.tag);
    return prf;
}

__attribute__((section(".text.cfi"), noinline))
void __bb_verify(uint32_t id){ (void)verify_block(id); }

__attribute__((section(".text.cfi"), noinline))
void __bb_verify_ret(uint32_t id){
    uint64_t prf = verify_block(id);                 /* integrity; reuses prf for CFI */
    if (g_depth == 0) cfi_fault(id, 0u, 1u);
    uint64_t expected = g_shadow[--g_depth];
    if (prf != expected) cfi_fault(id, (uint32_t)prf, (uint32_t)expected);
}

__attribute__((section(".text.cfi"), noinline))
void __cfi_call(uint32_t cont_id){
    if (cont_id >= g_nblocks) cfi_fault(cont_id, 0xDEADu, 0xBEEFu);
    if (g_depth >= BRIDGE_SHADOW_DEPTH) cfi_fault(cont_id, 0u, 2u);
    g_shadow[g_depth++] = prf_of(g_ledger[cont_id].off);
}

/* ---- loader ---- */
static void load_parameter(void){
    int fd = sh_open("parameter.txt", 1);
    if (fd < 0){ sh_write0("ERR parameter.txt\n"); sh_exit(2); }
    char buf[128]; sh_read(fd, buf, sizeof(buf)-1); buf[sizeof(buf)-1]=0;
    const char *p = buf;
    while(*p && !(*p>='0'&&*p<='9')) p++;        /* skip to first digit after "Counter:" */
    g_counter = 0;
    while(*p>='0'&&*p<='9'){ g_counter = g_counter*10 + (*p-'0'); p++; }
    while(*p && *p!='K') p++;                     /* skip to "Key:" */
    while(*p && !((*p>='a'&&*p<='f')||(*p>='A'&&*p<='F')||(*p>='0'&&*p<='9'))) p++;
    uint32_t k[4];
    for (int i=0;i<4;i++){ /* 8 hex chars per word, big-endian byte string -> LE word */
        uint32_t b0=parse_hex32(&p), b1=parse_hex32(&p);
        /* key string is 32 hex chars = 16 bytes; pack bytes as LE words:
           word0 = bytes0..3, word1=bytes4..7, ...; each "byte" is 2 hex chars */
    }
    /* Simpler: read 16 bytes (32 hex) into k[] as 4 LE words, 4 bytes each: */
    { const char *q = buf; while(*q && *q!='K') q++; while(q && !((*q>='a'&&*q<='f')||(*q>='A'&&*q<='F')||(*q>='0'&&*q<='9'))) q++;
      uint8_t bytes[16]; for(int i=0;i<16;i++) bytes[i]=(uint8_t)((hexnyb(q[2*i])<<4)|hexnyb(q[2*i+1]));
      for(int i=0;i<4;i++) k[i] = (uint32_t)bytes[4*i] | ((uint32_t)bytes[4*i+1]<<8) | ((uint32_t)bytes[4*i+2]<<16) | ((uint32_t)bytes[4*i+3]<<24);
    }
    speck_init(&g_ctx, k);
}
static void load_ledger(void){
    int fd = sh_open("Ledger.txt", 1);
    if (fd < 0){ sh_write0("ERR Ledger.txt\n"); sh_exit(3); }
    static char buf[8192];
    unsigned n = sizeof(buf)-1 - sh_read(fd, buf, sizeof(buf)-1); (void)n;
    buf[sizeof(buf)-1]=0;
    const char *p = buf; g_nblocks=0;
    while (*p){
        /* tag (off, clen)  separated by % */
        uint32_t tag = parse_hex32(&p);
        while(*p==' '||*p=='\t') p++;
        if (*p=='(') p++;
        uint32_t off = (uint32_t)parse_dec(&p);
        if (*p==',') p++;
        while(*p==' ') p++;
        uint32_t clen = (uint32_t)parse_dec(&p);
        while(*p==')'||*p=='%'||*p==' '||*p=='\n'||*p=='\r') p++;
        if (g_nblocks < 1024){
            g_ledger[g_nblocks].off = off;
            g_ledger[g_nblocks].clen = (uint16_t)clen;
            g_ledger[g_nblocks].tag = tag;
            g_nblocks++;
        }
    }
}
__attribute__((section(".text.cfi"), noinline))
void bridge_init(void){
    g_depth = 0;
    load_parameter();
    load_ledger();
    sh_write0("BRIDGE ledger loaded\n");
}
```

> Note: `load_parameter` is written twice above for clarity — in the real file keep only the working `bytes[]` version (the `b0/b1` lines are illustrative). Final `load_parameter` reads the 16 key bytes from the hex string after `Key:` and packs them into 4 LE words.

- [ ] **Step 4: sanity-build the runtime objects (no link yet) — must compile**

```bash
cd /home/whl/BRIDGE
clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -c runtime/lib/semihost.c runtime/lib/speck.c runtime/lib/ledger.c runtime/lib/fault.c \
  -o /dev/null 2>&1 || true   # adjust: compile each to .o
clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -c runtime/lib/semihost.c -o build/semihost.o
clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -c runtime/lib/speck.c -o build/speck.o
clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -c runtime/lib/ledger.c -o build/ledger.o
clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -c runtime/lib/fault.c -o build/fault.o
```
Expected: 4 `.o` files produced, no errors.

- [ ] **Step 5: commit**

```bash
git add runtime/lib/ledger.* runtime/lib/fault.c
git commit -m "feat(runtime): ledger verify/cfi hooks, shadow stack, loader, fault"
```

---

### Task 4: LLVM new-PM instrumentation pass

**Files:**
- Create: `runtime/pass/CMakeLists.txt`, `runtime/pass/BridgePass.cpp`

**Interfaces:**
- Consumes (from runtime): `void __bb_verify(uint32_t); void __bb_verify_ret(uint32_t); void __cfi_call(uint32_t);`
- Produces: `build/pass/BridgePass.so` — loaded via `clang -fpass-plugin=build/pass/BridgePass.so`.
- Contract: in each non-skipped function, at each basic-block entry insert `__bb_verify(id)`; around each (non-tail, non-intrinsic, returning) `call`, insert `__cfi_call(cont_id)` before and `__bb_verify_ret(cont_id)` after. `id`/`cont_id` are dense, module-globally unique, assigned in function-then-block order.

- [ ] **Step 1: write `runtime/pass/CMakeLists.txt`**

```cmake
cmake_minimum_required(VERSION 3.20)
project(BridgePass LANGUAGES CXX)
find_package(LLVM 18.1.3 REQUIRED CONFIG)
message(STATUS "Using LLVM ${LLVM_PACKAGE_VERSION}")
add_library(BridgePass MODULE BridgePass.cpp)
target_compile_features(BridgePass PRIVATE cxx_std_17)
target_include_directories(BridgePass PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(BridgePass PRIVATE ${LLVM_DEFINITIONS})
# hide ABI symbols; plugins export llvmGetPassPluginInfo only
target_link_options(BridgePass PRIVATE "-Wl,--undefined=llvmGetPassPluginInfo")
```

- [ ] **Step 2: write `runtime/pass/BridgePass.cpp`**

```cpp
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/IntrinsicInst.h"
using namespace llvm;

namespace {
static bool shouldSkip(Function &F) {
  if (F.isDeclaration()) return true;
  StringRef n = F.getName();
  if (n.startswith("__bb_verify") || n.startswith("__cfi_") ||
      n == "cfi_fault" || n.startswith("speck_") || n.startswith("sh_") ||
      n == "bridge_init")
    return true;
  if (F.getSection().startswith(".text.cfi")) return true;
  return false;
}

struct BridgePass : PassInfoMixin<BridgePass> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    LLVMContext &ctx = M.getContext();
    Type *I32 = Type::getInt32Ty(ctx);
    Type *Void = Type::getVoidTy(ctx);
    FunctionCallee bbv  = M.getOrInsertFunction("__bb_verify",
                          FunctionType::get(Void, {I32}, false));
    FunctionCallee bbvr = M.getOrInsertFunction("__bb_verify_ret",
                          FunctionType::get(Void, {I32}, false));
    FunctionCallee cfic = M.getOrInsertFunction("__cfi_call",
                          FunctionType::get(Void, {I32}, false));

    uint32_t nextId = 0;
    bool changed = false;
    for (Function &F : M) {
      if (shouldSkip(F)) continue;
      for (BasicBlock &B : F) {
        /* (a) block-entry integrity verify */
        uint32_t id = nextId++;
        IRBuilder<> entry(&*B.getFirstInsertionPt());
        entry.CreateCall(bbv, {ConstantInt::get(I32, id)});
        changed = true;

        /* (b) gather calls, then instrument around them */
        SmallVector<CallBase*, 8> calls;
        for (Instruction &I : B)
          if (auto *CB = dyn_cast<CallBase>(&I))
            if (!isa<IntrinsicInst>(&I) && !CB->doesNotReturn())
              calls.push_back(CB);

        for (CallBase *CB : calls) {
          uint32_t cont = nextId++;
          IRBuilder<> before(CB);
          before.CreateCall(cfic, {ConstantInt::get(I32, cont)});
          Instruction *afterPt = CB->getNextNode();
          IRBuilder<> after(afterPt);
          after.CreateCall(bbvr, {ConstantInt::get(I32, cont)});
          changed = true;
        }
      }
    }
    return changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }
  static bool isRequired() { return true; }
};
} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "BridgePass", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerFullPipelineOptimizationLevelEPCallback(
              [](ModulePassManager &MPM, OptimizationLevel) {
                MPM.addPass(BridgePass());
              });
          }};
}
```

- [ ] **Step 3: build the plugin — must produce `BridgePass.so`**

```bash
cd /home/whl/BRIDGE
cmake -S runtime/pass -B build/pass -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/pass
```
Expected: `build/pass/BridgePass.so` exists, no errors.

- [ ] **Step 4: smoke-test the pass on a tiny program**

Write `runtime/test/tiny.c`:
```c
int square(int x){ return x*x; }
int main(void){ return square(3); }
```
```bash
clang -O2 --target=armv7m-none-eabi -mcpu=cortex-m3 -fpass-plugin=build/pass/BridgePass.so \
  -ffreestanding -nostdlib -c runtime/test/tiny.c -o build/tiny.o
llvm-objdump -d build/tiny.o | grep -E 'bl .*(__bb_verify|__cfi_call|__bb_verify_ret)'
```
Expected: at least one `bl __bb_verify` and (because `main` calls `square`) one `bl __cfi_call` and one `bl __bb_verify_ret`. If empty, the EP did not fire — fall back to `registerOptimizerLastEPCallback` (see Step 5 note) and rebuild.

- [ ] **Step 5 note (fallback):** if `registerFullPipelineOptimizationLevelEPCallback` is unavailable or does not fire at `-O2`, replace the callback body with:
```cpp
PB.registerOptimizerLastEPCallback(
  [](FunctionPassManager &FPM, OptimizationLevel) {
    /* wrap module-level logic into a FunctionPass; ensure global ids via a
       thread_local/module counter is NOT safe — instead, in fallback mode
       compile the app with -O1 and use registerPipelineStartEPCallback(MPM)
       which definitely exists. */
  });
```
Preferred fallback (use only if Step 4 produced no output):
```cpp
PB.registerPipelineStartEPCallback(
  [](ModulePassManager &MPM, OptimizationLevel) { MPM.addPass(BridgePass()); });
```
and rebuild, then rebuild `tiny.o` and re-grep. (Start-of-pipeline runs before opts; loop unrolling is off at the app's default settings or can be disabled with `-fno-unroll-loops` if duplication is observed.)

- [ ] **Step 6: commit**

```bash
git add runtime/pass/ runtime/test/tiny.c
git commit -m "feat(pass): LLVM new-PM BridgePass (block-entry + after-call CFI hooks)"
```

---

### Task 5: Block-granular ledger generator

**Files:**
- Create: `runtime/gen/gen_ledger.py`

**Interfaces:**
- Consumes: `speck_ref.speck_ks/speck_enc`; `llvm-objdump -d`, `llvm-readelf -S`; the linked ELF with `__bb_verify`/`__bb_verify_ret` calls.
- Produces: `Ledger.txt` (entries `tag (off, clen)` joined by `%`) and `parameter.txt` (`Counter:` + 32-hex `Key:`) next to the ELF.

- [ ] **Step 1: write `runtime/gen/gen_ledger.py`**

```python
#!/usr/bin/env python3
"""Block-granular BRIDGE ledger generator (port of Ledger_generate.py).

For each __bb_verify[_ret] call site in .text:
  off  = call_addr - text_base
  clen = next_call_addr - call_addr - 4   (content = bytes after the 4-byte verify call)
  tag  = XORfold_32( Speck(counter+off) ^ FNV1a64(content_bytes) )
"""
import sys, re, subprocess, random, argparse
from speck_ref import speck_ks, speck_enc

MASK64 = (1<<64)-1
MASK32 = 0xFFFFFFFF

def fnv1a64(b):
    h = 0xcbf29ce484222325
    for x in b:
        h ^= x; h = (h * 0x100000001b3) & MASK64
    return h

def xorfold(v, n):
    mask = (1<<n)-1 if n<64 else MASK64
    r=0; x=v
    while x:
        r ^= (x & mask); x >>= n
    return r

def readelf_sections(path):
    out = subprocess.run(["llvm-readelf","-S",path],capture_output=True,text=True).stdout
    for line in out.splitlines():
        if ".text" in line and "PROGBITS" in line:
            parts = line.split()
            # find hex addr/size among tokens
            addr=int(parts[3],16); size=int(parts[5],16); off=int(parts[4],16)
            return addr,size,off
    raise RuntimeError(".text not found")

def disasm(path):
    return subprocess.run(["llvm-objdump","-d",path],capture_output=True,text=True).stdout

MOV_RE = re.compile(r'mov[wts]?\s+r0,\s+#(\d+)', re.I)
CALL_RE = re.compile(r'bl\s+[0-9a-f]+\s+<__bb_verify(?:_ret)?>')
ADDR_RE = re.compile(r'^\s*([0-9a-f]+):')

def find_blocks(dis, text_base, text_end):
    """Return list of (call_addr, id) for each __bb_verify[_ret] call in .text."""
    blocks=[]
    last_id=None
    for line in dis.splitlines():
        m=ADDR_RE.match(line)
        if not m: continue
        addr=int(m.group(1),16)
        if not (text_base<=addr<text_end): continue
        mc=CALL_RE.search(line)
        if mc:
            if last_id is None:
                raise RuntimeError("verify call without preceding mov r0,#id @ %x"%addr)
            blocks.append((addr, last_id)); last_id=None; continue
        mv=MOV_RE.search(line)
        if mv:
            last_id=int(mv.group(1))
    return blocks

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("exe"); ap.add_argument("--bit",type=int,default=32)
    a=ap.parse_args()
    n=a.bit
    text_base,text_size,text_off=readelf_sections(a.exe)
    text_end=text_base+text_size
    with open(a.exe,"rb") as f: blob=f.read()
    def content(call_addr, clen):
        start=text_off+(call_addr-text_base)+4
        return blob[start:start+clen]
    blocks=find_blocks(disasm(a.exe), text_base, text_end)
    ids=[i for _,i in blocks]
    assert ids==list(range(len(ids))), "ids not dense 0..N-1: %s"%ids[:20]
    counter=random.getrandbits(64)
    key=[random.getrandbits(32) for _ in range(4)]
    rk=speck_ks(key)
    entries=[]
    for k,(call_addr,i) in enumerate(blocks):
        nxt=blocks[k+1][0] if k+1<len(blocks) else text_end
        clen=nxt-call_addr-4
        off=call_addr-text_base
        c=content(call_addr, clen)
        prf=speck_enc(rk, (counter+off)&MASK64)
        tag=xorfold(prf ^ fnv1a64(c), n)
        hexw=(n+3)//4
        entries.append("%0*x (%d, %d)"%(hexw,tag,off,clen))
    with open("Ledger.txt","w") as f: f.write("%".join(entries))
    with open("parameter.txt","w") as f:
        f.write("Counter: %d\n"%counter)
        f.write("Key: %s\n"%"".join("%02x"%((key[w]>>(8*b))&0xff) for w in range(4) for b in range(4)))
    print("ledger: %d blocks, text_base=0x%x, %d-bit tags"%(len(blocks),text_base,n))

if __name__=="__main__": main()
```

- [ ] **Step 2: smoke-test on the Task-4 `tiny.o` (or a linked tiny ELF)**

Build a tiny linked ELF with the pass + a stub runtime (empty `__bb_verify` etc. returning immediately) so the linker resolves symbols:
```c
/* runtime/test/stubs.c */
void __bb_verify(unsigned i){}
void __bb_verify_ret(unsigned i){}
void __cfi_call(unsigned i){}
```
```bash
cd /home/whl/BRIDGE
clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -nostdlib -fuse-ld=lld -T runtime/app/link.ld \
  -fpass-plugin=build/pass/BridgePass.so \
  runtime/app/startup.s runtime/test/tiny.c runtime/test/stubs.c -o build/tiny.elf
python3 runtime/gen/gen_ledger.py build/tiny.elf --bit 32
head -c 120 Ledger.txt; echo; cat parameter.txt
```
Expected: `ledger: N blocks ...` with N≥2; `Ledger.txt` and `parameter.txt` written.

- [ ] **Step 3: cross-check one tag by hand**

Recompute the first block's tag in Python independently and compare to `Ledger.txt`'s first entry — a one-off `python3 -c` using `speck_ref` + the same `content` bytes. If they match, the generator is internally consistent.

- [ ] **Step 4: commit**

```bash
git add runtime/gen/gen_ledger.py runtime/test/stubs.c
git commit -m "feat(gen): block-granular ledger generator (Speck + FNV1a)"
```

---

### Task 6: Sample IoT app + end-to-end clean run

**Files:**
- Create: `runtime/app/main.c`
- Create: `runtime/scripts/build.sh`

**Interfaces:**
- Consumes: pass plugin, runtime objects, generator, linker/startup.
- Produces: `build/app.elf` + `Ledger.txt` + `parameter.txt`; clean run prints `OK off=X tag=…` per block and `CFI RET ok` per return, exits 0.

- [ ] **Step 1: write `runtime/app/main.c`**

```c
#include "../runtime/semihost.h"
/* A small IoT-style program: sensor-index -> temperature, with branches + a call.
   Compiled WITH the BridgePass so its blocks are instrumented. */

static const int temps[4] = { 22, 23, 21, 24 };   /* pretend sensor table */

static int temp_lookup(int idx){                  /* has branches => several blocks */
    if (idx < 0) return -1;
    if (idx >= 4) return -2;
    return temps[idx];
}

int main(void){
    sh_write0("BRIDGE demo start\n");
    int sum = 0;
    for (int i = 0; i < 4; i++){                   /* loop => repeated blocks */
        int t = temp_lookup(i);                   /* call => CFI push/pop */
        sum += t;
        sh_write0(".");                            /* progress (calls sh_write0, returns normally) */
    }
    sh_write0("\n");
    /* simple report */
    if (sum > 0) sh_write0("ok\n"); else sh_write0("bad\n");
    return 0;
}
```

- [ ] **Step 2: write `runtime/scripts/build.sh`**

```bash
#!/bin/bash
set -e
cd "$(dirname "$0")/.."
mkdir -p build build/pass
# 1. pass plugin (host)
cmake -S runtime/pass -B build/pass -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build/pass >/dev/null
# 2. runtime objects (Cortex-M)
RT_CFLAGS="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti"
for f in semihost speck ledger fault; do
  clang $RT_CFLAGS -c runtime/lib/$f.c -o build/$f.o
done
# 3. app + link, WITH the pass
clang $RT_CFLAGS -nostdlib -fuse-ld=lld -T runtime/app/link.ld \
  -fpass-plugin=build/pass/BridgePass.so \
  runtime/app/startup.s runtime/app/main.c build/semihost.o build/speck.o build/ledger.o build/fault.o \
  -o build/app.elf
# 4. ledger + parameter
python3 runtime/gen/gen_ledger.py build/app.elf --bit 32
echo "built build/app.elf + Ledger.txt + parameter.txt"
```

- [ ] **Step 3: build everything**

```bash
cd /home/whl/BRIDGE && bash runtime/scripts/build.sh
```
Expected: `built build/app.elf + Ledger.txt + parameter.txt`, no errors.

- [ ] **Step 4: run clean under QEMU — must verify through and exit 0**

```bash
cd /home/whl/BRIDGE
qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native \
  -kernel build/app.elf; echo "qemu exit: $?"
```
Expected output includes `BRIDGE ledger loaded`, `BRIDGE demo start`, dots, `ok`, and qemu exits with code 0 (no `BRIDGE FAULT`).

- [ ] **Step 5: commit**

```bash
git add runtime/app/main.c runtime/scripts/build.sh
git commit -m "feat(app): sample IoT app + end-to-end clean run under QEMU"
```

---

### Task 7: Code-tamper attack demo + run scripts

**Files:**
- Modify: `runtime/app/main.c` (add `#ifdef ATTACK` tamper snippet)
- Create: `runtime/scripts/run.sh`

**Interfaces:**
- Produces: `bash runtime/scripts/run.sh clean` (exits 0) and `bash runtime/scripts/run.sh attack` (prints `BRIDGE FAULT`, exits 1).

- [ ] **Step 1: add the tamper variant to `runtime/app/main.c`**

Insert before the `return 0;` of `main`:
```c
#ifdef ATTACK
    {
        extern char __text_start__;
        /* Flip one byte inside the temp_lookup body (in SRAM .text) to simulate
           runtime code tampering / fault injection. The next __bb_verify on the
           touched block recomputes a mismatched hash -> cfi_fault. */
        volatile char *p = (volatile char*)&__text_start__;
        p[2] ^= 0xFF;                 /* corrupt an early byte of .text */
    }
#endif
```
(The exact offset is coarsened here; the point is any flip in an instrumented block triggers a tag mismatch. If the flipped byte lands in startup/headers before the first `__bb_verify`, nudge the offset in Step 3 until a `BRIDGE FAULT` is observed.)

- [ ] **Step 2: write `runtime/scripts/run.sh`**

```bash
#!/bin/bash
# usage: bash runtime/scripts/run.sh [clean|attack]
set -e
cd "$(dirname "$0")/.."
MODE="${1:-clean}"
RT_CFLAGS="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti"
if [ "$MODE" = "attack" ]; then RT_CFLAGS="$RT_CFLAGS -DATTACK"; fi
for f in semihost speck ledger fault; do clang $RT_CFLAGS -c runtime/lib/$f.c -o build/$f.o; done
clang $RT_CFLAGS -nostdlib -fuse-ld=lld -T runtime/app/link.ld \
  -fpass-plugin=build/pass/BridgePass.so \
  runtime/app/startup.s runtime/app/main.c build/*.o -o build/app.elf
python3 runtime/gen/gen_ledger.py build/app.elf --bit 32
echo "=== running $MODE ==="
qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native \
  -kernel build/app.elf; echo "qemu exit: $?"
```

- [ ] **Step 3: verify both runs**

```bash
cd /home/whl/BRIDGE
bash runtime/scripts/run.sh clean    # expect: OK/ok, exit 0
bash runtime/scripts/run.sh attack   # expect: BRIDGE FAULT id=.., exit 1
```
If the attack run does NOT fault, increase the corrupted offset (e.g. `p[4]`, `p[8]`, …) until it hits an instrumented block; commit the working offset.

- [ ] **Step 4: commit**

```bash
git add runtime/app/main.c runtime/scripts/run.sh
git commit -m "feat(demo): code-tamper attack variant + run scripts (clean=exit0, tamper=FAULT)"
```

---

### Task 8: README + final verification

**Files:**
- Create: `runtime/README.md`

- [ ] **Step 1: write `runtime/README.md`** documenting: design summary (link to spec), apt deps, `bash runtime/scripts/build.sh`, `bash runtime/scripts/run.sh clean|attack`, expected outputs, file map, threat model pointer.

- [ ] **Step 2: full clean rebuild + both runs from scratch**

```bash
cd /home/whl/BRIDGE
rm -rf build
bash runtime/test/check_speck.sh       # Speck cross-check OK
bash runtime/scripts/build.sh                  # builds app.elf + ledger
bash runtime/scripts/run.sh clean              # exit 0
bash runtime/scripts/run.sh attack            # BRIDGE FAULT, exit 1
```
Expected: all four succeed with the documented outputs.

- [ ] **Step 3: commit + final**

```bash
git add runtime/README.md
git commit -m "docs: iot README + verified end-to-end"
git log --oneline
```

---

## Self-Review (completed by plan author)

**Spec coverage:** Speck+tag (§3/§8.1) → T1; semihost/startup/link (§8.3/§8.5) → T2; ledger/verify/cfi/loader/fault (§8.2/§8.4) → T3; LLVM pass (§7) → T4; generator (§9) → T5; sample app + pipeline (§10/§11) → T6; attack demo (§10.2) → T7; docs/verify (§11/§12) → T8. All spec sections mapped.

**Known risks tracked as steps:** (1) Speck algorithm is C↔Python-verified (T1) but not KAT-verified against the official Speck vector (web unavailable during planning) — functionally sufficient since only C==Python matters; (2) `registerFullPipelineOptimizationLevelEPCallback` EP fallback in T4 Step 5; (3) semihosting `SYS_EXIT` exit-code propagation — verified empirically in T2/T6; (4) `mov r0,#id` immediate parse in the generator — T5 Step 3 hand-checks one entry; (5) tamper offset may need tuning — T7 Step 3.

**Type consistency:** runtime signatures (`__bb_verify(uint32_t)`, `__bb_verify_ret(uint32_t)`, `__cfi_call(uint32_t)`, `bridge_init`, `cfi_fault`) match across ledger.h (T3), BridgePass.cpp (T4), stubs.c (T5), and the generator's symbol expectations (T5). `speck_ctx_t`/`speck_init`/`speck_encrypt` match between speck.h (T1) and ledger.c (T3). Ledger text format `tag (off, clen)` + `parameter.txt` `Counter:`/`Key:` match between ledger.c loader (T3) and gen_ledger.py writer (T5).
