/* Minimal AEABI runtime helpers for bare-metal (no compiler-rt for armv7m on
 * this host).  Needed by Embench benches that use 64-bit multiply/divide
 * (mont64, depthconv, ud, xgboost, ...) and by LLVM's __aeabi_mem* lowering
 * of aggregate copies.
 *
 *   __aeabi_lmul    : u32 x u32 -> u64 (r1:r0 * r3:r2 -> r1:r0)
 *   __aeabi_uldivmod: u64 / u64 -> q r1:r0, rem r3:r2 (bit-by-bit, no div0 check)
 *   __aeabi_ldivmod : s64 / s64 -> q r1:r0, rem r3:r2
 *   __aeabi_memcpy/memmove/memset/memclr (+4/8) -> tail-branch to the C shims
 */
.syntax unified
.cpu cortex-m3
.thumb
.section .text,"ax",%progbits

.global __aeabi_lmul
.type __aeabi_lmul,%function
.thumb_func
__aeabi_lmul:
    push {r4, r5, lr}
    umull r4, r5, r0, r2      @ a.lo * b.lo
    mla r5, r0, r3, r5        @ + a.lo * b.hi
    mla r5, r1, r2, r5        @ + a.hi * b.lo
    mov r0, r4
    mov r1, r5
    pop {r4, r5, pc}
.size __aeabi_lmul, .-__aeabi_lmul

.global __aeabi_uldivmod
.type __aeabi_uldivmod,%function
.thumb_func
__aeabi_uldivmod:
    push {r4, r5, r6, r7, lr}
    orrs r7, r2, r3
    bne 1f
    @ divisor 0 (UB): q = 0, rem = n
    movs r0, #0
    movs r1, #0
    pop {r4, r5, r6, r7, pc}
1:
    movs r4, #0              @ q.hi
    movs r5, #0              @ q.lo
    movs r6, #0              @ rem.hi
    movs r7, #0              @ rem.lo
    movs r12, #64
2:
    lsls r0, r0, #1          @ n <<= 1 (C = old bit63 of n)
    adcs r1, r1, r1
    adcs r7, r7, r7          @ rem = rem << 1 | carry
    adcs r6, r6, r6
    lsls r5, r5, #1          @ q <<= 1
    adcs r4, r4, r4
    cmp r6, r3               @ rem >= d ?
    bhi 3f
    blo 4f
    cmp r7, r2
    blo 4f
3:
    subs r7, r7, r2
    sbcs r6, r6, r3
    adds r5, r5, #1
4:
    subs r12, r12, #1
    bne 2b
    mov r0, r5
    mov r1, r4
    mov r2, r7
    mov r3, r6
    pop {r4, r5, r6, r7, pc}
.size __aeabi_uldivmod, .-__aeabi_uldivmod

.global __aeabi_ldivmod
.type __aeabi_ldivmod,%function
.thumb_func
__aeabi_ldivmod:
    push {r4, r5, lr}
    asrs r5, r1, #31         @ r5 = sign(n)
    asrs r4, r3, #31         @ r4 = sign(d)
    eors r4, r4, r5          @ r4 = sign(q)
    cmp r5, #0
    beq 1f
    rsbs r0, r0, #0
    movs r12, #0
    sbcs r1, r12, r1         @ n = -n (rsc is ARM-only; use 0-r1-borrow)
1:
    cmp r3, #0
    bge 2f
    rsbs r2, r2, #0
    movs r12, #0
    sbcs r3, r12, r3         @ d = -d
2:
    bl __aeabi_uldivmod
    cmp r4, #0
    bge 3f
    rsbs r0, r0, #0
    movs r12, #0
    sbcs r1, r12, r1         @ q = -q
3:
    cmp r5, #0
    beq 4f
    rsbs r2, r2, #0
    movs r12, #0
    sbcs r3, r12, r3         @ rem = -rem
4:
    pop {r4, r5, pc}
.size __aeabi_ldivmod, .-__aeabi_ldivmod

@ memcpy-family aliases (n is byte count; 4/8 variants just require alignment)
.global __aeabi_memcpy
.thumb_func
__aeabi_memcpy: b.w memcpy
.global __aeabi_memcpy4
.thumb_func
__aeabi_memcpy4: b.w memcpy
.global __aeabi_memcpy8
.thumb_func
__aeabi_memcpy8: b.w memcpy

.global __aeabi_memmove
.thumb_func
__aeabi_memmove: b.w memmove
.global __aeabi_memmove4
.thumb_func
__aeabi_memmove4: b.w memmove
.global __aeabi_memmove8
.thumb_func
__aeabi_memmove8: b.w memmove

.global __aeabi_memset
.thumb_func
__aeabi_memset: b.w memset
.global __aeabi_memset4
.thumb_func
__aeabi_memset4: b.w memset
.global __aeabi_memset8
.thumb_func
__aeabi_memset8: b.w memset

.global __aeabi_memclr
.thumb_func
__aeabi_memclr: mov r2, r1
    movs r1, #0
    b.w memset
.global __aeabi_memclr4
.thumb_func
__aeabi_memclr4: mov r2, r1
    movs r1, #0
    b.w memset
.global __aeabi_memclr8
.thumb_func
__aeabi_memclr8: mov r2, r1
    movs r1, #0
    b.w memset

.ltorg
