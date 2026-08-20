/*
 * __shadow_restore_i32 / __shadow_restore_void -- naked musttail targets.
 *
 * Reached via `b` (musttail tail-jump) AFTER the caller's epilogue has restored
 * callee-saved regs + deallocated the stack. r0 = the function's return value
 * (must preserve). lr = the (possibly overflow-corrupted) saved-LR -- IGNORED.
 *
 * Pop shadow[slot] = (addr, mac); recompute MAC(key, addr||slot); if it matches,
 * `bx addr|1` to the SHADOW-saved address (bypassing the corrupted saved-LR ->
 * ROP neutralized). Else fault (forged shadow). r12 (ip, scratch) carries the
 * address across hsiphash_block (reloaded after, since hsiphash may clobber ip).
 */
.syntax unified
.cpu cortex-m3
.thumb
.section .cfi,"ax",%progbits
.align 2

.global __shadow_restore_i32
.type __shadow_restore_i32,%function
.thumb_func
__shadow_restore_i32:
    push {r0, r4, r5, r6, r7, lr}      /* save return value + callee-saved + lr */
    ldr r7, =g_depth
    ldr r6, [r7]
    subs r6, #1                        /* r6 = slot (depth-1) */
    str r6, [r7]                       /* g_depth = slot */
    ldr r7, =g_shadow
    lsls r5, r6, #3                    /* r5 = 8*slot */
    add r7, r5                         /* r7 = &g_shadow[slot] */
    ldr r5, [r7, #4]                   /* r5 = shadow mac */
    ldr r0, [r7]                       /* r0 = shadow addr (off for MAC) */
    push {r6}                          /* slot on stack = depth input */
    mov r1, sp                         /* &slot */
    movs r2, #4                        /* clen */
    ldr r3, =g_key
    bl hsiphash_block                  /* r0 = MAC(key, addr||slot) */
    add sp, #4                         /* discard slot */
    ldr r12, [r7]                      /* r12 = shadow addr (r7 preserved by hsiphash) */
    cmp r0, r5
    bne 1f
    pop {r0, r4, r5, r6, r7, lr}       /* restore return value + callee-saved (r12 kept) */
    orr r12, r12, #1                   /* Thumb bit for bx */
    bx r12                             /* return to the shadow-saved address */
1:
    mov r2, r5                         /* exp = stored shadow mac */
    mov r1, r0                         /* got = recomputed mac */
    mov r0, r12                        /* id = shadow return addr */
    bl cfi_fault                       /* noreturn (frame not fully popped, fine) */
    b .
.size __shadow_restore_i32, .-__shadow_restore_i32

.global __shadow_restore_void
.type __shadow_restore_void,%function
.thumb_func
__shadow_restore_void:
    push {r4, r5, r6, r7, lr}          /* no return value to save */
    ldr r7, =g_depth
    ldr r6, [r7]
    subs r6, #1
    str r6, [r7]
    ldr r7, =g_shadow
    lsls r5, r6, #3
    add r7, r5
    ldr r5, [r7, #4]
    ldr r0, [r7]
    push {r6}
    mov r1, sp
    movs r2, #4
    ldr r3, =g_key
    bl hsiphash_block
    add sp, #4
    ldr r12, [r7]
    cmp r0, r5
    bne 1f
    pop {r4, r5, r6, r7, lr}
    orr r12, r12, #1
    bx r12
1:
    mov r2, r5                         /* exp = stored shadow mac */
    mov r1, r0                         /* got = recomputed mac */
    mov r0, r12                        /* id = shadow return addr */
    bl cfi_fault
    b .
.size __shadow_restore_void, .-__shadow_restore_void

.ltorg
