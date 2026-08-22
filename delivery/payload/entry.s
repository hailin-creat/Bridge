/* Entry stub for BRIDGE delivery payload P — located at 0x20000000 (.text.entry linked first).
 * After firmware acceptance, `bx 0x20000001` jumps in: set stack, clear bss, bridge_init, main.
 * main ends the entire QEMU run via semihost sh_exit. */
.syntax unified
.cpu cortex-m3
.thumb
.section .text.entry,"ax",%progbits
.thumb_func
.global app_entry
app_entry:
    ldr r0, =_estack
    msr msp, r0
    ldr r0, =_sbss
    ldr r1, =_ebss
    movs r2, #0
1:  cmp r0, r1
    bcs 2f
    stmia r0!, {r2}
    b 1b
2:  bl bridge_init
    bl main
3:  b 3b
