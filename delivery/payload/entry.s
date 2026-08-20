/* BRIDGE 交付负载 P 的入口 stub —— 位于 0x20000000（.text.entry 最先链接）。
 * 固件验收后 `bx 0x20000001` 跳入：置栈、清 bss、bridge_init、main。
 * main 经 semihost sh_exit 结束整个 QEMU 运行。 */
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
