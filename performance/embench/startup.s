/* BRIDGE Embench startup: copy of runtime/app/startup.s.  The shim's main()
 * prints RES/VERIFY and exits via semihost SYS_EXIT (which ends the QEMU
 * run -- the wall-clock harness times launch-to-exit).  The hang below is
 * only a safety net; main() never returns (sh_exit is noreturn). */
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
    .word 0, 0, 0, 0, 0, 0, 0, 0     /* MemManage..UsageFault + reserved */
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
2:  bl bridge_init
    bl main
3:  b 3b                            /* safety net (main exits via semihost) */

.thumb_func
.weak NMI_Handler
NMI_Handler:      b NMI_Handler
.weak HardFault_Handler
HardFault_Handler:b HardFault_Handler
.weak SVC_Handler
SVC_Handler:      b SVC_Handler
.weak PendSV_Handler
PendSV_Handler:   b PendSV_Handler
.weak SysTick_Handler
SysTick_Handler:  b SysTick_Handler
