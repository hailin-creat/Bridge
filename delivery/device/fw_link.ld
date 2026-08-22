/* BRIDGE device acceptance firmware linker script:
 *   FLASH 0x00000000..0x0003FFFF: firmware (vector table + code + read-only data)
 *   RAM   0x2000C000..0x2000EFFF: firmware .data/.bss (buffers and state mirror)
 *   Stack 0x2000F000 (initial MSP value, grows downward)
 *   P region 0x20000000..0x2000BFFF: delivery payload (installed here after firmware acceptance and jumped to) */
ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 256K
    RAM   (rwx) : ORIGIN = 0x2000C000, LENGTH = 16K
}
_estack = 0x20010000;   /* top of RAM (end of 64K) */
SECTIONS {
    .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
    .text : { *(.text) *(.text*) } > FLASH
    .rodata : { *(.rodata*) } > FLASH
    .data : { . = ALIGN(4); *(.data*) } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
