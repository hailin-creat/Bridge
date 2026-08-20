/* BRIDGE 设备验收固件链接脚本：
 *   FLASH 0x00000000..0x0003FFFF：固件（向量 + 代码 + 只读数据）
 *   RAM   0x2000C000..0x2000EFFF：固件 .data/.bss（缓冲与状态镜像）
 *   栈    0x2000F000（MSP 初值，向下生长）
 *   P 区  0x20000000..0x2000BFFF：交付负载（固件验收后安装于此并跳转） */
ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 256K
    RAM   (rwx) : ORIGIN = 0x2000C000, LENGTH = 16K
}
_estack = 0x20010000;   /* RAM 顶（64K 末端） */
SECTIONS {
    .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
    .text : { *(.text) *(.text*) } > FLASH
    .rodata : { *(.rodata*) } > FLASH
    .data : { . = ALIGN(4); *(.data*) } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
