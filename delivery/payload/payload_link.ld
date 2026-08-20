/* BRIDGE 交付负载 P 的链接脚本：全部在 RAM 0x20000000..0x2000BFFF（48K），
 * 无向量表（固件拥有 0x0 flash 的向量）。布局固定，固件按此安装：
 *   P 镜像（llvm-objcopy -O binary）从 0x20000000 平铺，入口 app_entry 在首字节；
 *   .ledger 固定于 0x2000B000（固件写 L_i 到此处；TABLE=256 → 3096B，
 *   结束于 0x2000BC18，.bss 在其后、_estack=0x2000C000 之下）。 */
ENTRY(app_entry)
MEMORY { RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 48K }
_estack = 0x2000C000;
SECTIONS {
    .text.entry : { KEEP(*(.text.entry)) } > RAM
    .text : {
        . = ALIGN(4);
        __text_start__ = .;
        *(.text) *(.text*)
        . = ALIGN(4);
        __text_end__ = .;
    } > RAM
    .cfi    : { KEEP(*(.cfi*)) } > RAM
    .rodata : { *(.rodata*) } > RAM
    .data   : { . = ALIGN(4); *(.data*) } > RAM
    .ledger 0x2000B000 : {
        __ledger_vma__ = .;
        KEEP(*(.ledger))
        __ledger_size__ = SIZEOF(.ledger);
    } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
