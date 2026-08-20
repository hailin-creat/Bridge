/* BRIDGE 交付负载 P 的链接脚本：全部在 RAM 0x20000000..0x2000BFFF（48K），
 * 无向量表（固件拥有 0x0 flash 的向量）。
 *   P 镜像（llvm-objcopy -O binary）从 0x20000000 平铺，入口 app_entry 在首字节；
 *   .ledger 紧跟 .data（紧凑 → 镜像 ~15K，交付对象可整体装入 P 区暂存）；
 *   账本安装地址 __ledger_vma__ 由 Broker 读取并写进签名清单 M（L_VMA 字段），
 *   固件按 M.L_VMA 安装 L_i —— 地址经 σ_B 认证。 */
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
    .ledger : {
        __ledger_vma__ = .;
        KEEP(*(.ledger))
        __ledger_size__ = SIZEOF(.ledger);
    } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
