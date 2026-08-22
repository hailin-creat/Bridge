/* Linker script for BRIDGE delivery payload P: everything in RAM 0x20000000..0x2000BFFF (48K),
 * no vector table (the firmware owns the vector at flash 0x0).
 *   The P image (llvm-objcopy -O binary) is laid flat from 0x20000000, entry app_entry at the first byte;
 *   .ledger follows .data (compact -> ~15K image, the delivery object can be staged entirely in the P region);
 *   the ledger install address __ledger_vma__ is read by the Broker and written into the signed manifest M (L_VMA field),
 *   the firmware installs L_i at M.L_VMA — the address is authenticated by σ_B. */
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
