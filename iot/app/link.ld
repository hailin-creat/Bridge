ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 2K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K
}
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
    .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
    .text : {
        . = ALIGN(4);
        __text_start__ = .;
        *(.text.startup)
        *(.text)
        *(.text*)
        . = ALIGN(4);
        __text_end__ = .;
    } > RAM
    .text.cfi : { *(.text.cfi*) } > RAM
    .rodata : { *(.rodata*) } > RAM
    .data : { . = ALIGN(4); *(.data*) } > RAM
    .ledger : {
        . = ALIGN(4);
        __ledger_start__ = .;
        KEEP(*(.ledger))
        . = ALIGN(4);
        __ledger_end__ = .;
    } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
