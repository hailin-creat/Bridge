/* BRIDGE Embench link script: same layout as runtime/app/link.ld, except FLASH
 * is the real lm3s6965evb size (256K) and the read-only parts (.rodata,
 * .ledger) live in FLASH to keep the 64K RAM free for benchmark data.
 * Instrumented .text stays in RAM (same placement as the runtime demo), so the
 * verify path (text_base reads) is unchanged; the ledger is read-only at
 * runtime either way. */
ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 256K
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
    .cfi : { KEEP(*(.cfi*)) } > RAM
    .rodata : { *(.rodata*) } > FLASH
    .data : { . = ALIGN(4); *(.data*) } > RAM
    .ledger : {
        . = ALIGN(4);
        __ledger_start__ = .;
        KEEP(*(.ledger))
        . = ALIGN(4);
        __ledger_end__ = .;
    } > FLASH
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
