/*
 * Linker script for QEMU mps2-an385 (Cortex-M3) and mps2-an386 (Cortex-M4).
 *
 * Both boards expose 4 MB of ZBT SSRAM at 0x00000000 (used here as code
 * memory) and 4 MB of ZBT SSRAM at 0x20000000 (used as RAM).  Plenty of
 * room for all three ML-KEM parameter sets.
 */

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 4M
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 4M
}

ENTRY(Reset_Handler)

_estack = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
    .isr_vector : ALIGN(4) {
        KEEP(*(.isr_vector))
    } > FLASH

    .text : ALIGN(4) {
        *(.text*)
        *(.rodata*)
        *(.glue_7)
        *(.glue_7t)
        *(.eh_frame)
    } > FLASH

    _sidata = LOADADDR(.data);

    .data : ALIGN(4) {
        _sdata = .;
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > FLASH

    .bss : ALIGN(4) {
        _sbss = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
