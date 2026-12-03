/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Minimal Cortex-M0 startup for QEMU's microbit machine (nRF51, M0).
 *
 * Provides: stack pointer, Reset_Handler, default fault handlers, vector
 * table, and .data/.bss initialization.
 */

#include <stdint.h>

extern int main(void);

extern uint32_t _sdata, _edata, _sidata;     /* from linker script */
extern uint32_t _sbss,  _ebss;
extern uint32_t _estack;

void Reset_Handler(void);
void Default_Handler(void);

void Reset_Handler(void)
{
    /* Copy .data from flash to RAM. */
    uint32_t *src = &_sidata;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) *dst++ = *src++;
    /* Zero .bss. */
    dst = &_sbss;
    while (dst < &_ebss) *dst++ = 0;

    (void)main();
    while (1) { }
}

void Default_Handler(void)
{
    while (1) { }
}

typedef void (*isr_t)(void);

/* Vector slot 0 is the initial stack pointer (an address, not a function),
 * so the table is a union of two layouts.  Using uintptr_t in slot 0 and
 * function pointers in slots 1+ keeps strict-pedantic happy. */
typedef union {
    uintptr_t val;
    isr_t     handler;
} vector_entry_t;

__attribute__((section(".isr_vector"), used))
const vector_entry_t _vectors[16] = {
    { .val     = (uintptr_t)&_estack },   /*  0  initial stack pointer */
    { .handler = Reset_Handler },         /*  1  reset */
    { .handler = Default_Handler },       /*  2  NMI */
    { .handler = Default_Handler },       /*  3  HardFault */
    /* M0 reserved entries 4..10. */
    {0}, {0}, {0}, {0}, {0}, {0}, {0},
    { .handler = Default_Handler },       /* 11  SVCall */
    {0}, {0},
    { .handler = Default_Handler },       /* 14  PendSV */
    { .handler = Default_Handler },       /* 15  SysTick */
};
