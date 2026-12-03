/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Modular reduction primitives for pqcmcu.
 *
 * Cortex-M0 / M0+ note: M0 has only a 32×32→32-bit MUL (no UMULL).
 * The Barrett path uses one 32-bit multiply per call. The intermediate
 * t is held in int32_t to avoid signed overflow when the input is near
 * the extremes of int16_t — int32_t arithmetic is free on M0 because
 * the native register width is 32 bits.
 */
#include "pqcmcu/internal/reduce.h"

/*
 * The two functions below have hand-tuned Thumb-1 implementations in
 * src/asm/reduce_m0.S.  When PQCMCU_USE_ASM is defined (Cortex-M0/M0+
 * build with `make m0 ASM=1` or `make qemu ASM=1`) the assembly
 * versions are linked instead; the C bodies are suppressed here.
 */
#ifndef PQCMCU_USE_ASM

int16_t pqcmcu_barrett_reduce(int16_t a)
{
    /* v = floor((2^26 + q/2) / q) = 20159 for q = 3329. */
    const int32_t v = 20159;
    int32_t t;

    t = (v * (int32_t)a + (1 << 25)) >> 26;
    t *= PQCMCU_Q;
    return (int16_t)((int32_t)a - t);
}

int16_t pqcmcu_montgomery_reduce(int32_t a)
{
    /* u = (a · q^-1) mod 2^16, interpreted as signed int16. */
    int16_t u = (int16_t)((int16_t)a * (int16_t)PQCMCU_QINV);

    /* (a - u·q) is divisible by 2^16 by construction. Arithmetic right
     * shift discards the (zero) low 16 bits and sign-extends. C23 defines
     * this; gcc/clang/IAR all behave correctly under C11. */
    return (int16_t)((a - (int32_t)u * PQCMCU_Q) >> 16);
}

#endif /* PQCMCU_USE_ASM */
