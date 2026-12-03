// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial
// Copyright (c) 2026 EzuLabs

/*
 * Cortex-M3 (ARMv7-M) Thumb-2 assembly for ML-KEM reduction primitives.
 *
 * Activated with `make qemu-m3 ASM=1` (or m3 ASM=1).  Matching C bodies
 * in src/mlkem512/reduce.c are #ifndef'd out under PQCMCU_USE_ASM.
 *
 * Beats GCC -Os on M3 by 2 instructions for montgomery_reduce: GCC uses
 * a 4-instruction shift-add chain to multiply by 62209 to avoid relying
 * on the multiplier's latency; with a fast Cortex-M3 multiplier the
 * direct single-cycle MUL is better.
 *
 * ABI: AAPCS, args in r0..r3, return in r0.  No callee-save spill.
 *
 * Encoding: Thumb-2 (16-bit and 32-bit mixed).  No DSP extension —
 * M3 does not have SMLABB/SMULBB.
 */

    .syntax unified
    .cpu    cortex-m3
    .thumb

/* ----------------------------------------------------------------------
 * int16_t pqcmcu_montgomery_reduce(int32_t a)
 *
 *   u = (int16_t)((int16_t)a · QINV)        @ QINV = -3327 (uint16 0xF301)
 *   return (int16_t)((a - u·Q) >> 16)
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_montgomery_reduce,"ax",%progbits
    .global pqcmcu_montgomery_reduce
    .type   pqcmcu_montgomery_reduce, %function
    .thumb_func
pqcmcu_montgomery_reduce:
    movw    r2, #62209          @ QINV as uint16  (0xF301)
    mul     r3, r0, r2          @ r3 = a · QINV  (low 32 — single-cycle MUL on M3)
    sxth    r3, r3              @ u = (int16_t)r3
    movw    r2, #3329           @ Q
    mls     r0, r2, r3, r0      @ r0 = a - Q·u       (one-cycle multiply-subtract)
    asrs    r0, r0, #16
    bx      lr
    .size   pqcmcu_montgomery_reduce, .-pqcmcu_montgomery_reduce

/* ----------------------------------------------------------------------
 * int16_t pqcmcu_barrett_reduce(int16_t a)
 *
 *   v = 20159 = floor((2^26 + q/2) / q)
 *   t = (v·a + (1 << 25)) >> 26
 *   return (int16_t)(a - t·Q)
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_barrett_reduce,"ax",%progbits
    .global pqcmcu_barrett_reduce
    .type   pqcmcu_barrett_reduce, %function
    .thumb_func
pqcmcu_barrett_reduce:
    movw    r3, #20159          @ v
    mul     r3, r0, r3          @ r3 = v·a
    add     r3, r3, #33554432   @ r3 += 1<<25  (Thumb-2 modified immediate, 1 instr)
    asrs    r3, r3, #26         @ t
    movw    r2, #3329           @ Q
    mls     r0, r2, r3, r0      @ r0 = a - Q·t
    sxth    r0, r0
    bx      lr
    .size   pqcmcu_barrett_reduce, .-pqcmcu_barrett_reduce
