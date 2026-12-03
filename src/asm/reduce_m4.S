// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial
// Copyright (c) 2026 EzuLabs

/*
 * Cortex-M4 (ARMv7E-M, DSP extension) assembly for ML-KEM reduction
 * primitives.  Activated with `make qemu-m4 ASM=1`.
 *
 * Beats GCC -Os on M4 by 2 instructions for montgomery_reduce.
 *
 * Strategy: use M4 DSP `SMLABB` (signed multiply-accumulate, bottom×bottom
 * halves) to fuse `(int16_t)u · (int16_t)(-Q) + a` into one cycle, which
 * also drops the explicit `sxth` of `u`.  GCC's code uses a 4-instruction
 * shift-add chain to multiply by QINV (presumably to avoid multiplier
 * latency on the original M3) — on M4 with single-cycle MUL the direct
 * multiply is strictly faster.
 *
 * Encoding: Thumb-2 + DSP.  Same ABI as the M0/M3 versions.
 */

    .syntax unified
    .cpu    cortex-m4
    .thumb
    /* Cortex-M4 has the DSP extension in its base ISA; no explicit
     * .arch_extension dsp needed (and the assembler rejects it). */

/* ----------------------------------------------------------------------
 * int16_t pqcmcu_montgomery_reduce(int32_t a)
 *
 *   u = (int16_t)(a · QINV)                 @ QINV = -3327
 *   return (int16_t)((a - u·Q) >> 16)
 *
 * SMLABB(Rd, Rn, Rm, Ra) ≡ Rd = (int16)Rn.lo · (int16)Rm.lo + Ra.
 * We pre-compute r3 = a·QINV (low 32) via a single MUL; then SMLABB
 * with -Q in the low 16 of r2 gives us  (int16)r3 · (-Q) + a = a - u·Q
 * in one cycle, no separate sxth needed.
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_montgomery_reduce,"ax",%progbits
    .global pqcmcu_montgomery_reduce
    .type   pqcmcu_montgomery_reduce, %function
    .thumb_func
pqcmcu_montgomery_reduce:
    movw    r2, #62209          @ QINV (uint16 0xF301)
    mul     r3, r0, r2          @ r3 = a · QINV
    movw    r2, #62207          @ -Q in low 16 (uint16 0xF2FF — sign-extended as -3329)
    smlabb  r0, r3, r2, r0      @ r0 = (int16)r3 · (-Q) + a = a - u·Q
    asrs    r0, r0, #16
    bx      lr
    .size   pqcmcu_montgomery_reduce, .-pqcmcu_montgomery_reduce

/* ----------------------------------------------------------------------
 * int16_t pqcmcu_barrett_reduce(int16_t a)
 *
 * SMLABB folds (int16)a · v + (1<<25) into one cycle.  Match GCC -Os.
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_barrett_reduce,"ax",%progbits
    .global pqcmcu_barrett_reduce
    .type   pqcmcu_barrett_reduce, %function
    .thumb_func
pqcmcu_barrett_reduce:
    mov     r2, #33554432       @ 1 << 25 (Thumb-2 modified immediate)
    movw    r3, #20159          @ v
    smlabb  r3, r0, r3, r2      @ r3 = (int16)a · v + (1 << 25)
    asrs    r3, r3, #26
    movw    r2, #3329           @ Q
    mls     r0, r2, r3, r0      @ r0 = a - Q · r3
    sxth    r0, r0
    bx      lr
    .size   pqcmcu_barrett_reduce, .-pqcmcu_barrett_reduce
