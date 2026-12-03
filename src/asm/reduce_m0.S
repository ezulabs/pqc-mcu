// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial
// Copyright (c) 2026 EzuLabs

/*
 * Cortex-M0 / M0+ Thumb-1 assembly for ML-KEM reduction primitives.
 *
 * Implements:
 *   - pqcmcu_barrett_reduce(int16_t a)        — Barrett mod q=3329
 *   - pqcmcu_montgomery_reduce(int32_t a)     — Montgomery mod q
 *
 * Activated by -DPQCMCU_USE_ASM (e.g., `make qemu ASM=1`); the matching C
 * bodies in src/mlkem512/reduce.c are #ifndef'd out under that flag.
 *
 * Why this exists when GCC -Os already produces tight code:
 *   1. Compiler-independent timing.  These two functions are on the
 *      side-channel-sensitive path; the assembly guarantees the same
 *      instruction sequence regardless of GCC version, IAR/Keil, future
 *      LTO behaviour, or optimisation level.
 *   2. Foundation for hot-loop hand-tuning (NTT inner butterfly) where
 *      meaningful speedups exist beyond the compiler's reach.
 *
 * ABI: AAPCS.  Args in r0..r3, return in r0.  Caller-saved: r0..r3, r12,
 * lr.  We don't touch r4..r7, so no callee-save spill needed.
 *
 * Encoding: Thumb-1 only (no Thumb-2, no UMULL).
 */

    .syntax unified
    .cpu    cortex-m0plus
    .thumb

/* ----------------------------------------------------------------------
 * int16_t pqcmcu_montgomery_reduce(int32_t a)
 *
 * C reference (equivalent):
 *   int16_t u = (int16_t)((int16_t)a * (int16_t)PQCMCU_QINV);
 *   return  (int16_t)((a - (int32_t)u * PQCMCU_Q) >> 16);
 *
 * Trick: store -Q and use `adds a, (-u·Q)` instead of `subs a, u·Q`,
 * which lets us drop the initial sxth on a (the low 16 bits of a · QINV
 * are identical whether or not we sign-extend a first).
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_montgomery_reduce,"ax",%progbits
    .global pqcmcu_montgomery_reduce
    .type   pqcmcu_montgomery_reduce, %function
    .thumb_func
pqcmcu_montgomery_reduce:
    ldr     r2, =-3327          @ QINV
    muls    r2, r0              @ r2 = a * QINV (low 32)
    sxth    r2, r2              @ r2 = u (int16, sign-extended)
    ldr     r3, =-3329          @ -Q
    muls    r3, r2              @ r3 = -u·Q
    adds    r0, r3, r0          @ r0 = a + (-u·Q) = a - u·Q
    asrs    r0, r0, #16         @ r0 = result, sign-extended int16
    bx      lr
    .pool
    .size   pqcmcu_montgomery_reduce, .-pqcmcu_montgomery_reduce

/* ----------------------------------------------------------------------
 * int16_t pqcmcu_barrett_reduce(int16_t a)
 *
 * C reference (equivalent):
 *   const int32_t v = 20159;          // floor((2^26 + q/2) / q)
 *   int32_t t = (v * a + (1 << 25)) >> 26;
 *   t *= PQCMCU_Q;
 *   return (int16_t)((int32_t)a - t);
 *
 * Trick: construct 1<<25 as (128<<18) using movs+lsls in 2 fast Thumb-1
 * instructions, avoiding a literal-pool LDR for that constant.
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_barrett_reduce,"ax",%progbits
    .global pqcmcu_barrett_reduce
    .type   pqcmcu_barrett_reduce, %function
    .thumb_func
pqcmcu_barrett_reduce:
    movs    r2, #128            @ low byte of (1 << 25) constant
    ldr     r3, =20159          @ v
    lsls    r2, r2, #18         @ r2 = 128 << 18 = 1 << 25
    muls    r3, r0              @ r3 = v·a (signed low 32)
    adds    r3, r3, r2          @ r3 = v·a + (1<<25)
    ldr     r2, =3329           @ Q
    asrs    r3, r3, #26         @ t = (...) >> 26
    muls    r3, r2              @ t·Q
    subs    r0, r0, r3          @ a - t·Q
    sxth    r0, r0              @ sign-extend int16 result
    bx      lr
    .pool
    .size   pqcmcu_barrett_reduce, .-pqcmcu_barrett_reduce
