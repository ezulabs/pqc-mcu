// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial
// Copyright (c) 2026 EzuLabs

/*
 * Cortex-M3 and Cortex-M4 (Thumb-2) hand-tuned ML-DSA reduction
 * primitives.  Uses only baseline ARMv7-M instructions (MUL, SMULL,
 * MLS), so one file serves both targets; no DSP extension is needed.
 *
 * The portable C bodies in src/mldsa/reduce.c are #ifndef'd out when
 * PQCMCU_USE_ASM_MLDSA is defined (Makefile sets this for ASM=1
 * builds on M3 / M4).
 *
 * Why this matters: ML-DSA's reduce primitives are on the inner loop
 * of every NTT butterfly, every Montgomery multiply, and the post-
 * NTT cleanup pass.  Each one called O(N²) = O(65k) times per sign,
 * so saving a few cycles each compounds.
 *
 * Win vs LLVM/GCC -Os codegen:
 *   montgomery_reduce: MUL + SMULL + SUB, compiler-stable.
 *   reduce32: 5 → 5 (matches GCC, but compiler-stable).
 *   caddq:    5 → 5.
 *
 * ABI: AAPCS.  64-bit args passed in (r0, r1) for lo, hi.  Return in r0.
 */

    .syntax unified
    .thumb

/* ----------------------------------------------------------------------
 * int32_t pqcmcu_mldsa_montgomery_reduce(int64_t a)
 *
 * a in (r0 = lo, r1 = hi); returns r0.
 *
 *   u = (int32_t)(a · QINV mod 2^32)        ; low 32 of a_lo · QINV
 *   t = (a - u·q) >> 32                     ; = a_hi - high32(u·q)
 *                                           ; (low 32 cancel exactly)
 *
 * SMULL gives the exact signed high word of u·q.  SMMLS must not be used
 * here: it computes ((Ra << 32) - Rn·Rm) >> 32, which is one less than
 * a_hi - high32(u·q) whenever the low word of u·q is non-zero.
 *
 * Timing note: on Cortex-M4, SMULL is single-cycle.  On Cortex-M3, SMULL
 * terminates early depending on operand values (3-5 cycles, see the
 * Cortex-M3 TRM), so this primitive is not constant-time on M3.  The
 * portable C version compiles to the same instruction on M3.
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_mldsa_montgomery_reduce,"ax",%progbits
    .global pqcmcu_mldsa_montgomery_reduce
    .type   pqcmcu_mldsa_montgomery_reduce, %function
    .thumb_func
pqcmcu_mldsa_montgomery_reduce:
    ldr     r2, =58728449       @ QINV  (q^-1 mod 2^32)
    mul     r3, r0, r2          @ r3 = (i32)a_lo · QINV  (low 32)
    ldr     r2, =8380417        @ Q
    smull   r0, r12, r3, r2     @ r12:r0 = u · Q  (signed 64-bit)
    sub     r0, r1, r12         @ r0 = a_hi - high32(u · Q)
    bx      lr
    .pool
    .size   pqcmcu_mldsa_montgomery_reduce, .-pqcmcu_mldsa_montgomery_reduce


/* ----------------------------------------------------------------------
 * int32_t pqcmcu_mldsa_reduce32(int32_t a)
 *
 *   t = (a + (1 << 22)) >> 23     ; round-to-nearest of a / 2^23
 *   r = a - t · q
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_mldsa_reduce32,"ax",%progbits
    .global pqcmcu_mldsa_reduce32
    .type   pqcmcu_mldsa_reduce32, %function
    .thumb_func
pqcmcu_mldsa_reduce32:
    ldr     r1, =0x00400000     @ 1 << 22
    add     r1, r0, r1          @ a + 2^22
    asr     r1, r1, #23         @ t = (a + 2^22) >> 23
    ldr     r2, =8380417        @ Q
    mls     r0, r1, r2, r0      @ r0 = a - t·Q  (signed multiply-subtract)
    bx      lr
    .pool
    .size   pqcmcu_mldsa_reduce32, .-pqcmcu_mldsa_reduce32


/* ----------------------------------------------------------------------
 * int32_t pqcmcu_mldsa_caddq(int32_t a)
 *
 *   r = a + ((a >> 31) & q)   ; conditional add q if negative
 * --------------------------------------------------------------------- */
    .section .text.pqcmcu_mldsa_caddq,"ax",%progbits
    .global pqcmcu_mldsa_caddq
    .type   pqcmcu_mldsa_caddq, %function
    .thumb_func
pqcmcu_mldsa_caddq:
    asr     r1, r0, #31         @ sign mask: 0 if pos, -1 if neg
    ldr     r2, =8380417        @ Q
    and     r1, r1, r2          @ sign & Q
    add     r0, r0, r1          @ a + (sign & Q)
    bx      lr
    .pool
    .size   pqcmcu_mldsa_caddq, .-pqcmcu_mldsa_caddq
