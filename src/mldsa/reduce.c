/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA modular reduction primitives (q = 8380417, FIPS 204).
 *
 * Implementation per the FIPS 204 algorithm spec; the tests in
 * tests/test_mldsa_reduce.c pin the algebraic invariants and the
 * `make verify-pq-crystals` target locks bit-exact output equivalence
 * with the published Dilithium reference (Public Domain) over 10K
 * randomized signatures.
 *
 * Cortex-M0 / M0+ note: pqcmcu_mldsa_montgomery_reduce takes int64_t and
 * does a 32×32→64 SMULL — M0+ lacks SMULL, so the compiler synthesizes
 * it from four 32×32→32 MULs.  Hand-tuned Thumb-1 / Thumb-2 versions
 * are on the roadmap.
 */

#include "pqcmcu/internal/mldsa/reduce.h"

/* PQCMCU_USE_ASM_MLDSA: when set (Makefile turns it on for ASM=1 on
 * Cortex-M3 / M4), the three reduce primitives below are provided by
 * src/asm/mldsa_reduce_m3m4.S instead of the C bodies here.  The .S
 * file produces byte-identical output to the C — verified by
 * test_mldsa_reduce host tests and the pq-crystals bit-exact cross-
 * check after relinking with ASM=1. */
#ifndef PQCMCU_USE_ASM_MLDSA

int32_t pqcmcu_mldsa_reduce32(int32_t a)
{
    /*
     * r = a - round(a / 2^23) · q.  Because q ≈ 2^23, dividing by 2^23
     * approximates dividing by q to within one unit; the subtraction
     * then yields a value congruent to a mod q with |r| < 2q.
     *
     * The (1 << 22) bias is the round-to-nearest constant — without it
     * we'd round toward -inf, giving asymmetric error.
     */
    int32_t t = (a + (1 << 22)) >> 23;
    return a - t * PQCMCU_MLDSA_Q;
}

int32_t pqcmcu_mldsa_caddq(int32_t a)
{
    /*
     * a >> 31 is 0 for a >= 0 and -1 (= all-ones) for a < 0 (arithmetic
     * shift; defined by every mainstream C compiler we target).  AND
     * with q masks the addition to fire only on negative inputs.
     */
    return a + ((a >> 31) & PQCMCU_MLDSA_Q);
}

int32_t pqcmcu_mldsa_montgomery_reduce(int64_t a)
{
    /*
     * Standard Montgomery reduction with R = 2^32:
     *   u = (int32)(a · q^-1 mod 2^32)         — low 32 bits of the product
     *   t = (a - u · q) >> 32                  — low 32 bits cancel by construction
     *
     * Casting to uint32_t for the QINV multiply avoids signed-overflow UB
     * on the product, which can exceed INT32_MAX in magnitude.
     */
    int32_t u = (int32_t)((uint32_t)a * (uint32_t)PQCMCU_MLDSA_QINV);
    int32_t t = (int32_t)((a - (int64_t)u * PQCMCU_MLDSA_Q) >> 32);
    return t;
}

#endif /* !PQCMCU_USE_ASM_MLDSA */
