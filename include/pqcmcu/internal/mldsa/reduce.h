/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA modular reduction primitives (q = 8380417).
 *
 * Three FIPS 204 reduction primitives:
 *
 *   pqcmcu_mldsa_reduce32(a)
 *     Approximate Barrett reduction.  Returns r with r ≡ a (mod q) and
 *     |r| < 2q.  Caller is responsible for a final caddq if a canonical
 *     [0, q) representative is needed.  Cheap: 1 ADD + 1 ASR + 1 MUL + 1 SUB.
 *
 *   pqcmcu_mldsa_caddq(a)
 *     Conditional add q: if a < 0, returns a + q; else returns a.
 *     Branch-free; uses the sign-bit-as-mask trick.
 *
 *   pqcmcu_mldsa_montgomery_reduce(a)
 *     Montgomery reduction.  Input a is int64_t with |a| ≤ q·2^31.
 *     Returns t with t·R ≡ a (mod q), |t| < q, where R = 2^32.
 *     Cost: 1 32×32→32 MUL + 1 32×32→64 SMULL + 1 SUB + 1 ASR.
 *
 *   pqcmcu_mldsa_fqmul(a, b)   (inline)
 *     Montgomery-domain multiply: (a*b)·R^-1 mod q.
 *
 * Cortex-M0 / M0+ note: ML-DSA needs 32×32→64-bit multiplies (SMULL),
 * which M0+ lacks.  On M0+ the compiler synthesizes SMULL from four
 * 32×32→32-bit MULs plus carry handling — roughly 12-16 cycles vs. the
 * single-cycle SMULL on M3+.  This makes ML-DSA noticeably more
 * expensive on M0+ than ML-KEM (which only ever needs 16×16→32).
 * Hand-tuned asm for these primitives is on the roadmap once functional
 * correctness is locked in.
 */
#ifndef PQCMCU_INTERNAL_MLDSA_REDUCE_H
#define PQCMCU_INTERNAL_MLDSA_REDUCE_H

#include <stdint.h>
#include "pqcmcu/internal/mldsa/params.h"

/*
 * Approximate Barrett reduction.
 *   In:  a in int32_t with |a| ≤ INT32_MAX - 2^22 (equivalently, the
 *        `a + 2^22` step must not overflow signed int32).  This bound
 *        is far above anything ML-DSA hot paths produce: post-NTT and
 *        post-pointwise-multiply coefficients are O(q²)/R ≈ 8·q ≈ 2^26,
 *        well within the safe domain.
 *   Out: r with r ≡ a (mod q), |r| < 2q ≈ 16.7M.
 *
 * Formula: r = a - ((a + 2^22) >> 23) * q.
 * The shift approximates a / q because q ≈ 2^23.  The (1<<22) bias
 * implements rounding to nearest.
 *
 * Bit-exact equivalence with the FIPS 204 reference reduce is locked in
 * by `make verify-pq-crystals`.
 */
int32_t pqcmcu_mldsa_reduce32(int32_t a);

/*
 * Conditional add q: branch-free.
 *   In:  a in int32_t with -q ≤ a (typical: -q < a < q).
 *   Out: a + q if a < 0 else a.  Result ∈ [0, q) when input was ∈ (-q, q).
 *
 * Implementation: a + ((a >> 31) & q).  The arithmetic right shift of a
 * signed int by 31 is implementation-defined in C99 but defined as
 * sign-extension in C23 and by every mainstream compiler we target.
 */
int32_t pqcmcu_mldsa_caddq(int32_t a);

/*
 * Montgomery reduction.
 *   In:  a in int64_t with |a| ≤ q · 2^31 ≈ 1.8 · 10^16.
 *   Out: t with t · R ≡ a (mod q), |t| < q, where R = 2^32.
 *
 * Steps:
 *   u = (int32_t)(a * QINV)              (low 32 of a · q^-1 mod 2^32)
 *   t = (a - (int64_t)u * q) >> 32       (sign-extending shift; low 32 cancel)
 */
int32_t pqcmcu_mldsa_montgomery_reduce(int64_t a);

/*
 * Montgomery-domain multiply.  Used in NTT inner loop.
 *
 * On ML-DSA, fqmul is the inner workhorse just as it is in ML-KEM, but
 * the int32_t coefficients mean each call needs a 32×32→64 SMULL feeding
 * the montgomery_reduce.  Inline because the body is a single SMULL.
 */
static inline int32_t pqcmcu_mldsa_fqmul(int32_t a, int32_t b)
{
    return pqcmcu_mldsa_montgomery_reduce((int64_t)a * (int64_t)b);
}

#endif /* PQCMCU_INTERNAL_MLDSA_REDUCE_H */
