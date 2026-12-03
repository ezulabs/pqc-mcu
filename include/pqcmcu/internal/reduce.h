/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * pqcmcu modular reduction primitives.
 *
 * Operates in Z_q with q = 3329 (the ML-KEM prime). Functions are
 * internal helpers — not part of the public ML-KEM API.
 */
#ifndef PQCMCU_INTERNAL_REDUCE_H
#define PQCMCU_INTERNAL_REDUCE_H

#include <stdint.h>

#define PQCMCU_Q       3329          /* the Kyber/ML-KEM modulus */
#define PQCMCU_QINV    (-3327)       /* q^-1 mod 2^16, used by Montgomery */
#define PQCMCU_MONT    2285          /* 2^16 mod q, the Montgomery factor */

/*
 * Barrett reduction modulo q.
 *
 *   In:  a in int16_t range.
 *   Out: r with r ≡ a (mod q) and |r| < q.
 *
 * Barrett parameters for q = 3329:
 *   v = floor((2^26 + q/2) / q) = 20159
 *   t = ((int32_t)v * a + (1 << 25)) >> 26
 *   r = a - t * q
 */
int16_t pqcmcu_barrett_reduce(int16_t a);

/*
 * Montgomery reduction modulo q.
 *
 *   In:  a in int32_t, with |a| < q * 2^15 (i.e., |a| < 109,051,904).
 *   Out: t with t ≡ a · R^-1 (mod q) and |t| < q, where R = 2^16.
 *
 * Algorithm:
 *   u = (int16_t)(a * QINV)        // lower 16 bits of a * q^-1 mod 2^16
 *   t = (a - u * q) >> 16          // arithmetic shift; cancels low 16 bits
 *
 * Cost on Cortex-M0: 2 × MUL + 1 SUB + 1 ASR.
 */
int16_t pqcmcu_montgomery_reduce(int32_t a);

/*
 * Modular multiplication in Montgomery form.
 *
 *   In:  a, b ∈ int16_t.
 *   Out: t = (a · b) · R^-1 mod q, |t| < q, where R = 2^16.
 *
 * Used in NTT/inverse-NTT inner loops. Inline because the body is
 * a single 32-bit MUL feeding a montgomery_reduce.
 */
static inline int16_t pqcmcu_fqmul(int16_t a, int16_t b)
{
    return pqcmcu_montgomery_reduce((int32_t)a * b);
}

#endif /* PQCMCU_INTERNAL_REDUCE_H */
