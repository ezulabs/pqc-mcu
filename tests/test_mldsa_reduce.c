/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for ML-DSA modular reduction primitives (FIPS 204).
 *
 * Each test exercises one invariant of the function under test against
 * arithmetic ground truth.  Coverage:
 *
 *   reduce32 — output ≡ input (mod q), |output| < 2q, across the int32
 *     range sampled densely near zero and at the extremes.
 *
 *   caddq    — result in [0, q) for inputs in (-q, q); identity on
 *     non-negative inputs; adds q exactly once on negative inputs.
 *
 *   montgomery_reduce — t · R ≡ a (mod q), |t| < q, for inputs spanning
 *     the documented domain |a| ≤ q · 2^31.
 *
 *   fqmul    — round-trip: fqmul(a, MONT) ≡ a (mod q) for the canonical
 *     range (since MONT = R mod q, multiplying by MONT and reducing mod
 *     q gives back the original a).
 */

#include "test_runner.h"
#include "pqcmcu/internal/mldsa/reduce.h"

#define Q     PQCMCU_MLDSA_Q
#define MONT  PQCMCU_MLDSA_MONT

/* Canonical positive representative of (a mod q), via int64 to avoid
 * overflow on int32 corner cases. */
static int32_t canon(int64_t a)
{
    int32_t r = (int32_t)(a % Q);
    if (r < 0) r += Q;
    return r;
}

/* --- reduce32 ---------------------------------------------------------- */

TEST(reduce32_preserves_mod_q_small_inputs) {
    /* Dense sweep across [-2^20, 2^20] — well within reduce32's domain. */
    for (int32_t a = -(1 << 20); a <= (1 << 20); a += 257) {
        int32_t r = pqcmcu_mldsa_reduce32(a);
        ASSERT_EQ_INT(canon(a), canon(r));
        ASSERT_TRUE(r > -2 * Q);
        ASSERT_TRUE(r <  2 * Q);
    }
}

TEST(reduce32_at_safe_domain_edges) {
    /* Per reduce.h: domain is |a| ≤ INT32_MAX - 2^22.  Test at the
     * documented bounds and at a few internal corner values that matter
     * for the ML-DSA hot paths (NTT bounds are ~8q ≈ 2^26). */
    const int32_t SAFE_MAX = INT32_MAX - (1 << 22);
    const int32_t SAFE_MIN = -SAFE_MAX;     /* symmetric for testing */
    int32_t cases[] = {
        SAFE_MIN, SAFE_MIN + 1,
        -8 * Q,  -2 * Q - 1, -2 * Q, -Q, -1,
        0, 1, Q, 2 * Q, 2 * Q + 1, 8 * Q,
        SAFE_MAX - 1, SAFE_MAX,
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int32_t a = cases[i];
        int32_t r = pqcmcu_mldsa_reduce32(a);
        ASSERT_EQ_INT(canon(a), canon(r));
        ASSERT_TRUE(r > -2 * Q);
        ASSERT_TRUE(r <  2 * Q);
    }
}

/* --- caddq ------------------------------------------------------------- */

TEST(caddq_identity_on_nonneg) {
    for (int32_t a = 0; a < Q; a += 1024) {
        ASSERT_EQ_INT(a, pqcmcu_mldsa_caddq(a));
    }
    ASSERT_EQ_INT(0,     pqcmcu_mldsa_caddq(0));
    ASSERT_EQ_INT(Q - 1, pqcmcu_mldsa_caddq(Q - 1));
}

TEST(caddq_adds_q_once_on_neg) {
    for (int32_t a = -(Q - 1); a < 0; a += 1024) {
        int32_t r = pqcmcu_mldsa_caddq(a);
        ASSERT_EQ_INT(a + Q, r);
        ASSERT_TRUE(r >= 0);
        ASSERT_TRUE(r < Q);
    }
    ASSERT_EQ_INT(Q - 1,  pqcmcu_mldsa_caddq(-1));
    ASSERT_EQ_INT(1,      pqcmcu_mldsa_caddq(-(Q - 1)));
}

/* --- montgomery_reduce ------------------------------------------------- */

TEST(montgomery_reduce_recovers_t) {
    /* For any int32 x in [0, q), montgomery_reduce(x * R) should give x
     * back, since (x * R) * R^-1 ≡ x mod q.  We use MONT = R mod q as a
     * stand-in, then bring up to int64. */
    for (int32_t x = 0; x < Q; x += 8191) {
        int64_t a = (int64_t)x << 32;     /* a = x · R */
        int32_t t = pqcmcu_mldsa_montgomery_reduce(a);
        /* t ≡ x (mod q); ensure same canonical class. */
        ASSERT_EQ_INT(x, canon(t));
        ASSERT_TRUE(t > -Q);
        ASSERT_TRUE(t <  Q);
    }
}

TEST(montgomery_reduce_at_input_extremes) {
    /* Spec bound: |a| < q · 2^31 (strict).  At exactly |a| = q · 2^31 the
     * return value can be ±q, not |t| < q — so test values are kept
     * strictly inside the spec domain.  ML-DSA's hot paths never produce
     * inputs at the boundary (post-NTT products are bounded by ~4q² ≈
     * 2^48, far below q·2^31 ≈ 2^54). */
    int64_t cases[] = {
        0,
        1, -1,
        Q, -Q,
        (int64_t)Q * 2,
        -(int64_t)Q * 2,
        ((int64_t)Q << 31) - 1,         /* one below the strict spec bound */
        -(((int64_t)Q << 31) - 1),
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int64_t a = cases[i];
        int32_t t = pqcmcu_mldsa_montgomery_reduce(a);
        /* t · R ≡ a (mod q)  ⇔  canon(t · R) == canon(a). */
        int64_t lhs = (int64_t)t * ((int64_t)1 << 32);
        ASSERT_EQ_INT(canon(a), canon(lhs));
        ASSERT_TRUE(t > -Q);
        ASSERT_TRUE(t <  Q);
    }
}

/* --- fqmul -------------------------------------------------------------- */

TEST(fqmul_with_mont_is_identity_mod_q) {
    /* fqmul(a, MONT) = (a · MONT) · R^-1 mod q = (a · R · R^-1) mod q = a.
     * So fqmul(a, MONT) ≡ a (mod q). */
    for (int32_t a = -Q + 1; a < Q; a += 8191) {
        int32_t r = pqcmcu_mldsa_fqmul(a, MONT);
        ASSERT_EQ_INT(canon(a), canon(r));
        ASSERT_TRUE(r > -Q);
        ASSERT_TRUE(r <  Q);
    }
}

TEST(fqmul_algebra) {
    /* fqmul(a, b) · R ≡ a · b (mod q). */
    int32_t a_vals[] = { 1, 17, -17, Q / 2, -(Q / 2), Q - 1, -(Q - 1) };
    int32_t b_vals[] = { 1, 17, -17, Q / 3, -(Q / 3), 99991, -99991 };
    for (size_t i = 0; i < sizeof(a_vals)/sizeof(a_vals[0]); i++) {
        for (size_t j = 0; j < sizeof(b_vals)/sizeof(b_vals[0]); j++) {
            int32_t a = a_vals[i], b = b_vals[j];
            int32_t r = pqcmcu_mldsa_fqmul(a, b);
            int64_t lhs = (int64_t)r * ((int64_t)1 << 32);
            int64_t rhs = (int64_t)a * b;
            ASSERT_EQ_INT(canon(lhs), canon(rhs));
        }
    }
}

int main(void) {
    RUN_TEST(reduce32_preserves_mod_q_small_inputs);
    RUN_TEST(reduce32_at_safe_domain_edges);
    RUN_TEST(caddq_identity_on_nonneg);
    RUN_TEST(caddq_adds_q_once_on_neg);
    RUN_TEST(montgomery_reduce_recovers_t);
    RUN_TEST(montgomery_reduce_at_input_extremes);
    RUN_TEST(fqmul_with_mont_is_identity_mod_q);
    RUN_TEST(fqmul_algebra);
    TEST_SUMMARY();
}
