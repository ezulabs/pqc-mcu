/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for pqcmcu_fqmul (Montgomery-domain multiplication).
 *
 * Identity: for x, y in [0, q):
 *   x_R = x · R mod q  (Montgomery-encode)
 *   fqmul(x_R, y_R)   ≡ (x · y) · R mod q     (still in Montgomery form)
 *   montgomery_reduce(fqmul(x_R, y_R)) ≡ x · y mod q
 *
 * Direct identity: fqmul(a, b) ≡ a · b · R^-1 (mod q)
 *   so:  fqmul(a, R mod q) ≡ a · R · R^-1 ≡ a (mod q)
 */

#include "test_runner.h"
#include "pqcmcu/internal/reduce.h"

/* Multiplying anything by MONT (= R mod q) in Montgomery form is the identity
 * on the underlying value. */
TEST(fqmul_by_mont_is_identity_mod_q) {
    for (int16_t a = -PQCMCU_Q + 1; a < PQCMCU_Q; a++) {
        int16_t r = pqcmcu_fqmul(a, PQCMCU_MONT);
        int32_t diff = (int32_t)r - a;
        ASSERT_TRUE(diff % PQCMCU_Q == 0);
        ASSERT_TRUE(r > -PQCMCU_Q && r < PQCMCU_Q);
    }
}

/* fqmul of (x_R, y_R), then reduce, should equal x*y mod q. */
TEST(fqmul_after_encode_recovers_product) {
    /* Use a few hand-picked x, y to spot-check */
    int16_t cases[][2] = {
        {0, 0}, {1, 1}, {2, 3}, {7, 11}, {100, 200},
        {1000, 1000}, {3328, 3328}, {1664, 1664},
        {-1, 1}, {-100, -200},
    };
    size_t n = sizeof(cases) / sizeof(cases[0]);

    for (size_t i = 0; i < n; i++) {
        int16_t x = cases[i][0], y = cases[i][1];
        /* Encode both into Montgomery form: x_R = fqmul(x, MONT^2) where
         * MONT^2 = R^2 mod q. We compute that via two fqmul calls or just
         * directly via montgomery_reduce of (x * MONT_SQUARED). Easier:
         * since R^2 mod q is a fixed constant, precompute it. */
        int32_t r_squared = (int32_t)PQCMCU_MONT * PQCMCU_MONT;   /* mod 2^31 ok */
        int16_t mont_sq = pqcmcu_montgomery_reduce(r_squared);   /* = R mod q again (R^2 * R^-1) */
        (void)mont_sq;

        /* Direct check using the algebraic identity in math, not encoding:
         *   fqmul(x, y) ≡ x*y / R (mod q)
         * So: fqmul(x, y) * R ≡ x*y (mod q)
         * i.e., (fqmul(x, y) * MONT) - (x*y) is divisible by q. */
        int16_t r = pqcmcu_fqmul(x, y);
        int32_t lhs = (int32_t)r * PQCMCU_MONT;
        int32_t rhs = (int32_t)x * y;
        int32_t diff = (lhs - rhs) % PQCMCU_Q;
        ASSERT_TRUE(diff == 0);
    }
}

/* Larger sweep with prime-step sampling to cover many (x, y) pairs. */
TEST(fqmul_sweep) {
    for (int16_t x = -PQCMCU_Q + 1; x < PQCMCU_Q; x += 53) {
        for (int16_t y = -PQCMCU_Q + 1; y < PQCMCU_Q; y += 67) {
            int16_t r = pqcmcu_fqmul(x, y);
            /* fqmul(x, y) · R ≡ x·y (mod q) */
            int32_t lhs = (int32_t)r * PQCMCU_MONT;
            int32_t rhs = (int32_t)x * y;
            int32_t diff = (lhs - rhs) % PQCMCU_Q;
            ASSERT_TRUE(diff == 0);
            ASSERT_TRUE(r > -PQCMCU_Q && r < PQCMCU_Q);
        }
    }
}

int main(void) {
    RUN_TEST(fqmul_by_mont_is_identity_mod_q);
    RUN_TEST(fqmul_after_encode_recovers_product);
    RUN_TEST(fqmul_sweep);
    TEST_SUMMARY();
}
