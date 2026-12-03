/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for pqcmcu_montgomery_reduce.
 *
 * Driving API: int16_t pqcmcu_montgomery_reduce(int32_t a)
 *   Returns t with t ≡ a · R^-1  (mod q),  |t| < q,  where R = 2^16.
 *
 * Domain: |a| < q · R / 2 = q · 2^15 ≈ 109,051,904.
 */

#include "test_runner.h"
#include "pqcmcu/internal/reduce.h"

#define R (1 << 16)   /* Montgomery factor R = 65536 */

/* montgomery_reduce(0) = 0. */
TEST(mont_zero) {
    ASSERT_EQ_INT(0, pqcmcu_montgomery_reduce(0));
}

/* montgomery_reduce(R) ≡ 1 (mod q): the canonical "1 in Montgomery form" test.
 * Result may be 1 or 1 - q depending on the algorithm's centering. */
TEST(mont_R_extracts_one) {
    int16_t r = pqcmcu_montgomery_reduce(R);
    int32_t diff = (int32_t)r - 1;
    ASSERT_TRUE(diff % PQCMCU_Q == 0);
    ASSERT_TRUE(r > -PQCMCU_Q && r < PQCMCU_Q);
}

/* montgomery_reduce(MONT * MONT) ≡ MONT (mod q):
 *   MONT = R mod q, so MONT * MONT * R^-1 ≡ R * R * R^-1 ≡ R ≡ MONT (mod q). */
TEST(mont_squared_extracts_mont) {
    int32_t input = (int32_t)PQCMCU_MONT * PQCMCU_MONT;
    int16_t r = pqcmcu_montgomery_reduce(input);
    int32_t diff = (int32_t)r - PQCMCU_MONT;
    ASSERT_TRUE(diff % PQCMCU_Q == 0);
    ASSERT_TRUE(r > -PQCMCU_Q && r < PQCMCU_Q);
}

/* Roundtrip: for every x in [0, q), montgomery_reduce(x * R) ≡ x (mod q).
 * This is the canonical "decode from Montgomery form" test. */
TEST(mont_roundtrip_full_range) {
    for (int32_t x = 0; x < PQCMCU_Q; x++) {
        int32_t input = x * R;
        int16_t r = pqcmcu_montgomery_reduce(input);
        int32_t diff = (int32_t)r - x;
        ASSERT_TRUE(diff % PQCMCU_Q == 0);
        ASSERT_TRUE(r > -PQCMCU_Q && r < PQCMCU_Q);
    }
}

/* Invariant sweep across the full valid input domain.
 * Sample 1 in every 256 values to keep test time low while still covering
 * the full range and the sign boundary. */
TEST(mont_invariant_sweep) {
    const int32_t lo = -((int32_t)PQCMCU_Q * (R / 2));
    const int32_t hi =  ((int32_t)PQCMCU_Q * (R / 2)) - 1;

    for (int32_t a = lo; a <= hi - 255; a += 256) {
        int16_t r = pqcmcu_montgomery_reduce(a);
        /* a ≡ r · R  (mod q), so (a - r * R) must be 0 mod q. */
        int32_t recon = a - (int32_t)r * R;
        ASSERT_TRUE(recon % PQCMCU_Q == 0);
        ASSERT_TRUE(r > -PQCMCU_Q && r < PQCMCU_Q);
    }
}

int main(void) {
    RUN_TEST(mont_zero);
    RUN_TEST(mont_R_extracts_one);
    RUN_TEST(mont_squared_extracts_mont);
    RUN_TEST(mont_roundtrip_full_range);
    RUN_TEST(mont_invariant_sweep);
    TEST_SUMMARY();
}
