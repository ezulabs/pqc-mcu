/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for src/mlkem512/reduce.c
 *
 * Driving the API: pqcmcu_barrett_reduce(int16_t a) returns a value
 *   r ≡ a (mod q),  |r| < q,  with q = 3329.
 *
 * The exact return value matches reference Kyber (pq-crystals/kyber):
 *   v = floor((2^26 + q/2) / q) = 20159
 *   t = ((int32_t)v * a + (1<<25)) >> 26
 *   r = a - t * q
 */

#include "test_runner.h"
#include "pqcmcu/internal/reduce.h"

/* Hand-computed against reference Kyber barrett_reduce. */
TEST(barrett_zero_is_zero) {
    ASSERT_EQ_INT(0, pqcmcu_barrett_reduce(0));
}

TEST(barrett_one_is_one) {
    ASSERT_EQ_INT(1, pqcmcu_barrett_reduce(1));
}

TEST(barrett_q_is_zero) {
    ASSERT_EQ_INT(0, pqcmcu_barrett_reduce(PQCMCU_Q));
}

TEST(barrett_q_minus_one_is_minus_one) {
    /* 3328 ≡ -1 (mod 3329) in centered representation */
    ASSERT_EQ_INT(-1, pqcmcu_barrett_reduce((int16_t)(PQCMCU_Q - 1)));
}

TEST(barrett_neg_one_is_neg_one) {
    ASSERT_EQ_INT(-1, pqcmcu_barrett_reduce(-1));
}

TEST(barrett_neg_q_is_zero) {
    ASSERT_EQ_INT(0, pqcmcu_barrett_reduce(-PQCMCU_Q));
}

/* Invariant test: result is congruent and bounded for a sweep of inputs.
 * int16_t range is -32768..32767. q=3329, so input covers ~±10q. */
TEST(barrett_invariant_full_int16_sweep) {
    for (int32_t a = -32768; a <= 32767; a++) {
        int16_t r = pqcmcu_barrett_reduce((int16_t)a);
        /* Congruence: (r - a) must be a multiple of q. */
        int32_t diff = (int32_t)r - a;
        ASSERT_TRUE(diff % PQCMCU_Q == 0);
        /* Bound: |r| < q. */
        ASSERT_TRUE(r > -PQCMCU_Q && r < PQCMCU_Q);
    }
}

int main(void) {
    RUN_TEST(barrett_zero_is_zero);
    RUN_TEST(barrett_one_is_one);
    RUN_TEST(barrett_q_is_zero);
    RUN_TEST(barrett_q_minus_one_is_minus_one);
    RUN_TEST(barrett_neg_one_is_neg_one);
    RUN_TEST(barrett_neg_q_is_zero);
    RUN_TEST(barrett_invariant_full_int16_sweep);
    TEST_SUMMARY();
}
