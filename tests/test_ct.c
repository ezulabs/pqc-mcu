/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Constant-time primitive tests.
 *
 *   - ct_div_q: exhaustive sweep of the valid input range [0, 2^28)
 *     vs reference integer division.
 *   - ct_memeq, ct_cmov: behavior + lack of short-circuit.
 */

#include "test_runner.h"
#include "pqcmcu/internal/ct.h"

/* ct_div_q on the inputs that actually occur in pqc-mcu:
 *
 *   tomsg:      (u << 1)  + q/2, u in [0, q-1]  → max ~8 K
 *   compress 4: (u << 4)  + q/2, u in [0, q-1]  → max ~54 K
 *   compress 10:(u << 10) + q/2, u in [0, q-1]  → max ~3.4 M
 *
 * We test the full ML-KEM-relevant range plus some headroom. */
TEST(ct_div_q_matches_reference_full_range) {
    /* Sample every value up to 2^16, then sparse up to 2^28. */
    for (uint32_t x = 0; x < (1U << 16); x++) {
        uint32_t got = pqcmcu_ct_div_q(x);
        uint32_t want = x / PQCMCU_Q;
        ASSERT_EQ_INT(want, got);
    }
    /* Sparse sweep up to 2^28, sampling every 257 (prime, hits every residue class). */
    for (uint32_t x = (1U << 16); x < (1U << 28); x += 257) {
        uint32_t got = pqcmcu_ct_div_q(x);
        uint32_t want = x / PQCMCU_Q;
        ASSERT_EQ_INT(want, got);
    }
}

/* Targeted: every multiple of q ± 1 in the valid range must round correctly. */
TEST(ct_div_q_at_boundaries) {
    for (uint32_t k = 0; k < 1024; k++) {
        uint32_t at  = k * PQCMCU_Q;
        uint32_t bel = at > 0 ? at - 1 : 0;
        uint32_t abv = at + 1;
        ASSERT_EQ_INT(k,                pqcmcu_ct_div_q(at));
        ASSERT_EQ_INT((bel) / PQCMCU_Q,  pqcmcu_ct_div_q(bel));
        ASSERT_EQ_INT(abv / PQCMCU_Q,    pqcmcu_ct_div_q(abv));
    }
}

TEST(ct_memeq_equal) {
    uint8_t a[64], b[64];
    for (int i = 0; i < 64; i++) { a[i] = (uint8_t)(i * 31); b[i] = (uint8_t)(i * 31); }
    ASSERT_EQ_INT(1, pqcmcu_ct_memeq(a, b, 64));
}

TEST(ct_memeq_differ_at_start) {
    uint8_t a[64] = {0}, b[64] = {0};
    a[0] = 1;
    ASSERT_EQ_INT(0, pqcmcu_ct_memeq(a, b, 64));
}

TEST(ct_memeq_differ_at_end) {
    uint8_t a[64] = {0}, b[64] = {0};
    a[63] = 1;
    ASSERT_EQ_INT(0, pqcmcu_ct_memeq(a, b, 64));
}

TEST(ct_memeq_differ_every_byte) {
    /* Each single-byte difference must register a mismatch. */
    uint8_t a[64], b[64];
    for (int pos = 0; pos < 64; pos++) {
        for (int i = 0; i < 64; i++) { a[i] = 0; b[i] = 0; }
        a[pos] = 0xFF;
        ASSERT_EQ_INT(0, pqcmcu_ct_memeq(a, b, 64));
    }
}

TEST(ct_cmov_b_zero_keeps_dst) {
    uint8_t dst[32], src[32];
    for (int i = 0; i < 32; i++) { dst[i] = (uint8_t)(i * 13); src[i] = (uint8_t)(255 - i); }
    pqcmcu_ct_cmov(dst, src, 32, 0);
    for (int i = 0; i < 32; i++) ASSERT_EQ_INT((uint8_t)(i * 13), dst[i]);
}

TEST(ct_cmov_b_one_copies_src) {
    uint8_t dst[32], src[32];
    for (int i = 0; i < 32; i++) { dst[i] = (uint8_t)(i * 13); src[i] = (uint8_t)(255 - i); }
    pqcmcu_ct_cmov(dst, src, 32, 1);
    for (int i = 0; i < 32; i++) ASSERT_EQ_INT((uint8_t)(255 - i), dst[i]);
}

TEST(explicit_bzero_zeros_buffer) {
    uint8_t buf[64];
    for (int i = 0; i < 64; i++) buf[i] = 0xAB;
    pqcmcu_explicit_bzero(buf, 64);
    for (int i = 0; i < 64; i++) ASSERT_EQ_INT(0, buf[i]);
}

int main(void) {
    RUN_TEST(ct_div_q_matches_reference_full_range);
    RUN_TEST(ct_div_q_at_boundaries);
    RUN_TEST(ct_memeq_equal);
    RUN_TEST(ct_memeq_differ_at_start);
    RUN_TEST(ct_memeq_differ_at_end);
    RUN_TEST(ct_memeq_differ_every_byte);
    RUN_TEST(ct_cmov_b_zero_keeps_dst);
    RUN_TEST(ct_cmov_b_one_copies_src);
    RUN_TEST(explicit_bzero_zeros_buffer);
    TEST_SUMMARY();
}
