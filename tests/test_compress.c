/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for the additional poly compress/decompress paths used by ML-KEM-1024:
 *   - dv=5: 8 coefficients (5 bits each) -> 5 bytes
 *   - du=11: 8 coefficients (11 bits each) -> 11 bytes
 *
 * Properties verified:
 *   1. Idempotence under compress-decompress-compress.
 *   2. Output values within [0, q-1] after decompress.
 *   3. Quantization bound: |decompress(compress(x)) - x| <= q / 2^d.
 */

#include "test_runner.h"
#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/reduce.h"

static int16_t canonical(int16_t x)
{
    x = (int16_t)(x % PQCMCU_Q);
    if (x < 0) x = (int16_t)(x + PQCMCU_Q);
    return x;
}

TEST(compress_dv5_idempotent) {
    pqcmcu_poly orig, decomp;
    for (int i = 0; i < PQCMCU_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 41 + 7) % PQCMCU_Q);
    }
    uint8_t c1[160], c2[160];
    pqcmcu_poly_compress_dv5(c1, &orig);
    pqcmcu_poly_decompress_dv5(&decomp, c1);
    pqcmcu_poly_compress_dv5(c2, &decomp);
    ASSERT_EQ_BYTES(c1, c2, 160);
}

TEST(compress_dv5_quantization_error_bounded) {
    pqcmcu_poly orig, decomp;
    for (int i = 0; i < PQCMCU_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 17 + 3) % PQCMCU_Q);
    }
    uint8_t buf[160];
    pqcmcu_poly_compress_dv5(buf, &orig);
    pqcmcu_poly_decompress_dv5(&decomp, buf);

    /* dv=5 -> 32 levels.  Quantization error <= q/2^5 = q/32 ≈ 104.
     * The compression is round-to-nearest in [0,1], so the max abs
     * error is ceil(q/64). */
    const int16_t max_err = (int16_t)((PQCMCU_Q + 63) / 64);
    for (int i = 0; i < PQCMCU_N; i++) {
        int16_t a = canonical(orig.coeffs[i]);
        int16_t b = canonical(decomp.coeffs[i]);
        int16_t err = (int16_t)((a > b) ? (a - b) : (b - a));
        /* Could also wrap around q; check both directions. */
        int16_t wrap_err = (int16_t)(PQCMCU_Q - err);
        if (wrap_err < err) err = wrap_err;
        ASSERT_TRUE(err <= max_err);
    }
}

TEST(compress_du11_idempotent) {
    pqcmcu_poly orig, decomp;
    for (int i = 0; i < PQCMCU_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 53 + 11) % PQCMCU_Q);
    }
    uint8_t c1[352], c2[352];
    pqcmcu_poly_compress_du11(c1, &orig);
    pqcmcu_poly_decompress_du11(&decomp, c1);
    pqcmcu_poly_compress_du11(c2, &decomp);
    ASSERT_EQ_BYTES(c1, c2, 352);
}

TEST(compress_du11_quantization_error_bounded) {
    pqcmcu_poly orig, decomp;
    for (int i = 0; i < PQCMCU_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 23 + 5) % PQCMCU_Q);
    }
    uint8_t buf[352];
    pqcmcu_poly_compress_du11(buf, &orig);
    pqcmcu_poly_decompress_du11(&decomp, buf);

    /* du=11 -> 2048 levels.  Max error = ceil(q / 2 / 2048) ≈ 1. */
    const int16_t max_err = (int16_t)((PQCMCU_Q + 4095) / 4096);
    for (int i = 0; i < PQCMCU_N; i++) {
        int16_t a = canonical(orig.coeffs[i]);
        int16_t b = canonical(decomp.coeffs[i]);
        int16_t err = (int16_t)((a > b) ? (a - b) : (b - a));
        int16_t wrap_err = (int16_t)(PQCMCU_Q - err);
        if (wrap_err < err) err = wrap_err;
        ASSERT_TRUE(err <= max_err);
    }
}

/* Decompress outputs must be in [0, q-1]. */
TEST(compress_dv5_decompress_in_range) {
    pqcmcu_poly decomp;
    uint8_t buf[160];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 19 + 7);
    pqcmcu_poly_decompress_dv5(&decomp, buf);
    for (int i = 0; i < PQCMCU_N; i++) {
        ASSERT_TRUE(decomp.coeffs[i] >= 0 && decomp.coeffs[i] < PQCMCU_Q);
    }
}

TEST(compress_du11_decompress_in_range) {
    pqcmcu_poly decomp;
    uint8_t buf[352];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 13 + 3);
    pqcmcu_poly_decompress_du11(&decomp, buf);
    for (int i = 0; i < PQCMCU_N; i++) {
        ASSERT_TRUE(decomp.coeffs[i] >= 0 && decomp.coeffs[i] < PQCMCU_Q);
    }
}

int main(void) {
    RUN_TEST(compress_dv5_idempotent);
    RUN_TEST(compress_dv5_quantization_error_bounded);
    RUN_TEST(compress_du11_idempotent);
    RUN_TEST(compress_du11_quantization_error_bounded);
    RUN_TEST(compress_dv5_decompress_in_range);
    RUN_TEST(compress_du11_decompress_in_range);
    TEST_SUMMARY();
}
