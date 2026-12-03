/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for polynomial arithmetic, NTT, basemul, CBD, and serialization.
 *
 * The NTT roundtrip and basemul-vs-schoolbook tests are the critical
 * correctness checks for the entire ML-KEM ring layer.
 */

#include "test_runner.h"
#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/reduce.h"

/* Bring x into canonical [0, q) range. */
static int16_t canonicalize(int16_t x)
{
    x = (int16_t)(x % PQCMCU_Q);
    if (x < 0) x = (int16_t)(x + PQCMCU_Q);
    return x;
}

TEST(poly_add_then_sub_is_identity) {
    pqcmcu_poly a, b, sum, diff;
    for (int i = 0; i < PQCMCU_N; i++) {
        a.coeffs[i] = (int16_t)((i * 13 + 5) % PQCMCU_Q);
        b.coeffs[i] = (int16_t)((i * 7  - 3) % PQCMCU_Q);
    }
    pqcmcu_poly_add(&sum, &a, &b);
    pqcmcu_poly_sub(&diff, &sum, &b);
    for (int i = 0; i < PQCMCU_N; i++) {
        int32_t d = (int32_t)diff.coeffs[i] - a.coeffs[i];
        ASSERT_TRUE(d % PQCMCU_Q == 0);
    }
}

TEST(poly_reduce_brings_into_bound) {
    pqcmcu_poly a;
    for (int i = 0; i < PQCMCU_N; i++) {
        a.coeffs[i] = (int16_t)(((int32_t)i - 128) * 100);
    }
    pqcmcu_poly_reduce(&a);
    for (int i = 0; i < PQCMCU_N; i++) {
        ASSERT_TRUE(a.coeffs[i] > -PQCMCU_Q && a.coeffs[i] < PQCMCU_Q);
    }
}

/* The key NTT correctness test: after forward and inverse NTT (with the
 * Montgomery-factor scaling), coefficients should equal the original
 * polynomial multiplied by R (Montgomery form). Extracting via montgomery
 * reduce should recover the original mod q. */
TEST(poly_ntt_invntt_roundtrip) {
    pqcmcu_poly orig, work;
    for (int i = 0; i < PQCMCU_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 73 + 11) % PQCMCU_Q);
    }
    work = orig;

    pqcmcu_poly_ntt(&work);
    pqcmcu_poly_invntt_tomont(&work);

    /* work[i] is now in Montgomery form: equals orig[i] * R mod q.
     * Apply montgomery_reduce: (orig[i] * R) * R^-1 mod q = orig[i] mod q. */
    for (int i = 0; i < PQCMCU_N; i++) {
        int16_t rec = pqcmcu_montgomery_reduce(work.coeffs[i]);
        int16_t a = canonicalize(rec);
        int16_t b = canonicalize(orig.coeffs[i]);
        ASSERT_EQ_INT(b, a);
    }
}

/* Tobytes -> frombytes is the identity (modulo bringing into canonical range). */
TEST(poly_tobytes_frombytes_roundtrip) {
    pqcmcu_poly orig, recovered;
    for (int i = 0; i < PQCMCU_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 41 + 7) % PQCMCU_Q);
    }
    uint8_t buf[PQCMCU_POLYBYTES];
    pqcmcu_poly_tobytes(buf, &orig);
    pqcmcu_poly_frombytes(&recovered, buf);
    for (int i = 0; i < PQCMCU_N; i++) {
        int16_t a = canonicalize(orig.coeffs[i]);
        int16_t b = canonicalize(recovered.coeffs[i]);
        ASSERT_EQ_INT(a, b);
    }
}

/* Compress is lossy but constrained — decompressing then recompressing is identity. */
TEST(poly_compress_decompress_compress_idempotent) {
    pqcmcu_poly orig, decomp;
    for (int i = 0; i < PQCMCU_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 17 + 3) % PQCMCU_Q);
    }
    uint8_t c1[PQCMCU_POLYCOMPRESSEDBYTES_DV];
    uint8_t c2[PQCMCU_POLYCOMPRESSEDBYTES_DV];
    pqcmcu_poly_compress(c1, &orig);
    pqcmcu_poly_decompress(&decomp, c1);
    pqcmcu_poly_compress(c2, &decomp);
    ASSERT_EQ_BYTES(c1, c2, PQCMCU_POLYCOMPRESSEDBYTES_DV);
}

/* Round-trip a 32-byte message through frommsg/tomsg. */
TEST(poly_frommsg_tomsg_roundtrip) {
    uint8_t msg[PQCMCU_INDCPA_MSGBYTES];
    uint8_t recovered[PQCMCU_INDCPA_MSGBYTES];
    for (int i = 0; i < PQCMCU_INDCPA_MSGBYTES; i++) msg[i] = (uint8_t)(i * 31 + 7);

    pqcmcu_poly p;
    pqcmcu_poly_frommsg(&p, msg);
    pqcmcu_poly_tomsg(recovered, &p);
    ASSERT_EQ_BYTES(msg, recovered, PQCMCU_INDCPA_MSGBYTES);
}

/* CBD eta=2: coefficients are in {-2, -1, 0, 1, 2}, distribution is centered. */
TEST(poly_cbd_eta2_bounded) {
    uint8_t buf[PQCMCU_ETA2 * PQCMCU_N / 4];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 19 + 3);
    pqcmcu_poly r;
    pqcmcu_poly_cbd_eta2(&r, buf);
    for (int i = 0; i < PQCMCU_N; i++) {
        ASSERT_TRUE(r.coeffs[i] >= -2 && r.coeffs[i] <= 2);
    }
}

TEST(poly_cbd_eta1_bounded) {
    uint8_t buf[PQCMCU_ETA1 * PQCMCU_N / 4];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 23 + 7);
    pqcmcu_poly r;
    pqcmcu_poly_cbd_eta1(&r, buf);
    for (int i = 0; i < PQCMCU_N; i++) {
        ASSERT_TRUE(r.coeffs[i] >= -3 && r.coeffs[i] <= 3);
    }
}

/* The big one: basemul + invntt computes polynomial multiplication
 * in Z_q[X] / (X^256 + 1). Verify against direct schoolbook multiplication. */
TEST(poly_basemul_matches_schoolbook) {
    pqcmcu_poly a, b, expected, got;
    /* Pick small sparse polynomials for clarity. */
    for (int i = 0; i < PQCMCU_N; i++) {
        a.coeffs[i] = (int16_t)((i < 8) ? i : 0);
        b.coeffs[i] = (int16_t)((i < 8) ? (i + 1) : 0);
    }
    /* Schoolbook multiplication in Z[X] / (X^256 + 1). */
    int32_t acc[PQCMCU_N] = {0};
    for (int i = 0; i < PQCMCU_N; i++) {
        for (int j = 0; j < PQCMCU_N; j++) {
            int k = i + j;
            int sign = 1;
            if (k >= PQCMCU_N) { k -= PQCMCU_N; sign = -1; }
            acc[k] += sign * (int32_t)a.coeffs[i] * b.coeffs[j];
        }
    }
    for (int i = 0; i < PQCMCU_N; i++) {
        expected.coeffs[i] = (int16_t)((acc[i] % PQCMCU_Q + PQCMCU_Q) % PQCMCU_Q);
    }

    /* NTT-domain multiplication.
     *
     * Algebra of the pipeline:
     *   - ntt(x) is in regular form (zetas in Montgomery cancel via fqmul)
     *   - basemul(ntt(a), ntt(b)) introduces a 1/R factor (Montgomery reduces inside fqmul)
     *   - invntt_tomont multiplies by R
     *
     * Net: 1/R · R = 1 ⇒ output is in regular form, no Montgomery factor.
     */
    pqcmcu_poly_ntt(&a);
    pqcmcu_poly_ntt(&b);
    pqcmcu_poly_basemul_montgomery(&got, &a, &b);
    pqcmcu_poly_invntt_tomont(&got);

    for (int i = 0; i < PQCMCU_N; i++) {
        int16_t got_canon = canonicalize(got.coeffs[i]);
        ASSERT_EQ_INT(expected.coeffs[i], got_canon);
    }
}

int main(void) {
    RUN_TEST(poly_add_then_sub_is_identity);
    RUN_TEST(poly_reduce_brings_into_bound);
    RUN_TEST(poly_ntt_invntt_roundtrip);
    RUN_TEST(poly_tobytes_frombytes_roundtrip);
    RUN_TEST(poly_compress_decompress_compress_idempotent);
    RUN_TEST(poly_frommsg_tomsg_roundtrip);
    RUN_TEST(poly_cbd_eta2_bounded);
    RUN_TEST(poly_cbd_eta1_bounded);
    RUN_TEST(poly_basemul_matches_schoolbook);
    TEST_SUMMARY();
}
