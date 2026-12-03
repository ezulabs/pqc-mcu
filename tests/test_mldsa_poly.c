/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for ML-DSA polynomial-layer primitives.
 *
 * Strategy: every test pins an algebraic invariant of the function
 * under test against arithmetic ground truth (often by recomputing the
 * spec relation directly).  No reference vectors — those land in the
 * bit-exact pq-crystals KAT phase.
 *
 * Coverage:
 *   poly_ntt + poly_invntt_tomont — round-trip leaves coefficients in
 *     Montgomery form (×R mod q); after multiplying by R^{-1} (mod q)
 *     we get back the canonical input.
 *   poly_add / poly_sub           — coefficient-wise integer arithmetic.
 *   poly_reduce / poly_caddq       — output ranges per the spec.
 *   poly_chknorm                   — returns 1 iff max |coeff| >= B.
 *   poly_power2round               — a = a1*2^D + a0, |a0| <= 2^{D-1}.
 *   poly_decompose                 — a = a1*(2*g2) + a0, |a0| <= g2
 *                                    (for both ML-DSA-44 and -65/87 gamma2).
 *   poly_make_hint + poly_use_hint — apply_hint(use_hint(decompose(a)+δ))
 *                                    recovers the original high bits.
 *   polyt0 / polyt1 pack+unpack    — bit-perfect round-trip.
 */

#include "test_runner.h"
#include "pqcmcu/internal/mldsa/poly.h"
#include "pqcmcu/internal/mldsa/reduce.h"

#define N    PQCMCU_MLDSA_N
#define Q    PQCMCU_MLDSA_Q
#define D    PQCMCU_MLDSA_D

/* Canonical positive representative of (a mod q). */
static int32_t canon(int64_t a)
{
    int32_t r = (int32_t)(a % Q);
    if (r < 0) r += Q;
    return r;
}

/* Deterministic small PRNG so tests don't depend on libc rand(). */
static uint32_t splitmix32(uint32_t *s)
{
    uint32_t z = (*s += 0x9E3779B9u);
    z = (z ^ (z >> 16)) * 0x85EBCA6Bu;
    z = (z ^ (z >> 13)) * 0xC2B2AE35u;
    return z ^ (z >> 16);
}

static void fill_random_canonical(pqcmcu_mldsa_poly *p, uint32_t seed)
{
    uint32_t s = seed;
    for (unsigned int i = 0; i < N; i++) {
        p->coeffs[i] = (int32_t)(splitmix32(&s) % (uint32_t)Q);
    }
}

/* ===================================================================== */
/* NTT round-trip                                                        */
/* ===================================================================== */

TEST(ntt_invntt_roundtrip_recovers_input) {
    static pqcmcu_mldsa_poly orig, work;
    fill_random_canonical(&orig, 0xDEADBEEFu);
    for (unsigned int i = 0; i < N; i++) work.coeffs[i] = orig.coeffs[i];

    pqcmcu_mldsa_poly_ntt(&work);
    pqcmcu_mldsa_poly_invntt_tomont(&work);

    /* invntt_tomont multiplies each coefficient by R (Montgomery form).
     * Reduce to canonical and divide back by R via montgomery_reduce. */
    for (unsigned int i = 0; i < N; i++) {
        int32_t rec = pqcmcu_mldsa_montgomery_reduce((int64_t)work.coeffs[i]);
        ASSERT_EQ_INT(canon(orig.coeffs[i]), canon(rec));
    }
}

/* ===================================================================== */
/* Basic arithmetic                                                      */
/* ===================================================================== */

TEST(poly_add_coefficient_wise) {
    static pqcmcu_mldsa_poly a, b, c;
    fill_random_canonical(&a, 1);
    fill_random_canonical(&b, 2);
    pqcmcu_mldsa_poly_add(&c, &a, &b);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(a.coeffs[i] + b.coeffs[i], c.coeffs[i]);
    }
}

TEST(poly_sub_coefficient_wise) {
    static pqcmcu_mldsa_poly a, b, c;
    fill_random_canonical(&a, 3);
    fill_random_canonical(&b, 4);
    pqcmcu_mldsa_poly_sub(&c, &a, &b);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(a.coeffs[i] - b.coeffs[i], c.coeffs[i]);
    }
}

TEST(poly_reduce_keeps_mod_q) {
    static pqcmcu_mldsa_poly orig, a;
    fill_random_canonical(&orig, 5);
    for (unsigned int i = 0; i < N; i++) a.coeffs[i] = orig.coeffs[i];
    pqcmcu_mldsa_poly_reduce(&a);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(canon(orig.coeffs[i]), canon(a.coeffs[i]));
        ASSERT_TRUE(a.coeffs[i] > -2 * Q);
        ASSERT_TRUE(a.coeffs[i] <  2 * Q);
    }
}

TEST(poly_caddq_normalizes_to_nonneg) {
    static pqcmcu_mldsa_poly a;
    uint32_t s = 11;
    /* Mix of negative and positive coefficients in (-q, q). */
    for (unsigned int i = 0; i < N; i++) {
        int32_t v = (int32_t)(splitmix32(&s) % (uint32_t)(2 * Q));
        a.coeffs[i] = v - Q;
    }
    pqcmcu_mldsa_poly_caddq(&a);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_TRUE(a.coeffs[i] >= 0);
        ASSERT_TRUE(a.coeffs[i] < Q);
    }
}

/* ===================================================================== */
/* chknorm                                                               */
/* ===================================================================== */

TEST(chknorm_within_bound_returns_zero) {
    static pqcmcu_mldsa_poly a;
    /* All coefficients exactly B-1 (within bound). */
    const int32_t B = 1000;
    for (unsigned int i = 0; i < N; i++) a.coeffs[i] = B - 1;
    ASSERT_EQ_INT(0, pqcmcu_mldsa_poly_chknorm(&a, B));
    /* Negative side. */
    for (unsigned int i = 0; i < N; i++) a.coeffs[i] = -(B - 1);
    ASSERT_EQ_INT(0, pqcmcu_mldsa_poly_chknorm(&a, B));
}

TEST(chknorm_at_or_above_bound_returns_one) {
    static pqcmcu_mldsa_poly a;
    const int32_t B = 1000;
    for (unsigned int i = 0; i < N; i++) a.coeffs[i] = 0;
    a.coeffs[123] = B;
    ASSERT_EQ_INT(1, pqcmcu_mldsa_poly_chknorm(&a, B));
    a.coeffs[123] = -B;
    ASSERT_EQ_INT(1, pqcmcu_mldsa_poly_chknorm(&a, B));
}

/* ===================================================================== */
/* power2round                                                           */
/* ===================================================================== */

TEST(power2round_reconstructs_a) {
    static pqcmcu_mldsa_poly a, a1, a0;
    fill_random_canonical(&a, 99);
    pqcmcu_mldsa_poly_power2round(&a1, &a0, &a);
    for (unsigned int i = 0; i < N; i++) {
        int32_t got = a1.coeffs[i] * (1 << D) + a0.coeffs[i];
        ASSERT_EQ_INT(a.coeffs[i], got);
        /* a0 in (-2^{D-1}, 2^{D-1}]. */
        ASSERT_TRUE(a0.coeffs[i] >  -(1 << (D - 1)));
        ASSERT_TRUE(a0.coeffs[i] <=  (1 << (D - 1)));
    }
}

/* ===================================================================== */
/* decompose (both gamma2 paths)                                         */
/* ===================================================================== */

static void decompose_invariant(int32_t gamma2)
{
    static pqcmcu_mldsa_poly a, a1, a0;
    fill_random_canonical(&a, gamma2 == (Q-1)/32 ? 0xC0FFEEu : 0xBADF00Du);
    pqcmcu_mldsa_poly_decompose(&a1, &a0, &a, gamma2);
    for (unsigned int i = 0; i < N; i++) {
        /* a == a1*(2*gamma2) + a0  (mod q). */
        int32_t lhs = canon(a.coeffs[i]);
        int32_t rhs = canon((int64_t)a1.coeffs[i] * 2 * gamma2 + a0.coeffs[i]);
        if (lhs != rhs) {
            fprintf(stderr, "decompose(g2=%d) i=%u  a=%d  a1=%d  a0=%d  lhs=%d  rhs=%d\n",
                    gamma2, i, a.coeffs[i], a1.coeffs[i], a0.coeffs[i], lhs, rhs);
            pqcmcu_tests_failed++;
            return;
        }
        /* a0 in (-gamma2, gamma2]. */
        if (a0.coeffs[i] <= -gamma2 || a0.coeffs[i] > gamma2) {
            fprintf(stderr, "decompose a0 out of range: i=%u a0=%d g2=%d\n",
                    i, a0.coeffs[i], gamma2);
            pqcmcu_tests_failed++;
            return;
        }
    }
}

TEST(decompose_gamma2_88_invariant) {
    decompose_invariant((Q - 1) / 88);
}

TEST(decompose_gamma2_32_invariant) {
    decompose_invariant((Q - 1) / 32);
}

/* =====================================================================
 * make_hint + use_hint
 *
 * The contract per FIPS 204: if h = make_hint(low_bits(a + z),
 * high_bits(a + z)), then use_hint(h, a) == high_bits(a + z).
 * We test the simpler co-derivation form: decompose into (a1, a0), then
 * make_hint(a0, a1) and use_hint(a, h) should agree with a1.
 * ===================================================================== */

static void hint_roundtrip_for_gamma2(int32_t gamma2, uint32_t seed)
{
    static pqcmcu_mldsa_poly a, a1, a0, h, recovered;
    fill_random_canonical(&a, seed);
    pqcmcu_mldsa_poly_decompose(&a1, &a0, &a, gamma2);
    /* For unmodified (a1, a0), make_hint must yield all-zero hints
     * (since a0 is in (-gamma2, gamma2]). */
    unsigned int s = pqcmcu_mldsa_poly_make_hint(&h, &a0, &a1, gamma2);
    ASSERT_EQ_INT(0, (int)s);
    /* use_hint with all-zero h must recover a1. */
    pqcmcu_mldsa_poly_use_hint(&recovered, &a, &h, gamma2);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(a1.coeffs[i], recovered.coeffs[i]);
    }
}

TEST(hint_roundtrip_gamma2_88) { hint_roundtrip_for_gamma2((Q-1)/88, 0x12345); }
TEST(hint_roundtrip_gamma2_32) { hint_roundtrip_for_gamma2((Q-1)/32, 0x67890); }

/* ===================================================================== */
/* polyt0 / polyt1 pack-unpack round-trips                               */
/* ===================================================================== */

TEST(polyt0_pack_unpack_roundtrip) {
    static pqcmcu_mldsa_poly orig, recovered;
    static uint8_t buf[PQCMCU_MLDSA_POLYT0_PACKEDBYTES];
    uint32_t s = 0xAB;
    /* t0 coefficients are in (-2^{D-1}, 2^{D-1}].  Generate values in
     * that range and verify round-trip. */
    for (unsigned int i = 0; i < N; i++) {
        int32_t v = (int32_t)(splitmix32(&s) & ((1u << D) - 1));   /* [0, 2^D) */
        orig.coeffs[i] = v - (1 << (D - 1)) + 1;                    /* (-2^{D-1}, 2^{D-1}] */
    }
    pqcmcu_mldsa_polyt0_pack(buf, &orig);
    pqcmcu_mldsa_polyt0_unpack(&recovered, buf);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(orig.coeffs[i], recovered.coeffs[i]);
    }
}

TEST(polyt1_pack_unpack_roundtrip) {
    static pqcmcu_mldsa_poly orig, recovered;
    static uint8_t buf[PQCMCU_MLDSA_POLYT1_PACKEDBYTES];
    uint32_t s = 0xCD;
    for (unsigned int i = 0; i < N; i++) {
        orig.coeffs[i] = (int32_t)(splitmix32(&s) & 0x3FFu);        /* [0, 2^10) */
    }
    pqcmcu_mldsa_polyt1_pack(buf, &orig);
    pqcmcu_mldsa_polyt1_unpack(&recovered, buf);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(orig.coeffs[i], recovered.coeffs[i]);
    }
}

/* ===================================================================== */
/* Sampling                                                              */
/* ===================================================================== */

TEST(poly_uniform_in_range_0_q) {
    static pqcmcu_mldsa_poly a;
    uint8_t seed[32];
    for (unsigned int i = 0; i < 32; i++) seed[i] = (uint8_t)(0x42 + i);
    pqcmcu_mldsa_poly_uniform(&a, seed, 0x0001);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_TRUE(a.coeffs[i] >= 0);
        ASSERT_TRUE(a.coeffs[i] < Q);
    }
}

TEST(poly_uniform_determinism) {
    /* Same (seed, nonce) → same poly. */
    static pqcmcu_mldsa_poly a, b;
    uint8_t seed[32];
    for (unsigned int i = 0; i < 32; i++) seed[i] = (uint8_t)i;
    pqcmcu_mldsa_poly_uniform(&a, seed, 7);
    pqcmcu_mldsa_poly_uniform(&b, seed, 7);
    for (unsigned int i = 0; i < N; i++) ASSERT_EQ_INT(a.coeffs[i], b.coeffs[i]);
    /* Different nonce → different poly (with overwhelming probability). */
    pqcmcu_mldsa_poly_uniform(&b, seed, 8);
    int any_diff = 0;
    for (unsigned int i = 0; i < N; i++) if (a.coeffs[i] != b.coeffs[i]) { any_diff = 1; break; }
    ASSERT_TRUE(any_diff);
}

static void uniform_eta_range_for(int32_t eta) {
    static pqcmcu_mldsa_poly a;
    uint8_t seed[PQCMCU_MLDSA_CRHBYTES];
    for (unsigned int i = 0; i < PQCMCU_MLDSA_CRHBYTES; i++) seed[i] = (uint8_t)(0xA5 ^ i);
    pqcmcu_mldsa_poly_uniform_eta(&a, seed, 13, eta);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_TRUE(a.coeffs[i] >= -eta);
        ASSERT_TRUE(a.coeffs[i] <=  eta);
    }
}
TEST(poly_uniform_eta_2_range) { uniform_eta_range_for(2); }
TEST(poly_uniform_eta_4_range) { uniform_eta_range_for(4); }

static void uniform_gamma1_range_for(int32_t gamma1) {
    static pqcmcu_mldsa_poly a;
    uint8_t seed[PQCMCU_MLDSA_CRHBYTES];
    for (unsigned int i = 0; i < PQCMCU_MLDSA_CRHBYTES; i++) seed[i] = (uint8_t)(0x33 + i);
    pqcmcu_mldsa_poly_uniform_gamma1(&a, seed, 42, gamma1);
    for (unsigned int i = 0; i < N; i++) {
        /* Spec range: (-gamma1, gamma1]. */
        ASSERT_TRUE(a.coeffs[i] >  -gamma1);
        ASSERT_TRUE(a.coeffs[i] <=  gamma1);
    }
}
TEST(poly_uniform_gamma1_2pow17_range) { uniform_gamma1_range_for(1 << 17); }
TEST(poly_uniform_gamma1_2pow19_range) { uniform_gamma1_range_for(1 << 19); }

static void challenge_weight_for(unsigned int tau) {
    static pqcmcu_mldsa_poly c;
    uint8_t seed[64];
    for (unsigned int i = 0; i < 64; i++) seed[i] = (uint8_t)(0x77 + i);
    pqcmcu_mldsa_poly_challenge(&c, seed, 32, tau);    /* 32 bytes = ML-DSA-44 c_tilde */
    unsigned int nonzero = 0;
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_TRUE(c.coeffs[i] == -1 || c.coeffs[i] == 0 || c.coeffs[i] == 1);
        if (c.coeffs[i] != 0) nonzero++;
    }
    ASSERT_EQ_INT((int)tau, (int)nonzero);
}
TEST(poly_challenge_44_weight) { challenge_weight_for(39); }
TEST(poly_challenge_65_weight) { challenge_weight_for(49); }
TEST(poly_challenge_87_weight) { challenge_weight_for(60); }

/* ===================================================================== */
/* Variant packing roundtrips                                            */
/* ===================================================================== */

static void polyeta_roundtrip_for(int32_t eta, uint32_t seed_x) {
    static pqcmcu_mldsa_poly orig, recovered;
    static uint8_t buf[1024];   /* big enough for both 3- and 4-bit pack */
    uint32_t s = seed_x;
    for (unsigned int i = 0; i < N; i++) {
        int32_t r = (int32_t)(splitmix32(&s) % (uint32_t)(2 * eta + 1));
        orig.coeffs[i] = r - eta;            /* uniform in [-eta, eta] */
    }
    pqcmcu_mldsa_polyeta_pack(buf, &orig, eta);
    pqcmcu_mldsa_polyeta_unpack(&recovered, buf, eta);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(orig.coeffs[i], recovered.coeffs[i]);
    }
}
TEST(polyeta_pack_unpack_eta_2) { polyeta_roundtrip_for(2, 0x100); }
TEST(polyeta_pack_unpack_eta_4) { polyeta_roundtrip_for(4, 0x200); }

static void polyz_roundtrip_for(int32_t gamma1, uint32_t seed_x) {
    static pqcmcu_mldsa_poly orig, recovered;
    static uint8_t buf[1024];
    uint32_t s = seed_x;
    for (unsigned int i = 0; i < N; i++) {
        /* Uniform in (-gamma1, gamma1]. */
        int32_t r = (int32_t)(splitmix32(&s) % (uint32_t)(2 * gamma1));
        orig.coeffs[i] = gamma1 - r;
    }
    pqcmcu_mldsa_polyz_pack(buf, &orig, gamma1);
    pqcmcu_mldsa_polyz_unpack(&recovered, buf, gamma1);
    for (unsigned int i = 0; i < N; i++) {
        ASSERT_EQ_INT(orig.coeffs[i], recovered.coeffs[i]);
    }
}
TEST(polyz_pack_unpack_gamma1_2pow17) { polyz_roundtrip_for(1 << 17, 0x300); }
TEST(polyz_pack_unpack_gamma1_2pow19) { polyz_roundtrip_for(1 << 19, 0x400); }

int main(void) {
    RUN_TEST(ntt_invntt_roundtrip_recovers_input);
    RUN_TEST(poly_add_coefficient_wise);
    RUN_TEST(poly_sub_coefficient_wise);
    RUN_TEST(poly_reduce_keeps_mod_q);
    RUN_TEST(poly_caddq_normalizes_to_nonneg);
    RUN_TEST(chknorm_within_bound_returns_zero);
    RUN_TEST(chknorm_at_or_above_bound_returns_one);
    RUN_TEST(power2round_reconstructs_a);
    RUN_TEST(decompose_gamma2_88_invariant);
    RUN_TEST(decompose_gamma2_32_invariant);
    RUN_TEST(hint_roundtrip_gamma2_88);
    RUN_TEST(hint_roundtrip_gamma2_32);
    RUN_TEST(polyt0_pack_unpack_roundtrip);
    RUN_TEST(polyt1_pack_unpack_roundtrip);
    RUN_TEST(poly_uniform_in_range_0_q);
    RUN_TEST(poly_uniform_determinism);
    RUN_TEST(poly_uniform_eta_2_range);
    RUN_TEST(poly_uniform_eta_4_range);
    RUN_TEST(poly_uniform_gamma1_2pow17_range);
    RUN_TEST(poly_uniform_gamma1_2pow19_range);
    RUN_TEST(poly_challenge_44_weight);
    RUN_TEST(poly_challenge_65_weight);
    RUN_TEST(poly_challenge_87_weight);
    RUN_TEST(polyeta_pack_unpack_eta_2);
    RUN_TEST(polyeta_pack_unpack_eta_4);
    RUN_TEST(polyz_pack_unpack_gamma1_2pow17);
    RUN_TEST(polyz_pack_unpack_gamma1_2pow19);
    TEST_SUMMARY();
}
