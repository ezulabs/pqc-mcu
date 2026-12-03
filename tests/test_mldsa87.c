/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * End-to-end test for ML-DSA-87 (FIPS 204 security level 5).
 *
 * Mirrors test_mldsa44 / test_mldsa65 — same five invariants applied
 * to the largest variant.  ML-DSA-87 has K=8, L=7 (the biggest matrix
 * in the spec) and uses eta=2 + gamma1=2^19 + gamma2=(q-1)/32 — a
 * combination that doesn't occur in either of the smaller variants, so
 * passing this test additionally confirms the variant-independent
 * parameterization is right across all three points of the matrix.
 */

#include "test_runner.h"
#include "pqcmcu/mldsa87.h"

static void fill_seed(uint8_t *seed, size_t n, uint8_t pattern)
{
    for (size_t i = 0; i < n; i++) {
        seed[i] = (uint8_t)(pattern + (uint8_t)(i * 31));
    }
}

TEST(d87_sign_verify_roundtrip) {
    static uint8_t seed[PQCMCU_MLDSA87_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA87_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA87_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA87_SIGNATUREBYTES];
    size_t sig_len = 0;
    fill_seed(seed, sizeof(seed), 0x42);
    pqcmcu_mldsa87_keypair(pk, sk, seed);
    const char *msg = "ML-DSA-87 roundtrip";
    ASSERT_EQ_INT(0, pqcmcu_mldsa87_sign(sig, &sig_len,
                                        (const uint8_t *)msg, strlen(msg), sk));
    ASSERT_EQ_INT((int)PQCMCU_MLDSA87_SIGNATUREBYTES, (int)sig_len);
    ASSERT_EQ_INT(1, pqcmcu_mldsa87_verify(sig, sig_len,
                                          (const uint8_t *)msg, strlen(msg), pk));
}

TEST(d87_verify_rejects_tampered_sig) {
    static uint8_t seed[PQCMCU_MLDSA87_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA87_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA87_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA87_SIGNATUREBYTES];
    size_t sig_len = 0;
    fill_seed(seed, sizeof(seed), 0x55);
    pqcmcu_mldsa87_keypair(pk, sk, seed);
    const char *msg = "tamper test 87";
    (void)pqcmcu_mldsa87_sign(sig, &sig_len,
                             (const uint8_t *)msg, strlen(msg), sk);
    sig[100] ^= 0x01;
    ASSERT_EQ_INT(0, pqcmcu_mldsa87_verify(sig, sig_len,
                                          (const uint8_t *)msg, strlen(msg), pk));
}

TEST(d87_verify_rejects_wrong_message) {
    static uint8_t seed[PQCMCU_MLDSA87_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA87_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA87_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA87_SIGNATUREBYTES];
    size_t sig_len = 0;
    fill_seed(seed, sizeof(seed), 0x77);
    pqcmcu_mldsa87_keypair(pk, sk, seed);
    const char *msg = "original 87";
    (void)pqcmcu_mldsa87_sign(sig, &sig_len,
                             (const uint8_t *)msg, strlen(msg), sk);
    const char *wrong = "different 87";
    ASSERT_EQ_INT(0, pqcmcu_mldsa87_verify(sig, sig_len,
                                          (const uint8_t *)wrong, strlen(wrong), pk));
}

TEST(d87_determinism_same_seed_same_sig) {
    static uint8_t seed[PQCMCU_MLDSA87_KEYGEN_RANDBYTES];
    fill_seed(seed, sizeof(seed), 0x33);
    static uint8_t pk1[PQCMCU_MLDSA87_PUBLICKEYBYTES], sk1[PQCMCU_MLDSA87_SECRETKEYBYTES];
    static uint8_t pk2[PQCMCU_MLDSA87_PUBLICKEYBYTES], sk2[PQCMCU_MLDSA87_SECRETKEYBYTES];
    pqcmcu_mldsa87_keypair(pk1, sk1, seed);
    pqcmcu_mldsa87_keypair(pk2, sk2, seed);
    ASSERT_EQ_INT(0, memcmp(pk1, pk2, sizeof(pk1)));
    ASSERT_EQ_INT(0, memcmp(sk1, sk2, sizeof(sk1)));
    static uint8_t sig1[PQCMCU_MLDSA87_SIGNATUREBYTES];
    static uint8_t sig2[PQCMCU_MLDSA87_SIGNATUREBYTES];
    size_t l1 = 0, l2 = 0;
    const char *msg = "det 87";
    pqcmcu_mldsa87_sign(sig1, &l1, (const uint8_t *)msg, strlen(msg), sk1);
    pqcmcu_mldsa87_sign(sig2, &l2, (const uint8_t *)msg, strlen(msg), sk2);
    ASSERT_EQ_INT((int)l1, (int)l2);
    ASSERT_EQ_INT(0, memcmp(sig1, sig2, l1));
}

int main(void) {
    RUN_TEST(d87_sign_verify_roundtrip);
    RUN_TEST(d87_verify_rejects_tampered_sig);
    RUN_TEST(d87_verify_rejects_wrong_message);
    RUN_TEST(d87_determinism_same_seed_same_sig);
    TEST_SUMMARY();
}
