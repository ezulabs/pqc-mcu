/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * End-to-end test for ML-DSA-44 (FIPS 204 security level 2).
 *
 * The contract: KeyGen → Sign → Verify must round-trip on any (seed, msg)
 * pair.  Tampered signatures, wrong messages, and wrong public keys must
 * all be rejected.
 *
 * No reference KAT vectors here — those land in the pq-crystals
 * cross-check (Phase 5).  This is the algebraic-invariant first cut: if
 * the whole pipeline composes correctly, sign/verify is a self-consistent
 * loop on every deterministic input we try.
 */

#include "test_runner.h"
#include "pqcmcu/mldsa44.h"

/* Deterministic seeds — same pattern as the ML-KEM tests. */
static void fill_seed(uint8_t *seed, size_t n, uint8_t pattern)
{
    for (size_t i = 0; i < n; i++) {
        seed[i] = (uint8_t)(pattern + (uint8_t)(i * 31));
    }
}

TEST(sign_verify_roundtrip) {
    static uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES];
    size_t sig_len = 0;

    fill_seed(seed, sizeof(seed), 0x42);
    pqcmcu_mldsa44_keypair(pk, sk, seed);

    const char *msg = "ML-DSA-44 round-trip test message.";
    int rc = pqcmcu_mldsa44_sign(sig, &sig_len,
                                (const uint8_t *)msg, strlen(msg), sk);
    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_INT((int)PQCMCU_MLDSA44_SIGNATUREBYTES, (int)sig_len);

    int ok = pqcmcu_mldsa44_verify(sig, sig_len,
                                  (const uint8_t *)msg, strlen(msg), pk);
    ASSERT_EQ_INT(1, ok);
}

TEST(verify_rejects_tampered_sig) {
    static uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES];
    size_t sig_len = 0;

    fill_seed(seed, sizeof(seed), 0x55);
    pqcmcu_mldsa44_keypair(pk, sk, seed);

    const char *msg = "tamper test";
    (void)pqcmcu_mldsa44_sign(sig, &sig_len,
                             (const uint8_t *)msg, strlen(msg), sk);

    /* Flip one bit in the z portion of the signature. */
    sig[100] ^= 0x01;
    int ok = pqcmcu_mldsa44_verify(sig, sig_len,
                                  (const uint8_t *)msg, strlen(msg), pk);
    ASSERT_EQ_INT(0, ok);
}

TEST(verify_rejects_wrong_message) {
    static uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES];
    size_t sig_len = 0;

    fill_seed(seed, sizeof(seed), 0x77);
    pqcmcu_mldsa44_keypair(pk, sk, seed);

    const char *msg = "original";
    (void)pqcmcu_mldsa44_sign(sig, &sig_len,
                             (const uint8_t *)msg, strlen(msg), sk);

    const char *wrong = "different";
    int ok = pqcmcu_mldsa44_verify(sig, sig_len,
                                  (const uint8_t *)wrong, strlen(wrong), pk);
    ASSERT_EQ_INT(0, ok);
}

TEST(verify_rejects_wrong_pk) {
    static uint8_t seed_a[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t seed_b[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t pk_a[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk_a[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t pk_b[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk_b[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES];
    size_t sig_len = 0;

    fill_seed(seed_a, sizeof(seed_a), 0x11);
    fill_seed(seed_b, sizeof(seed_b), 0x22);
    pqcmcu_mldsa44_keypair(pk_a, sk_a, seed_a);
    pqcmcu_mldsa44_keypair(pk_b, sk_b, seed_b);

    const char *msg = "wrong-key test";
    (void)pqcmcu_mldsa44_sign(sig, &sig_len,
                             (const uint8_t *)msg, strlen(msg), sk_a);

    /* Sig from sk_a; verify against pk_b → must reject. */
    int ok = pqcmcu_mldsa44_verify(sig, sig_len,
                                  (const uint8_t *)msg, strlen(msg), pk_b);
    ASSERT_EQ_INT(0, ok);
}

TEST(determinism_same_seed_same_keys_and_sig) {
    static uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    fill_seed(seed, sizeof(seed), 0x33);

    static uint8_t pk1[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk1[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t pk2[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk2[PQCMCU_MLDSA44_SECRETKEYBYTES];
    pqcmcu_mldsa44_keypair(pk1, sk1, seed);
    pqcmcu_mldsa44_keypair(pk2, sk2, seed);
    ASSERT_EQ_INT(0, memcmp(pk1, pk2, sizeof(pk1)));
    ASSERT_EQ_INT(0, memcmp(sk1, sk2, sizeof(sk1)));

    const char *msg = "determinism";
    static uint8_t sig1[PQCMCU_MLDSA44_SIGNATUREBYTES];
    static uint8_t sig2[PQCMCU_MLDSA44_SIGNATUREBYTES];
    size_t l1 = 0, l2 = 0;
    pqcmcu_mldsa44_sign(sig1, &l1, (const uint8_t *)msg, strlen(msg), sk1);
    pqcmcu_mldsa44_sign(sig2, &l2, (const uint8_t *)msg, strlen(msg), sk2);
    ASSERT_EQ_INT((int)l1, (int)l2);
    ASSERT_EQ_INT(0, memcmp(sig1, sig2, l1));
}

int main(void) {
    RUN_TEST(sign_verify_roundtrip);
    RUN_TEST(verify_rejects_tampered_sig);
    RUN_TEST(verify_rejects_wrong_message);
    RUN_TEST(verify_rejects_wrong_pk);
    RUN_TEST(determinism_same_seed_same_keys_and_sig);
    TEST_SUMMARY();
}
