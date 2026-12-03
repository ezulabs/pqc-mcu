/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Adversarial tests for ML-KEM-512.
 *
 * These exercise edge inputs and tampering that wouldn't show up in
 * normal roundtrip testing:
 *
 *   - all-zero randomness
 *   - all-ones randomness
 *   - bit-flip across every byte of the ciphertext (sampled), each must
 *     produce a different shared secret (FO transform integrity)
 *   - bit-flip across every byte of the secret key (sampled), each must
 *     still produce a deterministic, non-crashing output
 *   - long random-seed fuzzing of 64 roundtrips, all must agree
 */

#include "test_runner.h"
#include "pqcmcu/mlkem512.h"

static void fill_const(uint8_t *b, size_t n, uint8_t v) {
    for (size_t i = 0; i < n; i++) b[i] = v;
}

static void fill_lcg(uint8_t *b, size_t n, uint32_t seed) {
    /* Deterministic linear-congruential pseudorandom for fuzz seeds. */
    uint32_t s = seed;
    for (size_t i = 0; i < n; i++) {
        s = s * 1103515245U + 12345U;
        b[i] = (uint8_t)(s >> 16);
    }
}

TEST(adversarial_all_zero_randomness) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES] = {0};
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES] = {0};
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss_a[PQCMCU_MLKEM512_SSBYTES], ss_b[PQCMCU_MLKEM512_SSBYTES];

    /* Should not crash and roundtrip should still work — the seed is
     * weak, but the KEM math doesn't care. */
    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss_a, pk, r_enc);
    pqcmcu_mlkem512_dec(ss_b, ct, sk);
    ASSERT_EQ_BYTES(ss_a, ss_b, PQCMCU_MLKEM512_SSBYTES);
}

TEST(adversarial_all_ones_randomness) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    fill_const(r_kg, sizeof(r_kg), 0xFF);
    fill_const(r_enc, sizeof(r_enc), 0xFF);

    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss_a[PQCMCU_MLKEM512_SSBYTES], ss_b[PQCMCU_MLKEM512_SSBYTES];

    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss_a, pk, r_enc);
    pqcmcu_mlkem512_dec(ss_b, ct, sk);
    ASSERT_EQ_BYTES(ss_a, ss_b, PQCMCU_MLKEM512_SSBYTES);
}

/* Tamper every 32-th byte of the ciphertext.  Each tampered ct must
 * decap to a key DIFFERENT from the original. */
TEST(adversarial_tamper_every_32nd_byte_ct) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    fill_lcg(r_kg, sizeof(r_kg), 0xCAFEBABE);
    fill_lcg(r_enc, sizeof(r_enc), 0xDEADBEEF);

    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss_clean[PQCMCU_MLKEM512_SSBYTES];
    uint8_t ss_tampered[PQCMCU_MLKEM512_SSBYTES];

    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss_clean, pk, r_enc);

    for (int pos = 0; pos < PQCMCU_MLKEM512_CIPHERTEXTBYTES; pos += 32) {
        uint8_t saved = ct[pos];
        ct[pos] ^= 0x01;
        pqcmcu_mlkem512_dec(ss_tampered, ct, sk);
        /* With overwhelming probability, must differ. */
        int eq = (memcmp(ss_clean, ss_tampered, PQCMCU_MLKEM512_SSBYTES) == 0);
        ct[pos] = saved;
        if (eq) {
            fprintf(stderr, "  [FAIL] tamper at pos %d did not change ss\n", pos);
            pqcmcu_tests_failed++;
            return;
        }
    }
}

/* Tampering the sk should also not crash; behavior is unspecified but
 * must be deterministic. */
TEST(adversarial_tamper_sk_sample) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    fill_lcg(r_kg, sizeof(r_kg), 0x1234);
    fill_lcg(r_enc, sizeof(r_enc), 0x5678);

    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss[PQCMCU_MLKEM512_SSBYTES];

    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss, pk, r_enc);

    /* Test that tampering at various sk positions produces deterministic
     * output (we call dec twice with the same tampered sk and check
     * outputs match). */
    for (int pos = 0; pos < PQCMCU_MLKEM512_SECRETKEYBYTES; pos += 64) {
        uint8_t saved = sk[pos];
        sk[pos] ^= 0xAA;

        uint8_t ss1[PQCMCU_MLKEM512_SSBYTES];
        uint8_t ss2[PQCMCU_MLKEM512_SSBYTES];
        pqcmcu_mlkem512_dec(ss1, ct, sk);
        pqcmcu_mlkem512_dec(ss2, ct, sk);

        sk[pos] = saved;

        if (memcmp(ss1, ss2, PQCMCU_MLKEM512_SSBYTES) != 0) {
            fprintf(stderr, "  [FAIL] dec not deterministic at sk pos %d\n", pos);
            pqcmcu_tests_failed++;
            return;
        }
    }
}

/* 64 LCG-seeded roundtrips.  Catches subtle bugs that only appear with
 * specific noise patterns or matrix configurations. */
TEST(adversarial_64_roundtrips_lcg) {
    for (uint32_t seed = 0; seed < 64; seed++) {
        uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
        uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
        fill_lcg(r_kg, sizeof(r_kg), seed * 7919U + 1);
        fill_lcg(r_enc, sizeof(r_enc), seed * 524287U + 2);

        uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
        uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
        uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
        uint8_t ss_a[PQCMCU_MLKEM512_SSBYTES], ss_b[PQCMCU_MLKEM512_SSBYTES];

        pqcmcu_mlkem512_keypair(pk, sk, r_kg);
        pqcmcu_mlkem512_enc(ct, ss_a, pk, r_enc);
        pqcmcu_mlkem512_dec(ss_b, ct, sk);

        if (memcmp(ss_a, ss_b, PQCMCU_MLKEM512_SSBYTES) != 0) {
            fprintf(stderr, "  [FAIL] roundtrip seed %u\n", seed);
            pqcmcu_tests_failed++;
            return;
        }
    }
}

/* Decap with completely random ciphertext (not from any enc) must return
 * deterministic pseudorandom output without crashing. */
TEST(adversarial_decap_random_ct) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    fill_lcg(r_kg, sizeof(r_kg), 0xBADF00D);

    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    pqcmcu_mlkem512_keypair(pk, sk, r_kg);

    /* 8 random ciphertexts.  None should crash; outputs must be
     * deterministic across calls. */
    for (uint32_t s = 0; s < 8; s++) {
        uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
        fill_lcg(ct, sizeof(ct), s * 0x9E3779B9U);

        uint8_t ss1[PQCMCU_MLKEM512_SSBYTES];
        uint8_t ss2[PQCMCU_MLKEM512_SSBYTES];
        pqcmcu_mlkem512_dec(ss1, ct, sk);
        pqcmcu_mlkem512_dec(ss2, ct, sk);

        if (memcmp(ss1, ss2, PQCMCU_MLKEM512_SSBYTES) != 0) {
            fprintf(stderr, "  [FAIL] decap not deterministic for random ct seed %u\n", s);
            pqcmcu_tests_failed++;
            return;
        }
    }
}

int main(void) {
    RUN_TEST(adversarial_all_zero_randomness);
    RUN_TEST(adversarial_all_ones_randomness);
    RUN_TEST(adversarial_tamper_every_32nd_byte_ct);
    RUN_TEST(adversarial_tamper_sk_sample);
    RUN_TEST(adversarial_64_roundtrips_lcg);
    RUN_TEST(adversarial_decap_random_ct);
    TEST_SUMMARY();
}
