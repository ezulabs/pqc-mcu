/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-KEM-512 end-to-end correctness tests.
 *
 * The KEM roundtrip is the canonical correctness check: every primitive
 * (reduce, NTT, basemul, CBD, SHAKE, K-PKE, FO transform) must be correct
 * for these to pass.
 *
 *   keypair(rand1) -> (pk, sk)
 *   enc(pk, rand2) -> (ct, ss_enc)
 *   dec(sk, ct)    -> ss_dec
 *   ss_enc == ss_dec    [correctness]
 *
 *   dec(sk, tampered_ct) -> ss_dec'    [should be pseudorandom, != ss_enc]
 */

#include "test_runner.h"
#include "pqcmcu/mlkem512.h"

static void fill_pattern(uint8_t *b, size_t n, uint8_t base)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(base + (uint8_t)(i * 31));
}

TEST(mlkem512_sizes) {
    ASSERT_EQ_INT(800,  PQCMCU_MLKEM512_PUBLICKEYBYTES);
    ASSERT_EQ_INT(1632, PQCMCU_MLKEM512_SECRETKEYBYTES);
    ASSERT_EQ_INT(768,  PQCMCU_MLKEM512_CIPHERTEXTBYTES);
    ASSERT_EQ_INT(32,   PQCMCU_MLKEM512_SSBYTES);
}

TEST(mlkem512_roundtrip) {
    uint8_t rand_keygen[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t rand_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss_a[PQCMCU_MLKEM512_SSBYTES];
    uint8_t ss_b[PQCMCU_MLKEM512_SSBYTES];

    fill_pattern(rand_keygen, sizeof(rand_keygen), 0x42);
    fill_pattern(rand_enc,    sizeof(rand_enc),    0x99);

    pqcmcu_mlkem512_keypair(pk, sk, rand_keygen);
    pqcmcu_mlkem512_enc(ct, ss_a, pk, rand_enc);
    pqcmcu_mlkem512_dec(ss_b, ct, sk);

    ASSERT_EQ_BYTES(ss_a, ss_b, PQCMCU_MLKEM512_SSBYTES);
}

TEST(mlkem512_roundtrip_multiple_seeds) {
    uint8_t rand_keygen[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t rand_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss_a[PQCMCU_MLKEM512_SSBYTES];
    uint8_t ss_b[PQCMCU_MLKEM512_SSBYTES];

    for (int trial = 0; trial < 8; trial++) {
        fill_pattern(rand_keygen, sizeof(rand_keygen), (uint8_t)(0x10 + trial));
        fill_pattern(rand_enc,    sizeof(rand_enc),    (uint8_t)(0x80 + trial));

        pqcmcu_mlkem512_keypair(pk, sk, rand_keygen);
        pqcmcu_mlkem512_enc(ct, ss_a, pk, rand_enc);
        pqcmcu_mlkem512_dec(ss_b, ct, sk);

        ASSERT_EQ_BYTES(ss_a, ss_b, PQCMCU_MLKEM512_SSBYTES);
    }
}

/* FO-transform property: tampering with the ciphertext produces a different
 * (pseudorandom) shared secret on decap, but decap still returns deterministically
 * — never fails, never leaks via timing. */
TEST(mlkem512_tampered_ct_diverges) {
    uint8_t rand_keygen[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t rand_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss_a[PQCMCU_MLKEM512_SSBYTES];
    uint8_t ss_b[PQCMCU_MLKEM512_SSBYTES];

    fill_pattern(rand_keygen, sizeof(rand_keygen), 0x55);
    fill_pattern(rand_enc,    sizeof(rand_enc),    0xAA);

    pqcmcu_mlkem512_keypair(pk, sk, rand_keygen);
    pqcmcu_mlkem512_enc(ct, ss_a, pk, rand_enc);

    ct[10] ^= 0x01;   /* flip one bit */

    pqcmcu_mlkem512_dec(ss_b, ct, sk);

    /* With overwhelming probability, ss_a != ss_b. */
    int differ = 0;
    for (int i = 0; i < PQCMCU_MLKEM512_SSBYTES; i++) {
        if (ss_a[i] != ss_b[i]) { differ = 1; break; }
    }
    ASSERT_TRUE(differ);
}

int main(void) {
    RUN_TEST(mlkem512_sizes);
    RUN_TEST(mlkem512_roundtrip);
    RUN_TEST(mlkem512_roundtrip_multiple_seeds);
    RUN_TEST(mlkem512_tampered_ct_diverges);
    TEST_SUMMARY();
}
