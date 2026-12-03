/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for the test-only AES-256-ECB implementation (used by the
 * NIST CAVP KAT harness to drive AES-CTR-DRBG).
 *
 * Vectors are from FIPS 197 Appendix C and from NIST CAVP AES Known
 * Answer Tests (all public-domain test data).
 */

#include "test_runner.h"
#include "aes_drbg.h"

static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen)
{
    for (size_t i = 0; i < outlen; i++) {
        unsigned int v;
        if (sscanf(&hex[2 * i], "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* FIPS 197 Appendix C: AES-256 example. */
TEST(aes256_ecb_fips197_appendix_c) {
    uint8_t key[32], plain[16], cipher[16], expected[16];
    hex_to_bytes("000102030405060708090a0b0c0d0e0f"
                 "101112131415161718191a1b1c1d1e1f", key, 32);
    hex_to_bytes("00112233445566778899aabbccddeeff", plain, 16);
    hex_to_bytes("8ea2b7ca516745bfeafc49904b496089", expected, 16);

    pqcmcu_test_aes256_ctx ctx;
    pqcmcu_test_aes256_init(&ctx, key);
    pqcmcu_test_aes256_encrypt_block(&ctx, plain, cipher);
    ASSERT_EQ_BYTES(expected, cipher, 16);
}

/* NIST CAVP AES-256 ECB KAT — all-zero plaintext, all-zero key. */
TEST(aes256_ecb_zero_plaintext) {
    uint8_t key[32], plain[16] = {0}, cipher[16], expected[16];
    hex_to_bytes("0000000000000000000000000000000000000000000000000000000000000000",
                 key, 32);
    hex_to_bytes("dc95c078a2408989ad48a21492842087", expected, 16);

    pqcmcu_test_aes256_ctx ctx;
    pqcmcu_test_aes256_init(&ctx, key);
    pqcmcu_test_aes256_encrypt_block(&ctx, plain, cipher);
    ASSERT_EQ_BYTES(expected, cipher, 16);
}

/* NIST CAVP AES-256 ECB KAT — all-zero key, varying plaintext. */
TEST(aes256_ecb_zero_key) {
    uint8_t key[32] = {0}, plain[16], cipher[16], expected[16];
    hex_to_bytes("80000000000000000000000000000000", plain, 16);
    hex_to_bytes("ddc6bf790c15760d8d9aeb6f9a75fd4e", expected, 16);

    pqcmcu_test_aes256_ctx ctx;
    pqcmcu_test_aes256_init(&ctx, key);
    pqcmcu_test_aes256_encrypt_block(&ctx, plain, cipher);
    ASSERT_EQ_BYTES(expected, cipher, 16);
}

/* Encrypting twice produces identical output (deterministic). */
TEST(aes256_ecb_deterministic) {
    uint8_t key[32], plain[16], c1[16], c2[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7);
    for (int i = 0; i < 16; i++) plain[i] = (uint8_t)(i * 11);

    pqcmcu_test_aes256_ctx ctx;
    pqcmcu_test_aes256_init(&ctx, key);
    pqcmcu_test_aes256_encrypt_block(&ctx, plain, c1);
    pqcmcu_test_aes256_encrypt_block(&ctx, plain, c2);
    ASSERT_EQ_BYTES(c1, c2, 16);
}

int main(void) {
    RUN_TEST(aes256_ecb_fips197_appendix_c);
    RUN_TEST(aes256_ecb_zero_plaintext);
    RUN_TEST(aes256_ecb_zero_key);
    RUN_TEST(aes256_ecb_deterministic);
    TEST_SUMMARY();
}
