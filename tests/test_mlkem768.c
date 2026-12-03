/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-KEM-768 (FIPS 203 security level 3) end-to-end + KAT tests.
 */

#include "test_runner.h"
#include "pqcmcu/mlkem768.h"
#include "pqcmcu/internal/fips202.h"

static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen)
{
    for (size_t i = 0; i < outlen; i++) {
        unsigned int v;
        if (sscanf(&hex[2 * i], "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void fill(uint8_t *b, size_t n, uint8_t base)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(base + (uint8_t)(i * 31));
}

static void check_hash(const char *expected_hex, const uint8_t *data, size_t len,
                       const char *label)
{
    uint8_t got[32], want[32];
    pqcmcu_sha3_256(got, data, len);
    hex_to_bytes(expected_hex, want, 32);
    if (memcmp(got, want, 32) != 0) {
        fprintf(stderr, "  [FAIL] %s: SHA3-256 mismatch\n", label);
        pqcmcu_tests_failed++;
    }
}

TEST(mlkem768_sizes) {
    ASSERT_EQ_INT(1184, PQCMCU_MLKEM768_PUBLICKEYBYTES);
    ASSERT_EQ_INT(2400, PQCMCU_MLKEM768_SECRETKEYBYTES);
    ASSERT_EQ_INT(1088, PQCMCU_MLKEM768_CIPHERTEXTBYTES);
    ASSERT_EQ_INT(32,   PQCMCU_MLKEM768_SSBYTES);
}

TEST(mlkem768_roundtrip_basic) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM768_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM768_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM768_CIPHERTEXTBYTES];
    uint8_t ss_a[32], ss_b[32];

    fill(r_kg, 64, 0x42);
    fill(r_enc, 32, 0x99);
    pqcmcu_mlkem768_keypair(pk, sk, r_kg);
    pqcmcu_mlkem768_enc(ct, ss_a, pk, r_enc);
    pqcmcu_mlkem768_dec(ss_b, ct, sk);
    ASSERT_EQ_BYTES(ss_a, ss_b, 32);
}

TEST(mlkem768_roundtrip_8_seeds) {
    for (int trial = 0; trial < 8; trial++) {
        uint8_t r_kg[64], r_enc[32];
        uint8_t pk[PQCMCU_MLKEM768_PUBLICKEYBYTES];
        uint8_t sk[PQCMCU_MLKEM768_SECRETKEYBYTES];
        uint8_t ct[PQCMCU_MLKEM768_CIPHERTEXTBYTES];
        uint8_t ss_a[32], ss_b[32];

        fill(r_kg, 64, (uint8_t)(0x10 + trial));
        fill(r_enc, 32, (uint8_t)(0x80 + trial));
        pqcmcu_mlkem768_keypair(pk, sk, r_kg);
        pqcmcu_mlkem768_enc(ct, ss_a, pk, r_enc);
        pqcmcu_mlkem768_dec(ss_b, ct, sk);
        ASSERT_EQ_BYTES(ss_a, ss_b, 32);
    }
}

TEST(mlkem768_kat_vector_a) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM768_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM768_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM768_CIPHERTEXTBYTES];
    uint8_t ss[32], want_ss[32];

    fill(r_kg, 64, 0x42);
    fill(r_enc, 32, 0x99);
    pqcmcu_mlkem768_keypair(pk, sk, r_kg);
    pqcmcu_mlkem768_enc(ct, ss, pk, r_enc);

    check_hash("53ec64eab7ecf6e6b781418cf55bea34a7e083e1c3f1ed350acc3f9ec229aa6e",
               pk, sizeof(pk), "kat768_a_pk");
    check_hash("95d29c7497af8e4d65e80f4ce332106f9465332c93a2a2b75013ecc70a758453",
               sk, sizeof(sk), "kat768_a_sk");
    check_hash("3a693f57c29c8aebf717c00d49e52814e0e5dbff0d902ef8520cef04282754b0",
               ct, sizeof(ct), "kat768_a_ct");
    hex_to_bytes("11effb737aae74b5b16feafdd8085b8eb40061d5f1dc06530452089335d217cd",
                 want_ss, 32);
    ASSERT_EQ_BYTES(want_ss, ss, 32);
}

TEST(mlkem768_kat_vector_b) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM768_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM768_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM768_CIPHERTEXTBYTES];
    uint8_t ss[32], want_ss[32];

    fill(r_kg, 64, 0x01);
    fill(r_enc, 32, 0x02);
    pqcmcu_mlkem768_keypair(pk, sk, r_kg);
    pqcmcu_mlkem768_enc(ct, ss, pk, r_enc);

    check_hash("855ccf0e1fcf19a65036d356adbc584e7386bd85fe2c1f42892cfdedce959603",
               pk, sizeof(pk), "kat768_b_pk");
    check_hash("2ee21c5c2ec2e62e4457ef6aa9b36be8e0660a67eb3754f50c5ba7ba2944c5d3",
               sk, sizeof(sk), "kat768_b_sk");
    check_hash("11b9c441e220ed1c883e8c75bde062bdda9f10ea7d3f2bb35dac4a8a605d98bd",
               ct, sizeof(ct), "kat768_b_ct");
    hex_to_bytes("fb79270024e490983a462abbae699661871c586da89fefd3521032907a8a49cb",
                 want_ss, 32);
    ASSERT_EQ_BYTES(want_ss, ss, 32);
}

TEST(mlkem768_tamper_diverges) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM768_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM768_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM768_CIPHERTEXTBYTES];
    uint8_t ss_a[32], ss_b[32];

    fill(r_kg, 64, 0x33);
    fill(r_enc, 32, 0x77);
    pqcmcu_mlkem768_keypair(pk, sk, r_kg);
    pqcmcu_mlkem768_enc(ct, ss_a, pk, r_enc);
    ct[5] ^= 0x40;
    pqcmcu_mlkem768_dec(ss_b, ct, sk);
    int differ = 0;
    for (int i = 0; i < 32; i++) if (ss_a[i] != ss_b[i]) { differ = 1; break; }
    ASSERT_TRUE(differ);
}

int main(void) {
    RUN_TEST(mlkem768_sizes);
    RUN_TEST(mlkem768_roundtrip_basic);
    RUN_TEST(mlkem768_roundtrip_8_seeds);
    RUN_TEST(mlkem768_kat_vector_a);
    RUN_TEST(mlkem768_kat_vector_b);
    RUN_TEST(mlkem768_tamper_diverges);
    TEST_SUMMARY();
}
