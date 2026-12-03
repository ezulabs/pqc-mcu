/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-KEM-1024 (FIPS 203 security level 5) end-to-end + KAT tests.
 */

#include "test_runner.h"
#include "pqcmcu/mlkem1024.h"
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

TEST(mlkem1024_sizes) {
    ASSERT_EQ_INT(1568, PQCMCU_MLKEM1024_PUBLICKEYBYTES);
    ASSERT_EQ_INT(3168, PQCMCU_MLKEM1024_SECRETKEYBYTES);
    ASSERT_EQ_INT(1568, PQCMCU_MLKEM1024_CIPHERTEXTBYTES);
    ASSERT_EQ_INT(32,   PQCMCU_MLKEM1024_SSBYTES);
}

TEST(mlkem1024_roundtrip_basic) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss_a[32], ss_b[32];

    fill(r_kg, 64, 0x42);
    fill(r_enc, 32, 0x99);
    pqcmcu_mlkem1024_keypair(pk, sk, r_kg);
    pqcmcu_mlkem1024_enc(ct, ss_a, pk, r_enc);
    pqcmcu_mlkem1024_dec(ss_b, ct, sk);
    ASSERT_EQ_BYTES(ss_a, ss_b, 32);
}

TEST(mlkem1024_roundtrip_8_seeds) {
    for (int trial = 0; trial < 8; trial++) {
        uint8_t r_kg[64], r_enc[32];
        uint8_t pk[PQCMCU_MLKEM1024_PUBLICKEYBYTES];
        uint8_t sk[PQCMCU_MLKEM1024_SECRETKEYBYTES];
        uint8_t ct[PQCMCU_MLKEM1024_CIPHERTEXTBYTES];
        uint8_t ss_a[32], ss_b[32];

        fill(r_kg, 64, (uint8_t)(0x10 + trial));
        fill(r_enc, 32, (uint8_t)(0x80 + trial));
        pqcmcu_mlkem1024_keypair(pk, sk, r_kg);
        pqcmcu_mlkem1024_enc(ct, ss_a, pk, r_enc);
        pqcmcu_mlkem1024_dec(ss_b, ct, sk);
        ASSERT_EQ_BYTES(ss_a, ss_b, 32);
    }
}

TEST(mlkem1024_kat_vector_a) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss[32], want_ss[32];

    fill(r_kg, 64, 0x42);
    fill(r_enc, 32, 0x99);
    pqcmcu_mlkem1024_keypair(pk, sk, r_kg);
    pqcmcu_mlkem1024_enc(ct, ss, pk, r_enc);

    check_hash("a8237a3adbdcabb77248cd6b1476e86414c7eb3d9d7671db8067206522745918",
               pk, sizeof(pk), "kat1024_a_pk");
    check_hash("7b738bad1def398d11a4f3386e9a286a6d06a9a0c2403f9e3ace1f4d3d961d08",
               sk, sizeof(sk), "kat1024_a_sk");
    check_hash("0bb1481dab68b53885065be8b88441e61ec93a8fa891e54f39aaad883eff885b",
               ct, sizeof(ct), "kat1024_a_ct");
    hex_to_bytes("086822d0cf7429e3ef485c77cae1440471a47b7aaade44f1ffe5109638d395cf",
                 want_ss, 32);
    ASSERT_EQ_BYTES(want_ss, ss, 32);
}

TEST(mlkem1024_kat_vector_b) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss[32], want_ss[32];

    fill(r_kg, 64, 0x01);
    fill(r_enc, 32, 0x02);
    pqcmcu_mlkem1024_keypair(pk, sk, r_kg);
    pqcmcu_mlkem1024_enc(ct, ss, pk, r_enc);

    check_hash("1bb0a565e5103944981732fbd91e023fbfb2f1772fe12cd6c5fb54f04c520d94",
               pk, sizeof(pk), "kat1024_b_pk");
    check_hash("0184733881c13ed68bb9218ffda00166a82006f227694d10cc8ae8b9e33aea4b",
               sk, sizeof(sk), "kat1024_b_sk");
    check_hash("624b9d0f5b420d647a7c109157440ded1c3069b622ae763363c91be65b0fa674",
               ct, sizeof(ct), "kat1024_b_ct");
    hex_to_bytes("18ac325dcd786210001ca25dcc66cdd550e0adc58637f6743ed7e30eca04133f",
                 want_ss, 32);
    ASSERT_EQ_BYTES(want_ss, ss, 32);
}

TEST(mlkem1024_tamper_diverges) {
    uint8_t r_kg[64], r_enc[32];
    uint8_t pk[PQCMCU_MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss_a[32], ss_b[32];

    fill(r_kg, 64, 0x55);
    fill(r_enc, 32, 0xAA);
    pqcmcu_mlkem1024_keypair(pk, sk, r_kg);
    pqcmcu_mlkem1024_enc(ct, ss_a, pk, r_enc);
    ct[100] ^= 0x80;
    pqcmcu_mlkem1024_dec(ss_b, ct, sk);
    int differ = 0;
    for (int i = 0; i < 32; i++) if (ss_a[i] != ss_b[i]) { differ = 1; break; }
    ASSERT_TRUE(differ);
}

int main(void) {
    RUN_TEST(mlkem1024_sizes);
    RUN_TEST(mlkem1024_roundtrip_basic);
    RUN_TEST(mlkem1024_roundtrip_8_seeds);
    RUN_TEST(mlkem1024_kat_vector_a);
    RUN_TEST(mlkem1024_kat_vector_b);
    RUN_TEST(mlkem1024_tamper_diverges);
    TEST_SUMMARY();
}
