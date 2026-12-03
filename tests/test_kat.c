/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Deterministic self-KAT for ML-KEM-512.
 *
 * Pins the byte-exact outputs (via SHA3-256 fingerprint) for two fixed
 * randomness seeds. This is a regression lock: any future change that
 * alters output bytes — even one — fails this test.
 *
 * Hashes were captured from a verified clean run (commit baseline) on
 * 2026-05-15.  Future verification against NIST CAVP vectors should
 * confirm the same byte-exact outputs.
 */

#include "test_runner.h"
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/internal/fips202.h"

/* Hex -> bytes helper. */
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
        fprintf(stderr, "    want: %s\n", expected_hex);
        fprintf(stderr, "    got:  ");
        for (int i = 0; i < 32; i++) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\n");
        pqcmcu_tests_failed++;
    }
}

/*
 * Vector A: keygen seed = 0x42 + i*31, enc seed = 0x99 + i*31.
 * (Same fixed pattern used in test_mlkem.c roundtrip.)
 */
TEST(kat_vector_a) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss[PQCMCU_MLKEM512_SSBYTES];
    uint8_t want_ss[PQCMCU_MLKEM512_SSBYTES];

    fill(r_kg, sizeof(r_kg), 0x42);
    fill(r_enc, sizeof(r_enc), 0x99);

    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss, pk, r_enc);

    check_hash("54bcb2f890dc69d0e0b7806c19a78ccd851524a47e74d7a0d7e0a4c6b4a5066c",
               pk, sizeof(pk), "vector_a_pk");
    check_hash("6d285a49fe1ccda742a993ab2d8fe6be0cb497c1567ae2007865ff94fc250767",
               sk, sizeof(sk), "vector_a_sk");
    check_hash("9f9ecfec305b1c89c7b863bff06f93b4a94777acdc0fc6d0483c0e0862d9dbc4",
               ct, sizeof(ct), "vector_a_ct");

    hex_to_bytes("50cad470d897f573f633f8ff5ce7ff28cab7cf12d083ae76267ca66875c5dd65",
                 want_ss, sizeof(want_ss));
    ASSERT_EQ_BYTES(want_ss, ss, PQCMCU_MLKEM512_SSBYTES);
}

/*
 * Vector B: keygen seed = 0x01 + i*31, enc seed = 0x02 + i*31.
 */
TEST(kat_vector_b) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss[PQCMCU_MLKEM512_SSBYTES];
    uint8_t want_ss[PQCMCU_MLKEM512_SSBYTES];

    fill(r_kg, sizeof(r_kg), 0x01);
    fill(r_enc, sizeof(r_enc), 0x02);

    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss, pk, r_enc);

    check_hash("05d36b59b29541649ad41ae90db2d409847801be6a369aed8913538c53de8652",
               pk, sizeof(pk), "vector_b_pk");
    check_hash("6bc0a3aefb4666e98d3df8bf9a776935683d9e6f385b22d837426affb6aa6394",
               sk, sizeof(sk), "vector_b_sk");
    check_hash("6b81fda01ce9341523f39a0ecdf44c6668b00640619ee2bc69b2fd36ebe22da5",
               ct, sizeof(ct), "vector_b_ct");

    hex_to_bytes("a4234059280e414a101e608303724e7e087364b92a9695c5158378e70546c9bb",
                 want_ss, sizeof(want_ss));
    ASSERT_EQ_BYTES(want_ss, ss, PQCMCU_MLKEM512_SSBYTES);
}

/* Decap of the KAT-A ciphertext with KAT-A sk must yield the same ss as enc. */
TEST(kat_vector_a_decap_matches) {
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss_a[PQCMCU_MLKEM512_SSBYTES];
    uint8_t ss_b[PQCMCU_MLKEM512_SSBYTES];

    fill(r_kg, sizeof(r_kg), 0x42);
    fill(r_enc, sizeof(r_enc), 0x99);

    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss_a, pk, r_enc);
    pqcmcu_mlkem512_dec(ss_b, ct, sk);

    ASSERT_EQ_BYTES(ss_a, ss_b, PQCMCU_MLKEM512_SSBYTES);
}

int main(void) {
    RUN_TEST(kat_vector_a);
    RUN_TEST(kat_vector_b);
    RUN_TEST(kat_vector_a_decap_matches);
    TEST_SUMMARY();
}
