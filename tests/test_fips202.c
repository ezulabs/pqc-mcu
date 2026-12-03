/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for SHA3-256, SHA3-512, SHAKE128, SHAKE256.
 * Reference: NIST FIPS 202.
 *
 * Vectors copied from FIPS 202, NIST CAVP and Keccak Team test vectors,
 * all of which are public-domain test data.
 */

#include "test_runner.h"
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

/* SHA3-256 */

TEST(sha3_256_empty) {
    uint8_t got[32];
    uint8_t want[32];
    hex_to_bytes("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
                 want, 32);
    pqcmcu_sha3_256(got, (const uint8_t *)"", 0);
    ASSERT_EQ_BYTES(want, got, 32);
}

TEST(sha3_256_abc) {
    uint8_t got[32];
    uint8_t want[32];
    hex_to_bytes("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
                 want, 32);
    pqcmcu_sha3_256(got, (const uint8_t *)"abc", 3);
    ASSERT_EQ_BYTES(want, got, 32);
}

/* 200-byte 0xa3 — exercises multi-block absorb. */
TEST(sha3_256_200_a3) {
    uint8_t in[200];
    memset(in, 0xa3, 200);
    uint8_t got[32];
    uint8_t want[32];
    hex_to_bytes("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787",
                 want, 32);
    pqcmcu_sha3_256(got, in, 200);
    ASSERT_EQ_BYTES(want, got, 32);
}

/* SHA3-512 */

TEST(sha3_512_empty) {
    uint8_t got[64];
    uint8_t want[64];
    hex_to_bytes(
      "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
      "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
      want, 64);
    pqcmcu_sha3_512(got, (const uint8_t *)"", 0);
    ASSERT_EQ_BYTES(want, got, 64);
}

TEST(sha3_512_abc) {
    uint8_t got[64];
    uint8_t want[64];
    hex_to_bytes(
      "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
      "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
      want, 64);
    pqcmcu_sha3_512(got, (const uint8_t *)"abc", 3);
    ASSERT_EQ_BYTES(want, got, 64);
}

/* SHAKE128 */

TEST(shake128_empty_32) {
    uint8_t got[32];
    uint8_t want[32];
    hex_to_bytes("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                 want, 32);
    pqcmcu_shake128(got, 32, (const uint8_t *)"", 0);
    ASSERT_EQ_BYTES(want, got, 32);
}

/* SHAKE256 */

TEST(shake256_empty_32) {
    uint8_t got[32];
    uint8_t want[32];
    hex_to_bytes("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
                 want, 32);
    pqcmcu_shake256(got, 32, (const uint8_t *)"", 0);
    ASSERT_EQ_BYTES(want, got, 32);
}

/* Streaming SHAKE128: same output as one-shot when chunked. */
TEST(shake128_streaming_equals_oneshot) {
    uint8_t input[64];
    for (size_t i = 0; i < 64; i++) input[i] = (uint8_t)i;

    uint8_t oneshot[200];
    pqcmcu_shake128(oneshot, 200, input, 64);

    pqcmcu_shake128_ctx ctx;
    pqcmcu_shake128_absorb_once(&ctx, input, 64);
    uint8_t streamed[2 * 168];                                     /* two full blocks */
    pqcmcu_shake128_squeezeblocks(streamed, 1, &ctx);              /* 168 bytes */
    pqcmcu_shake128_squeezeblocks(streamed + 168, 1, &ctx);        /* +168 bytes */
    /* Compare the first 200 bytes, the length of the one-shot output. */
    ASSERT_EQ_BYTES(oneshot, streamed, 200);
}

int main(void) {
    RUN_TEST(sha3_256_empty);
    RUN_TEST(sha3_256_abc);
    RUN_TEST(sha3_256_200_a3);
    RUN_TEST(sha3_512_empty);
    RUN_TEST(sha3_512_abc);
    RUN_TEST(shake128_empty_32);
    RUN_TEST(shake256_empty_32);
    RUN_TEST(shake128_streaming_equals_oneshot);
    TEST_SUMMARY();
}
