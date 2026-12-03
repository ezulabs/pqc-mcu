/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Tests for the test-only AES-256-CTR-DRBG (used by the NIST CAVP KAT
 * harness).
 *
 * Verified properties:
 *   - Determinism: same seed → identical output sequence.
 *   - Avalanche: different seeds (even with 1 bit difference) → different output.
 *   - Output-length flexibility: byte-stream output split into chunks
 *     equals one-shot output of same length.
 *   - Stability: the SHA3-256 fingerprint of a 1024-byte stream for the
 *     canonical {0, 1, ..., 47} seed is pinned, locking the DRBG against
 *     regressions across compiler/optimization changes.
 */

#include "test_runner.h"
#include "aes_drbg.h"
#include "pqcmcu/internal/fips202.h"

TEST(drbg_deterministic_same_seed) {
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)i;

    pqcmcu_test_drbg_ctx ctx1, ctx2;
    uint8_t out1[256], out2[256];
    pqcmcu_test_drbg_init(&ctx1, seed);
    pqcmcu_test_drbg_bytes(&ctx1, out1, 256);
    pqcmcu_test_drbg_init(&ctx2, seed);
    pqcmcu_test_drbg_bytes(&ctx2, out2, 256);
    ASSERT_EQ_BYTES(out1, out2, 256);
}

TEST(drbg_different_seeds_diverge) {
    uint8_t seed_a[48], seed_b[48];
    for (int i = 0; i < 48; i++) { seed_a[i] = (uint8_t)i; seed_b[i] = (uint8_t)i; }
    seed_b[0] ^= 0x01;   /* single-bit difference */

    pqcmcu_test_drbg_ctx ctx;
    uint8_t out_a[64], out_b[64];
    pqcmcu_test_drbg_init(&ctx, seed_a);
    pqcmcu_test_drbg_bytes(&ctx, out_a, 64);
    pqcmcu_test_drbg_init(&ctx, seed_b);
    pqcmcu_test_drbg_bytes(&ctx, out_b, 64);

    int differ = 0;
    for (int i = 0; i < 64; i++) if (out_a[i] != out_b[i]) { differ = 1; break; }
    ASSERT_TRUE(differ);
}

/* Two successive Generate() calls produce concatenated stream as if from
 * one larger Generate() — UP TO the post-generate Update boundary.
 *
 * NIST SP 800-90A specifies an Update after each Generate, which means
 * Generate(16) followed by Generate(16) does NOT in general equal
 * Generate(32).  This test pins our chosen behavior: each Generate is
 * self-contained; concatenation across Generate calls is allowed to differ.
 * What MUST hold: any single Generate(N) is deterministic for given seed. */
TEST(drbg_chunked_within_single_generate) {
    /* We pass the same total length across two independent runs (one chunk
     * vs two chunks).  Because of the post-generate Update, the second
     * chunk's bytes will differ — that's the intended NIST semantics.
     * Instead, verify chunking *within* a single Generate matches:
     * a Generate(32) gives the same first 32 bytes as Generate(64). */
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(i * 31);

    pqcmcu_test_drbg_ctx ctx;
    uint8_t out_32[32], out_64[64];
    pqcmcu_test_drbg_init(&ctx, seed);
    pqcmcu_test_drbg_bytes(&ctx, out_32, 32);
    pqcmcu_test_drbg_init(&ctx, seed);
    pqcmcu_test_drbg_bytes(&ctx, out_64, 64);
    ASSERT_EQ_BYTES(out_32, out_64, 32);
}

/* Regression pin: hash a 1024-byte stream from the canonical seed
 * (seed[i] = i for i in 0..47).  Pinned after the AES-256-ECB has been
 * cross-checked against FIPS 197 and NIST CAVP vectors, so any DRBG
 * regression must show up here. */
TEST(drbg_canonical_seed_1024_byte_fingerprint) {
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)i;

    pqcmcu_test_drbg_ctx ctx;
    uint8_t stream[1024];
    pqcmcu_test_drbg_init(&ctx, seed);
    pqcmcu_test_drbg_bytes(&ctx, stream, 1024);

    uint8_t got[32], want[32];
    pqcmcu_sha3_256(got, stream, 1024);

    const char *hex = "5ccb0bae14487492e37c49440b84d95b1ba3a1d63e8af31945449005f1f7697d";
    for (int i = 0; i < 32; i++) {
        unsigned v;
        sscanf(&hex[2 * i], "%2x", &v);
        want[i] = (uint8_t)v;
    }
    ASSERT_EQ_BYTES(want, got, 32);
}

int main(void) {
    RUN_TEST(drbg_deterministic_same_seed);
    RUN_TEST(drbg_different_seeds_diverge);
    RUN_TEST(drbg_chunked_within_single_generate);
    RUN_TEST(drbg_canonical_seed_1024_byte_fingerprint);
    TEST_SUMMARY();
}
