/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Test-only AES-256-ECB + AES-256-CTR-DRBG used by the NIST CAVP KAT
 * harness.  Not part of the shipping library: these primitives are only
 * needed to drive deterministic test-vector generation against NIST
 * Known Answer Tests.  Lives in tests/ so it never lands in production.
 */
#ifndef PQCMCU_TEST_AES_DRBG_H
#define PQCMCU_TEST_AES_DRBG_H

#include <stdint.h>
#include <stddef.h>

/* --- AES-256-ECB ------------------------------------------------------- */

typedef struct {
    uint32_t rk[60];   /* expanded round-key schedule: 14 rounds + 1 = 15 × 4 words */
} pqcmcu_test_aes256_ctx;

void pqcmcu_test_aes256_init(pqcmcu_test_aes256_ctx *ctx, const uint8_t key[32]);

void pqcmcu_test_aes256_encrypt_block(const pqcmcu_test_aes256_ctx *ctx,
                                     const uint8_t in[16],
                                     uint8_t out[16]);

/* --- AES-256-CTR-DRBG (NIST SP 800-90A, no derivation function) -------- */

typedef struct {
    uint8_t key[32];
    uint8_t v[16];
    unsigned int reseed_counter;
} pqcmcu_test_drbg_ctx;

/* Initialize the DRBG with a 48-byte seed (entropy input as used by
 * pq-crystals/Kyber and NIST PQC submissions). */
void pqcmcu_test_drbg_init(pqcmcu_test_drbg_ctx *ctx, const uint8_t seed[48]);

/* Generate `n` pseudorandom bytes into `out`. */
void pqcmcu_test_drbg_bytes(pqcmcu_test_drbg_ctx *ctx, uint8_t *out, size_t n);

#endif /* PQCMCU_TEST_AES_DRBG_H */
