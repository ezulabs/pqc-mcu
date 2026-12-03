/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * FIPS 202: SHA-3 and SHAKE.
 *
 * One-shot API and streaming SHAKE128 used by ML-KEM matrix generation.
 */
#ifndef PQCMCU_INTERNAL_FIPS202_H
#define PQCMCU_INTERNAL_FIPS202_H

#include <stdint.h>
#include <stddef.h>

#define PQCMCU_SHAKE128_RATE 168
#define PQCMCU_SHAKE256_RATE 136
#define PQCMCU_SHA3_224_RATE 144
#define PQCMCU_SHA3_256_RATE 136
#define PQCMCU_SHA3_384_RATE 104
#define PQCMCU_SHA3_512_RATE  72

/*
 * Keccak-f[1600] permutation, in-place on 25 little-endian 64-bit lanes.
 *
 * Exposed (rather than file-local) so a CPU-specific hand-tuned .S can
 * provide the symbol while the C body in fips202.c is #ifndef'd out under
 * PQCMCU_USE_ASM_KECCAK.  Same pattern as PQCMCU_USE_ASM_NTT for poly.c.
 */
void pqcmcu_keccak_f1600(uint64_t s[25]);

/* One-shot hashes. */
void pqcmcu_sha3_224(uint8_t out[28], const uint8_t *in, size_t inlen);
void pqcmcu_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen);
void pqcmcu_sha3_384(uint8_t out[48], const uint8_t *in, size_t inlen);
void pqcmcu_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen);

/* One-shot SHAKE XOFs. */
void pqcmcu_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void pqcmcu_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

/* Streaming SHAKE128 — required for Kyber matrix expansion.
 * Caller absorbs once, then squeezes blocks of PQCMCU_SHAKE128_RATE bytes. */
typedef struct {
    uint64_t s[25];
} pqcmcu_shake128_ctx;

void pqcmcu_shake128_absorb_once(pqcmcu_shake128_ctx *ctx,
                                const uint8_t *in, size_t inlen);
void pqcmcu_shake128_squeezeblocks(uint8_t *out, size_t nblocks,
                                  pqcmcu_shake128_ctx *ctx);

/* Streaming SHAKE256.  Supports two access patterns:
 *
 *   (a) One-shot absorb:
 *         pqcmcu_shake256_absorb_once(ctx, in, inlen);
 *         pqcmcu_shake256_squeezeblocks(out, nblocks, ctx);
 *
 *   (b) Incremental absorb (multiple input chunks):
 *         pqcmcu_shake256_init(ctx);
 *         pqcmcu_shake256_absorb(ctx, chunk1, len1);
 *         pqcmcu_shake256_absorb(ctx, chunk2, len2);
 *         ...
 *         pqcmcu_shake256_finalize(ctx);
 *         pqcmcu_shake256_squeezeblocks(out, nblocks, ctx);
 *
 * (b) is used by ML-DSA's mu computation, which streams tr || pre || msg
 * for arbitrary-length msg.  The partial-block buffer below holds at
 * most one rate-sized worth of pending bytes between absorb calls. */
typedef struct {
    uint64_t s[25];
    uint8_t  partial[PQCMCU_SHAKE256_RATE];
    size_t   partial_len;
} pqcmcu_shake256_ctx;

void pqcmcu_shake256_absorb_once(pqcmcu_shake256_ctx *ctx,
                                const uint8_t *in, size_t inlen);
void pqcmcu_shake256_init       (pqcmcu_shake256_ctx *ctx);
void pqcmcu_shake256_absorb     (pqcmcu_shake256_ctx *ctx,
                                const uint8_t *in, size_t inlen);
void pqcmcu_shake256_finalize   (pqcmcu_shake256_ctx *ctx);
void pqcmcu_shake256_squeezeblocks(uint8_t *out, size_t nblocks,
                                  pqcmcu_shake256_ctx *ctx);

#endif /* PQCMCU_INTERNAL_FIPS202_H */
