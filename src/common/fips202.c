/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * FIPS 202: Keccak-f[1600] permutation, SHA3-256/512, SHAKE128/256.
 *
 * Compact reference-style implementation. Constant-time and free of
 * data-dependent branches/memory access. Cortex-M0 friendly: only
 * 32-bit ops on 64-bit lanes, no UMULL needed.
 */

#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"

#define NROUNDS 24
#define ROL64(a, offset) (((a) << (offset)) ^ ((a) >> (64 - (offset))))

/*
 * Round constants shared by the C and ASM Keccak paths.  Public so the
 * hand-tuned .S can link to it via `.extern pqcmcu_keccak_rc`; a single
 * table also prevents the two paths from silently diverging.
 */
const uint64_t pqcmcu_keccak_rc[NROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL,
};

static uint64_t load64(const uint8_t *x)
{
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) r |= (uint64_t)x[i] << (8 * i);
    return r;
}

static void store64(uint8_t *x, uint64_t u)
{
    for (int i = 0; i < 8; i++) x[i] = (uint8_t)(u >> (8 * i));
}

/*
 * Keccak-f[1600] core permutation, in-place on 25 lanes.
 * The hand-tuned Thumb-2 .S provides this symbol under PQCMCU_USE_ASM_KECCAK
 * (Makefile auto-sets this for `make qemu-m3 ASM=1` and `make qemu-m4 ASM=1`).
 */
#ifndef PQCMCU_USE_ASM_KECCAK
void pqcmcu_keccak_f1600(uint64_t s[25])
{
    for (int round = 0; round < NROUNDS; round++) {
        uint64_t bc[5], t;

        /* Theta */
        bc[0] = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
        bc[1] = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
        bc[2] = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
        bc[3] = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
        bc[4] = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];

        for (int x = 0; x < 5; x++) {
            t = bc[(x + 4) % 5] ^ ROL64(bc[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) s[y + x] ^= t;
        }

        /* Rho + Pi (interleaved) */
        t = s[1];
        uint64_t tmp;
        int x_idx = 1, y_idx = 0;
        for (int i = 0; i < 24; i++) {
            int new_x = y_idx;
            int new_y = (2 * x_idx + 3 * y_idx) % 5;
            int idx = new_x + 5 * new_y;
            int r = ((i + 1) * (i + 2) / 2) % 64;
            tmp = s[idx];
            s[idx] = ROL64(t, r);
            t = tmp;
            x_idx = new_x;
            y_idx = new_y;
        }

        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            uint64_t l0 = s[j + 0], l1 = s[j + 1], l2 = s[j + 2],
                     l3 = s[j + 3], l4 = s[j + 4];
            s[j + 0] = l0 ^ ((~l1) & l2);
            s[j + 1] = l1 ^ ((~l2) & l3);
            s[j + 2] = l2 ^ ((~l3) & l4);
            s[j + 3] = l3 ^ ((~l4) & l0);
            s[j + 4] = l4 ^ ((~l0) & l1);
        }

        /* Iota */
        s[0] ^= pqcmcu_keccak_rc[round];
    }
}
#endif /* !PQCMCU_USE_ASM_KECCAK */

/* Generic sponge: absorb full blocks, then pad with domain byte. */
static void keccak_absorb(uint64_t s[25], size_t rate,
                          const uint8_t *in, size_t inlen,
                          uint8_t domain_byte)
{
    pqcmcu_memset(s, 0, sizeof(uint64_t) * 25);

    while (inlen >= rate) {
        for (size_t i = 0; i < rate / 8; i++) {
            s[i] ^= load64(in + 8 * i);
        }
        pqcmcu_keccak_f1600(s);
        in += rate;
        inlen -= rate;
    }

    /* Final partial block + padding */
    uint8_t t[200] = {0};
    pqcmcu_memcpy(t, in, inlen);
    t[inlen] = domain_byte;
    t[rate - 1] |= 0x80;
    for (size_t i = 0; i < rate / 8; i++) {
        s[i] ^= load64(t + 8 * i);
    }
}

static void keccak_squeezeblocks(uint8_t *out, size_t nblocks,
                                 uint64_t s[25], size_t rate)
{
    while (nblocks > 0) {
        pqcmcu_keccak_f1600(s);
        for (size_t i = 0; i < rate / 8; i++) {
            store64(out + 8 * i, s[i]);
        }
        out += rate;
        nblocks--;
    }
}

/* SHA3-224: rate 144, output 28 bytes, domain 0x06. */
void pqcmcu_sha3_224(uint8_t out[28], const uint8_t *in, size_t inlen)
{
    uint64_t s[25];
    keccak_absorb(s, PQCMCU_SHA3_224_RATE, in, inlen, 0x06);
    pqcmcu_keccak_f1600(s);
    /* 28 bytes = 3 full uint64 + 4 bytes. */
    for (int i = 0; i < 3; i++) store64(out + 8 * i, s[i]);
    uint8_t tail[8];
    store64(tail, s[3]);
    for (int i = 0; i < 4; i++) out[24 + i] = tail[i];
}

/* SHA3-256: rate 136, output 32 bytes, domain 0x06. */
void pqcmcu_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen)
{
    uint64_t s[25];
    keccak_absorb(s, PQCMCU_SHA3_256_RATE, in, inlen, 0x06);
    pqcmcu_keccak_f1600(s);
    for (int i = 0; i < 4; i++) store64(out + 8 * i, s[i]);
}

/* SHA3-384: rate 104, output 48 bytes, domain 0x06. */
void pqcmcu_sha3_384(uint8_t out[48], const uint8_t *in, size_t inlen)
{
    uint64_t s[25];
    keccak_absorb(s, PQCMCU_SHA3_384_RATE, in, inlen, 0x06);
    pqcmcu_keccak_f1600(s);
    for (int i = 0; i < 6; i++) store64(out + 8 * i, s[i]);
}

/* SHA3-512: rate 72, output 64 bytes, domain 0x06. */
void pqcmcu_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen)
{
    uint64_t s[25];
    keccak_absorb(s, PQCMCU_SHA3_512_RATE, in, inlen, 0x06);
    pqcmcu_keccak_f1600(s);
    for (int i = 0; i < 8; i++) store64(out + 8 * i, s[i]);
}

/* Generic SHAKE one-shot. */
static void shake_oneshot(uint8_t *out, size_t outlen,
                          const uint8_t *in, size_t inlen,
                          size_t rate)
{
    uint64_t s[25];
    keccak_absorb(s, rate, in, inlen, 0x1f);

    while (outlen >= rate) {
        pqcmcu_keccak_f1600(s);
        for (size_t i = 0; i < rate / 8; i++) store64(out + 8 * i, s[i]);
        out += rate;
        outlen -= rate;
    }
    if (outlen > 0) {
        pqcmcu_keccak_f1600(s);
        uint8_t tail[200];
        for (size_t i = 0; i < rate / 8; i++) store64(tail + 8 * i, s[i]);
        pqcmcu_memcpy(out, tail, outlen);
    }
}

void pqcmcu_shake128(uint8_t *out, size_t outlen,
                    const uint8_t *in, size_t inlen)
{
    shake_oneshot(out, outlen, in, inlen, PQCMCU_SHAKE128_RATE);
}

void pqcmcu_shake256(uint8_t *out, size_t outlen,
                    const uint8_t *in, size_t inlen)
{
    shake_oneshot(out, outlen, in, inlen, PQCMCU_SHAKE256_RATE);
}

/* Streaming SHAKE128 for Kyber matrix expansion. */
void pqcmcu_shake128_absorb_once(pqcmcu_shake128_ctx *ctx,
                                const uint8_t *in, size_t inlen)
{
    keccak_absorb(ctx->s, PQCMCU_SHAKE128_RATE, in, inlen, 0x1f);
}

void pqcmcu_shake128_squeezeblocks(uint8_t *out, size_t nblocks,
                                  pqcmcu_shake128_ctx *ctx)
{
    keccak_squeezeblocks(out, nblocks, ctx->s, PQCMCU_SHAKE128_RATE);
}

/* SHAKE256, one-shot absorb (used by sampling routines with fixed-size input). */
void pqcmcu_shake256_absorb_once(pqcmcu_shake256_ctx *ctx,
                                const uint8_t *in, size_t inlen)
{
    keccak_absorb(ctx->s, PQCMCU_SHAKE256_RATE, in, inlen, 0x1f);
    ctx->partial_len = 0;
}

void pqcmcu_shake256_squeezeblocks(uint8_t *out, size_t nblocks,
                                  pqcmcu_shake256_ctx *ctx)
{
    keccak_squeezeblocks(out, nblocks, ctx->s, PQCMCU_SHAKE256_RATE);
}

/* SHAKE256 incremental absorb — used for arbitrary-length mu inputs
 * (tr || pre || msg) in ML-DSA Sign / Verify.  Pending bytes that don't
 * complete a rate-sized block stay in ctx->partial until either another
 * absorb fills the block or finalize() pads the tail. */
void pqcmcu_shake256_init(pqcmcu_shake256_ctx *ctx)
{
    pqcmcu_memset(ctx->s, 0, sizeof(ctx->s));
    ctx->partial_len = 0;
}

void pqcmcu_shake256_absorb(pqcmcu_shake256_ctx *ctx,
                           const uint8_t *in, size_t inlen)
{
    /* Fill the partial-block buffer first if it's non-empty. */
    if (ctx->partial_len > 0) {
        size_t need = PQCMCU_SHAKE256_RATE - ctx->partial_len;
        size_t take = (inlen < need) ? inlen : need;
        pqcmcu_memcpy(ctx->partial + ctx->partial_len, in, take);
        ctx->partial_len += take;
        in    += take;
        inlen -= take;
        if (ctx->partial_len == PQCMCU_SHAKE256_RATE) {
            for (size_t i = 0; i < PQCMCU_SHAKE256_RATE / 8; i++) {
                ctx->s[i] ^= load64(ctx->partial + 8 * i);
            }
            pqcmcu_keccak_f1600(ctx->s);
            ctx->partial_len = 0;
        }
    }
    /* Absorb full blocks directly. */
    while (inlen >= PQCMCU_SHAKE256_RATE) {
        for (size_t i = 0; i < PQCMCU_SHAKE256_RATE / 8; i++) {
            ctx->s[i] ^= load64(in + 8 * i);
        }
        pqcmcu_keccak_f1600(ctx->s);
        in    += PQCMCU_SHAKE256_RATE;
        inlen -= PQCMCU_SHAKE256_RATE;
    }
    /* Stash any leftover into the partial buffer for next call. */
    if (inlen > 0) {
        pqcmcu_memcpy(ctx->partial, in, inlen);
        ctx->partial_len = inlen;
    }
}

void pqcmcu_shake256_finalize(pqcmcu_shake256_ctx *ctx)
{
    /* Pad the current partial block with the SHAKE 0x1F domain byte and
     * the 0x80 end-of-message bit (Keccak pad10*1 rule), then XOR into
     * the state.  The pad bytes between domain and end are implicit zeros. */
    uint8_t t[PQCMCU_SHAKE256_RATE] = {0};
    pqcmcu_memcpy(t, ctx->partial, ctx->partial_len);
    t[ctx->partial_len] = 0x1F;
    t[PQCMCU_SHAKE256_RATE - 1] |= 0x80;
    for (size_t i = 0; i < PQCMCU_SHAKE256_RATE / 8; i++) {
        ctx->s[i] ^= load64(t + 8 * i);
    }
    ctx->partial_len = 0;
}
