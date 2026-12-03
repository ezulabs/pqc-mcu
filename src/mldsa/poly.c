/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA polynomial operations (FIPS 204).
 *
 * Implementation per FIPS 204.  Bit-exact output equivalence with the
 * Dilithium reference (Public Domain) is verified by
 * `make verify-pq-crystals` over 10K randomized signatures per variant.
 *
 * Scope of this file:
 *   - NTT / inverse NTT (Cooley-Tukey, 7 layers, in-place)
 *   - basic coefficient arithmetic (add, sub, pointwise, reduce, caddq,
 *     shiftl, tomont)
 *   - bounds check (chknorm)
 *   - rounding primitives (power2round, decompose, make_hint, use_hint)
 *   - T0 / T1 packing (constant-D bit-packing — variant-independent)
 *
 * Out of scope (Phase 3): sampling (uniform / eta / gamma1 / challenge)
 * and variant-specific packing (z / w1 / eta).
 */

#include "pqcmcu/internal/mldsa/poly.h"
#include "pqcmcu/internal/mldsa/reduce.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"

#define N    PQCMCU_MLDSA_N
#define Q    PQCMCU_MLDSA_Q
#define D    PQCMCU_MLDSA_D

/* ====================================================================== *
 * NTT  (Cooley-Tukey, 7 layers, in-place)                                 *
 *                                                                         *
 * Maps a polynomial from standard order to its bit-reversed evaluation    *
 * representation.  Inner butterfly:                                       *
 *   t = (zeta · a[j+len]) · R^-1 mod q                                    *
 *   a[j+len] = a[j] - t                                                   *
 *   a[j]     = a[j] + t                                                   *
 *                                                                         *
 * Same structure as ML-KEM's NTT but operates on int32 coefficients and  *
 * uses the dilithium prime (q = 8380417, R = 2^32).                       *
 * ====================================================================== */
void pqcmcu_mldsa_poly_ntt(pqcmcu_mldsa_poly *a)
{
    unsigned int len, start, j, k = 0;
    int32_t zeta, t;

    for (len = 128; len > 0; len >>= 1) {
        for (start = 0; start < N; start = j + len) {
            zeta = pqcmcu_mldsa_zetas[++k];
            for (j = start; j < start + len; j++) {
                t = pqcmcu_mldsa_fqmul(zeta, a->coeffs[j + len]);
                a->coeffs[j + len] = a->coeffs[j] - t;
                a->coeffs[j]       = a->coeffs[j] + t;
            }
        }
    }
}

/* Inverse NTT, with Montgomery factor R · N^{-1} applied to each coeff.
 * Constant 41978 = 256^{-1} · 2^32 mod q (computed offline; matches the
 * pq-crystals dilithium reference). */
void pqcmcu_mldsa_poly_invntt_tomont(pqcmcu_mldsa_poly *a)
{
    const int32_t f = 41978;
    unsigned int start, len, j, k = N;
    int32_t t, zeta;

    for (len = 1; len < N; len <<= 1) {
        for (start = 0; start < N; start = j + len) {
            zeta = -pqcmcu_mldsa_zetas[--k];
            for (j = start; j < start + len; j++) {
                t = a->coeffs[j];
                a->coeffs[j]       = t + a->coeffs[j + len];
                a->coeffs[j + len] = t - a->coeffs[j + len];
                a->coeffs[j + len] = pqcmcu_mldsa_fqmul(zeta, a->coeffs[j + len]);
            }
        }
    }

    /* Final multiply by f = 256^{-1} · R mod q so the round trip leaves
     * each coefficient multiplied by R (Montgomery form). */
    for (j = 0; j < N; j++) {
        a->coeffs[j] = pqcmcu_mldsa_fqmul(f, a->coeffs[j]);
    }
}

/* ====================================================================== *
 * Coefficient arithmetic                                                  *
 * ====================================================================== */
void pqcmcu_mldsa_poly_add(pqcmcu_mldsa_poly *c,
                          const pqcmcu_mldsa_poly *a,
                          const pqcmcu_mldsa_poly *b)
{
    for (unsigned int i = 0; i < N; i++) {
        c->coeffs[i] = a->coeffs[i] + b->coeffs[i];
    }
}

void pqcmcu_mldsa_poly_sub(pqcmcu_mldsa_poly *c,
                          const pqcmcu_mldsa_poly *a,
                          const pqcmcu_mldsa_poly *b)
{
    for (unsigned int i = 0; i < N; i++) {
        c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
    }
}

void pqcmcu_mldsa_poly_pointwise_montgomery(pqcmcu_mldsa_poly *c,
                                           const pqcmcu_mldsa_poly *a,
                                           const pqcmcu_mldsa_poly *b)
{
    for (unsigned int i = 0; i < N; i++) {
        c->coeffs[i] = pqcmcu_mldsa_fqmul(a->coeffs[i], b->coeffs[i]);
    }
}

void pqcmcu_mldsa_poly_reduce(pqcmcu_mldsa_poly *a)
{
    for (unsigned int i = 0; i < N; i++) {
        a->coeffs[i] = pqcmcu_mldsa_reduce32(a->coeffs[i]);
    }
}

void pqcmcu_mldsa_poly_caddq(pqcmcu_mldsa_poly *a)
{
    for (unsigned int i = 0; i < N; i++) {
        a->coeffs[i] = pqcmcu_mldsa_caddq(a->coeffs[i]);
    }
}

void pqcmcu_mldsa_poly_shiftl(pqcmcu_mldsa_poly *a)
{
    for (unsigned int i = 0; i < N; i++) {
        a->coeffs[i] <<= D;
    }
}

/* ====================================================================== *
 * Bounds check                                                            *
 * Constant-time over the polynomial: never short-circuits, never branches *
 * on coefficient values.  Used to reject z and r0 in Sign — those reject  *
 * decisions are themselves public (they trigger rejection sampling), but  *
 * the inputs (z, r0) hold secret information so the comparison must not   *
 * leak more than the single accept/reject bit.                            *
 * ====================================================================== */
int pqcmcu_mldsa_poly_chknorm(const pqcmcu_mldsa_poly *a, int32_t B)
{
    int32_t t;
    int32_t acc = 0;

    /* B is assumed to be at most ~q/8 — well within int32. */
    if (B > (Q - 1) / 8) {
        return 1;
    }

    for (unsigned int i = 0; i < N; i++) {
        /* Absolute value, branchless:
         *   t = a[i] - ((((q-1)/2 - a[i]) >> 31) & 2*a[i])
         * Equivalent to |a[i]| if -(q-1)/2 < a[i] < (q-1)/2. */
        t  = a->coeffs[i] >> 31;
        t  = a->coeffs[i] - (t & 2 * a->coeffs[i]);
        /* acc |= 1 if t >= B */
        acc |= ((B - t - 1) >> 31) & 1;
    }
    return (int)acc;
}

/* ====================================================================== *
 * Rounding primitives                                                     *
 * Per-coefficient implementations folded into the poly-level loops; same  *
 * FIPS 204 Algorithms 35, 36, 39, 40.                                    *
 * ====================================================================== */

/* power2round: a = a1 * 2^D + a0, with a0 in (-2^{D-1}, 2^{D-1}].
 * a is expected to be in [0, q). */
static int32_t power2round_one(int32_t *a0, int32_t a)
{
    int32_t a1 = (a + (1 << (D - 1)) - 1) >> D;
    *a0 = a - (a1 << D);
    return a1;
}

void pqcmcu_mldsa_poly_power2round(pqcmcu_mldsa_poly *a1,
                                  pqcmcu_mldsa_poly *a0,
                                  const pqcmcu_mldsa_poly *a)
{
    for (unsigned int i = 0; i < N; i++) {
        a1->coeffs[i] = power2round_one(&a0->coeffs[i], a->coeffs[i]);
    }
}

/* decompose: a = a1 * (2*gamma2) + a0, with a0 in (-gamma2, gamma2] except
 * at the edge near q-1 where a1 is clamped and a0 absorbs the difference.
 * Two arithmetic paths: gamma2 = (q-1)/32 (used by ML-DSA-65/87) and
 * gamma2 = (q-1)/88 (used by ML-DSA-44).  Selected by the runtime gamma2
 * argument; the branch is constant per Sign/Verify call so prediction is
 * perfect, and the branch is on a public per-variant constant (not secret). */
static int32_t decompose_one(int32_t *a0, int32_t a, int32_t gamma2)
{
    int32_t a1 = (a + 127) >> 7;
    if (gamma2 == (Q - 1) / 32) {
        a1  = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {            /* gamma2 == (Q-1)/88 */
        a1  = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
    }
    *a0  = a - a1 * 2 * gamma2;
    *a0 -= (((Q - 1) / 2 - *a0) >> 31) & Q;
    return a1;
}

void pqcmcu_mldsa_poly_decompose(pqcmcu_mldsa_poly *a1,
                                pqcmcu_mldsa_poly *a0,
                                const pqcmcu_mldsa_poly *a,
                                int32_t gamma2)
{
    for (unsigned int i = 0; i < N; i++) {
        a1->coeffs[i] = decompose_one(&a0->coeffs[i], a->coeffs[i], gamma2);
    }
}

/* make_hint: 1 iff adding -a0 to a (and re-decomposing) would change the
 * high bits.  Uses the per-coefficient (a0, a1) the caller already
 * decomposed.  Matches FIPS 204 Algorithm 39. */
static unsigned int make_hint_one(int32_t a0, int32_t a1, int32_t gamma2)
{
    if (a0 >  gamma2 ||
        a0 < -gamma2 ||
        (a0 == -gamma2 && a1 != 0)) {
        return 1;
    }
    return 0;
}

unsigned int pqcmcu_mldsa_poly_make_hint(pqcmcu_mldsa_poly *h,
                                        const pqcmcu_mldsa_poly *a0,
                                        const pqcmcu_mldsa_poly *a1,
                                        int32_t gamma2)
{
    unsigned int s = 0;
    for (unsigned int i = 0; i < N; i++) {
        h->coeffs[i] = (int32_t)make_hint_one(a0->coeffs[i],
                                              a1->coeffs[i],
                                              gamma2);
        s += (unsigned int)h->coeffs[i];
    }
    return s;
}

/* use_hint: apply the hint to recover the corrected high-bits.
 * Branches on a0 sign and on a1 == clamp — these inputs derive from
 * PUBLIC values in Verify (z and h are in the signature), so the
 * branches do not leak secrets.  Matches FIPS 204 Algorithm 40. */
static int32_t use_hint_one(int32_t a, unsigned int hint, int32_t gamma2)
{
    int32_t a0;
    int32_t a1 = decompose_one(&a0, a, gamma2);
    if (hint == 0) return a1;

    if (gamma2 == (Q - 1) / 32) {
        if (a0 > 0) return (a1 + 1) & 15;
        else        return (a1 - 1) & 15;
    } else {            /* gamma2 == (Q-1)/88 */
        if (a0 > 0) return (a1 == 43) ?  0 : a1 + 1;
        else        return (a1 ==  0) ? 43 : a1 - 1;
    }
}

void pqcmcu_mldsa_poly_use_hint(pqcmcu_mldsa_poly *b,
                               const pqcmcu_mldsa_poly *a,
                               const pqcmcu_mldsa_poly *h,
                               int32_t gamma2)
{
    for (unsigned int i = 0; i < N; i++) {
        b->coeffs[i] = use_hint_one(a->coeffs[i],
                                    (unsigned int)h->coeffs[i],
                                    gamma2);
    }
}

/* ====================================================================== *
 * T0 / T1 bit-packing                                                     *
 *                                                                         *
 * After Power2Round on each coefficient of t:                             *
 *   t1 ∈ [0, 2^10)              — public (in pk), packed 10 bits/coeff    *
 *   t0 ∈ (-2^{D-1}, 2^{D-1}]    — secret (in sk), packed 13 bits/coeff    *
 *                                                                         *
 * t0 packing: each coefficient is offset by +2^{D-1} so it becomes a      *
 * non-negative 13-bit value, then bit-packed.  Unpacking subtracts the    *
 * offset to restore the signed form.                                      *
 * ====================================================================== */

/* Pack 8 signed-13-bit values into 13 bytes. */
void pqcmcu_mldsa_polyt0_pack(uint8_t *r, const pqcmcu_mldsa_poly *a)
{
    uint32_t t[8];
    for (unsigned int i = 0; i < N / 8; i++) {
        for (unsigned int j = 0; j < 8; j++) {
            t[j] = (uint32_t)((1 << (D - 1)) - a->coeffs[8 * i + j]);
        }
        r[13*i +  0] = (uint8_t)(t[0]);
        r[13*i +  1] = (uint8_t)(t[0] >> 8) | (uint8_t)(t[1] << 5);
        r[13*i +  2] = (uint8_t)(t[1] >> 3);
        r[13*i +  3] = (uint8_t)(t[1] >> 11) | (uint8_t)(t[2] << 2);
        r[13*i +  4] = (uint8_t)(t[2] >> 6) | (uint8_t)(t[3] << 7);
        r[13*i +  5] = (uint8_t)(t[3] >> 1);
        r[13*i +  6] = (uint8_t)(t[3] >> 9) | (uint8_t)(t[4] << 4);
        r[13*i +  7] = (uint8_t)(t[4] >> 4);
        r[13*i +  8] = (uint8_t)(t[4] >> 12) | (uint8_t)(t[5] << 1);
        r[13*i +  9] = (uint8_t)(t[5] >> 7) | (uint8_t)(t[6] << 6);
        r[13*i + 10] = (uint8_t)(t[6] >> 2);
        r[13*i + 11] = (uint8_t)(t[6] >> 10) | (uint8_t)(t[7] << 3);
        r[13*i + 12] = (uint8_t)(t[7] >> 5);
    }
}

void pqcmcu_mldsa_polyt0_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a)
{
    for (unsigned int i = 0; i < N / 8; i++) {
        r->coeffs[8*i + 0]  =  a[13*i + 0];
        r->coeffs[8*i + 0] |= (int32_t)a[13*i + 1] << 8;
        r->coeffs[8*i + 0] &= 0x1FFF;

        r->coeffs[8*i + 1]  =  a[13*i + 1] >> 5;
        r->coeffs[8*i + 1] |= (int32_t)a[13*i + 2] << 3;
        r->coeffs[8*i + 1] |= (int32_t)a[13*i + 3] << 11;
        r->coeffs[8*i + 1] &= 0x1FFF;

        r->coeffs[8*i + 2]  =  a[13*i + 3] >> 2;
        r->coeffs[8*i + 2] |= (int32_t)a[13*i + 4] << 6;
        r->coeffs[8*i + 2] &= 0x1FFF;

        r->coeffs[8*i + 3]  =  a[13*i + 4] >> 7;
        r->coeffs[8*i + 3] |= (int32_t)a[13*i + 5] << 1;
        r->coeffs[8*i + 3] |= (int32_t)a[13*i + 6] << 9;
        r->coeffs[8*i + 3] &= 0x1FFF;

        r->coeffs[8*i + 4]  =  a[13*i + 6] >> 4;
        r->coeffs[8*i + 4] |= (int32_t)a[13*i + 7] << 4;
        r->coeffs[8*i + 4] |= (int32_t)a[13*i + 8] << 12;
        r->coeffs[8*i + 4] &= 0x1FFF;

        r->coeffs[8*i + 5]  =  a[13*i + 8] >> 1;
        r->coeffs[8*i + 5] |= (int32_t)a[13*i + 9] << 7;
        r->coeffs[8*i + 5] &= 0x1FFF;

        r->coeffs[8*i + 6]  =  a[13*i + 9] >> 6;
        r->coeffs[8*i + 6] |= (int32_t)a[13*i + 10] << 2;
        r->coeffs[8*i + 6] |= (int32_t)a[13*i + 11] << 10;
        r->coeffs[8*i + 6] &= 0x1FFF;

        r->coeffs[8*i + 7]  =  a[13*i + 11] >> 3;
        r->coeffs[8*i + 7] |= (int32_t)a[13*i + 12] << 5;
        r->coeffs[8*i + 7] &= 0x1FFF;

        /* Restore signed representative: x in [0, 2^13) → (x - 2^{D-1}) */
        for (unsigned int j = 0; j < 8; j++) {
            r->coeffs[8*i + j] = (1 << (D - 1)) - r->coeffs[8*i + j];
        }
    }
}

/* Pack 4 values (each in [0, 2^10)) into 5 bytes. */
void pqcmcu_mldsa_polyt1_pack(uint8_t *r, const pqcmcu_mldsa_poly *a)
{
    for (unsigned int i = 0; i < N / 4; i++) {
        r[5*i + 0] = (uint8_t)(a->coeffs[4*i + 0]);
        r[5*i + 1] = (uint8_t)(a->coeffs[4*i + 0] >> 8) | (uint8_t)(a->coeffs[4*i + 1] << 2);
        r[5*i + 2] = (uint8_t)(a->coeffs[4*i + 1] >> 6) | (uint8_t)(a->coeffs[4*i + 2] << 4);
        r[5*i + 3] = (uint8_t)(a->coeffs[4*i + 2] >> 4) | (uint8_t)(a->coeffs[4*i + 3] << 6);
        r[5*i + 4] = (uint8_t)(a->coeffs[4*i + 3] >> 2);
    }
}

void pqcmcu_mldsa_polyt1_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a)
{
    for (unsigned int i = 0; i < N / 4; i++) {
        r->coeffs[4*i + 0] = ((a[5*i + 0] >> 0) | ((int32_t)a[5*i + 1] << 8)) & 0x3FF;
        r->coeffs[4*i + 1] = ((a[5*i + 1] >> 2) | ((int32_t)a[5*i + 2] << 6)) & 0x3FF;
        r->coeffs[4*i + 2] = ((a[5*i + 2] >> 4) | ((int32_t)a[5*i + 3] << 4)) & 0x3FF;
        r->coeffs[4*i + 3] = ((a[5*i + 3] >> 6) | ((int32_t)a[5*i + 4] << 2)) & 0x3FF;
    }
}

/* ====================================================================== *
 * Sampling (FIPS 204 §7 — RejNTTPoly, RejBoundedPoly, ExpandMask,         *
 * SampleInBall)                                                           *
 *                                                                         *
 * All four samplers are deterministic in (seed, nonce).  The rejection-   *
 * based samplers run until N coefficients have been accepted; in the      *
 * very rare case the squeezed bytes underflow before that, more SHAKE     *
 * blocks are squeezed.  Worst-case extra blocks are statistically         *
 * bounded and never affect correctness, only runtime.                     *
 * ====================================================================== */

/* RejNTTPoly: rejection sample 23-bit candidates from SHAKE128(seed||nonce),
 * accept if < q.  Used to populate matrix A entries (one per (i, j)). */
void pqcmcu_mldsa_poly_uniform(pqcmcu_mldsa_poly *a,
                              const uint8_t seed[PQCMCU_MLDSA_SEEDBYTES],
                              uint16_t nonce)
{
    pqcmcu_shake128_ctx ctx;
    uint8_t in[PQCMCU_MLDSA_SEEDBYTES + 2];
    uint8_t buf[PQCMCU_SHAKE128_RATE];

    pqcmcu_memcpy(in, seed, PQCMCU_MLDSA_SEEDBYTES);
    in[PQCMCU_MLDSA_SEEDBYTES + 0] = (uint8_t)(nonce);
    in[PQCMCU_MLDSA_SEEDBYTES + 1] = (uint8_t)(nonce >> 8);
    pqcmcu_shake128_absorb_once(&ctx, in, sizeof(in));

    unsigned int ctr = 0;
    while (ctr < N) {
        pqcmcu_shake128_squeezeblocks(buf, 1, &ctx);
        unsigned int pos = 0;
        while (ctr < N && pos + 3 <= PQCMCU_SHAKE128_RATE) {
            uint32_t t = (uint32_t)buf[pos] |
                         ((uint32_t)buf[pos + 1] << 8) |
                         ((uint32_t)buf[pos + 2] << 16);
            t &= 0x7FFFFF;     /* mask to 23 bits */
            pos += 3;
            if (t < (uint32_t)Q) {
                a->coeffs[ctr++] = (int32_t)t;
            }
        }
    }
}

/* RejBoundedPoly: rejection-sample 4-bit (eta=2) or 4-bit (eta=4) nibbles
 * from SHAKE256(rhoprime||nonce); map to [-eta, eta]. */
void pqcmcu_mldsa_poly_uniform_eta(pqcmcu_mldsa_poly *a,
                                  const uint8_t seed[PQCMCU_MLDSA_CRHBYTES],
                                  uint16_t nonce,
                                  int32_t eta)
{
    pqcmcu_shake256_ctx ctx;
    uint8_t in[PQCMCU_MLDSA_CRHBYTES + 2];
    uint8_t buf[PQCMCU_SHAKE256_RATE];

    pqcmcu_memcpy(in, seed, PQCMCU_MLDSA_CRHBYTES);
    in[PQCMCU_MLDSA_CRHBYTES + 0] = (uint8_t)(nonce);
    in[PQCMCU_MLDSA_CRHBYTES + 1] = (uint8_t)(nonce >> 8);
    pqcmcu_shake256_absorb_once(&ctx, in, sizeof(in));

    unsigned int ctr = 0;
    while (ctr < N) {
        pqcmcu_shake256_squeezeblocks(buf, 1, &ctx);
        unsigned int pos = 0;
        while (ctr < N && pos < PQCMCU_SHAKE256_RATE) {
            uint32_t t0 = buf[pos] & 0x0F;
            uint32_t t1 = buf[pos] >> 4;
            pos++;
            if (eta == 2) {
                /* Accept t in {0..14}, map via 2 - (t mod 5).  Range: [-2, 2]. */
                if (t0 < 15) {
                    a->coeffs[ctr++] = 2 - (int32_t)(t0 - (((205 * t0) >> 10) * 5));
                    if (ctr >= N) break;
                }
                if (t1 < 15) {
                    a->coeffs[ctr++] = 2 - (int32_t)(t1 - (((205 * t1) >> 10) * 5));
                }
            } else {  /* eta == 4 */
                if (t0 < 9) a->coeffs[ctr++] = 4 - (int32_t)t0;
                if (ctr >= N) break;
                if (t1 < 9) a->coeffs[ctr++] = 4 - (int32_t)t1;
            }
        }
    }
}

/* ExpandMask: sample y with coefficients in (-gamma1, gamma1].
 * gamma1=2^17: 18-bit unsigned offsets, then subtract gamma1.
 * gamma1=2^19: 20-bit unsigned offsets, then subtract gamma1. */
void pqcmcu_mldsa_poly_uniform_gamma1(pqcmcu_mldsa_poly *a,
                                     const uint8_t seed[PQCMCU_MLDSA_CRHBYTES],
                                     uint16_t nonce,
                                     int32_t gamma1)
{
    pqcmcu_shake256_ctx ctx;
    uint8_t in[PQCMCU_MLDSA_CRHBYTES + 2];

    pqcmcu_memcpy(in, seed, PQCMCU_MLDSA_CRHBYTES);
    in[PQCMCU_MLDSA_CRHBYTES + 0] = (uint8_t)(nonce);
    in[PQCMCU_MLDSA_CRHBYTES + 1] = (uint8_t)(nonce >> 8);
    pqcmcu_shake256_absorb_once(&ctx, in, sizeof(in));

    if (gamma1 == (1L << 17)) {
        /* 256 * 18 / 8 = 576 bytes = 4 SHAKE256 blocks (4·136 = 544; we use 5). */
        uint8_t buf[5 * PQCMCU_SHAKE256_RATE];   /* 680 bytes; first 576 used */
        pqcmcu_shake256_squeezeblocks(buf, 5, &ctx);
        for (unsigned int i = 0; i < N / 4; i++) {
            uint32_t t0 = (uint32_t)buf[9*i + 0];
            t0 |= (uint32_t)buf[9*i + 1] << 8;
            t0 |= (uint32_t)buf[9*i + 2] << 16;
            t0 &= 0x3FFFF;
            uint32_t t1 = (uint32_t)buf[9*i + 2] >> 2;
            t1 |= (uint32_t)buf[9*i + 3] << 6;
            t1 |= (uint32_t)buf[9*i + 4] << 14;
            t1 &= 0x3FFFF;
            uint32_t t2 = (uint32_t)buf[9*i + 4] >> 4;
            t2 |= (uint32_t)buf[9*i + 5] << 4;
            t2 |= (uint32_t)buf[9*i + 6] << 12;
            t2 &= 0x3FFFF;
            uint32_t t3 = (uint32_t)buf[9*i + 6] >> 6;
            t3 |= (uint32_t)buf[9*i + 7] << 2;
            t3 |= (uint32_t)buf[9*i + 8] << 10;
            t3 &= 0x3FFFF;
            a->coeffs[4*i + 0] = gamma1 - (int32_t)t0;
            a->coeffs[4*i + 1] = gamma1 - (int32_t)t1;
            a->coeffs[4*i + 2] = gamma1 - (int32_t)t2;
            a->coeffs[4*i + 3] = gamma1 - (int32_t)t3;
        }
    } else {  /* gamma1 == 1<<19 */
        /* 256 * 20 / 8 = 640 bytes = 5 SHAKE256 blocks. */
        uint8_t buf[5 * PQCMCU_SHAKE256_RATE];
        pqcmcu_shake256_squeezeblocks(buf, 5, &ctx);
        for (unsigned int i = 0; i < N / 2; i++) {
            uint32_t t0 = (uint32_t)buf[5*i + 0];
            t0 |= (uint32_t)buf[5*i + 1] << 8;
            t0 |= (uint32_t)buf[5*i + 2] << 16;
            t0 &= 0xFFFFF;
            uint32_t t1 = (uint32_t)buf[5*i + 2] >> 4;
            t1 |= (uint32_t)buf[5*i + 3] << 4;
            t1 |= (uint32_t)buf[5*i + 4] << 12;
            t1 &= 0xFFFFF;
            a->coeffs[2*i + 0] = gamma1 - (int32_t)t0;
            a->coeffs[2*i + 1] = gamma1 - (int32_t)t1;
        }
    }
}

/* SampleInBall: produce c with Hamming weight tau, values in {-1, 0, 1}.
 * Algorithm: shake256(c_tilde) → 8 sign bytes + a stream of position bytes;
 * the Fisher-Yates-like swap fills positions N-TAU..N-1 with ±1. */
void pqcmcu_mldsa_poly_challenge(pqcmcu_mldsa_poly *c,
                                const uint8_t *seed, size_t seedlen,
                                unsigned int tau)
{
    pqcmcu_shake256_ctx ctx;
    uint8_t buf[PQCMCU_SHAKE256_RATE];

    pqcmcu_shake256_absorb_once(&ctx, seed, seedlen);
    pqcmcu_shake256_squeezeblocks(buf, 1, &ctx);

    uint64_t signs = 0;
    for (unsigned int i = 0; i < 8; i++) {
        signs |= (uint64_t)buf[i] << (8 * i);
    }
    unsigned int pos = 8;

    for (unsigned int i = 0; i < N; i++) c->coeffs[i] = 0;
    for (unsigned int i = N - tau; i < N; i++) {
        unsigned int b;
        do {
            if (pos >= PQCMCU_SHAKE256_RATE) {
                pqcmcu_shake256_squeezeblocks(buf, 1, &ctx);
                pos = 0;
            }
            b = buf[pos++];
        } while (b > i);

        c->coeffs[i] = c->coeffs[b];
        c->coeffs[b] = 1 - 2 * (int32_t)(signs & 1);
        signs >>= 1;
    }
}

/* ====================================================================== *
 * Variant-specific bit-packing                                            *
 *                                                                         *
 * eta-pack:    3 bits/coeff (eta=2) or 4 bits/coeff (eta=4)               *
 * z-pack:      18 bits/coeff (gamma1=2^17) or 20 bits/coeff (gamma1=2^19) *
 * w1-pack:     6 bits/coeff (gamma2=(q-1)/88) or 4 bits (gamma2=(q-1)/32) *
 *                                                                         *
 * For pack: input is in the appropriate offset form expected by the spec  *
 * (e.g., eta-pack expects coeffs in (-eta, eta], internally offsets by    *
 * eta).  For unpack: emits the canonical signed form.                     *
 * ====================================================================== */
void pqcmcu_mldsa_polyeta_pack(uint8_t *r, const pqcmcu_mldsa_poly *a, int32_t eta)
{
    uint8_t t[8];
    if (eta == 2) {
        /* 3 bits/coeff: 8 coeffs → 3 bytes. */
        for (unsigned int i = 0; i < N / 8; i++) {
            for (unsigned int j = 0; j < 8; j++) {
                t[j] = (uint8_t)(eta - a->coeffs[8*i + j]);
            }
            r[3*i + 0] = (uint8_t)((t[0] >> 0) | (t[1] << 3) | (t[2] << 6));
            r[3*i + 1] = (uint8_t)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
            r[3*i + 2] = (uint8_t)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
        }
    } else {            /* eta == 4 */
        /* 4 bits/coeff: 2 coeffs → 1 byte. */
        for (unsigned int i = 0; i < N / 2; i++) {
            t[0] = (uint8_t)(eta - a->coeffs[2*i + 0]);
            t[1] = (uint8_t)(eta - a->coeffs[2*i + 1]);
            r[i] = (uint8_t)(t[0] | (t[1] << 4));
        }
    }
}

void pqcmcu_mldsa_polyeta_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a, int32_t eta)
{
    if (eta == 2) {
        for (unsigned int i = 0; i < N / 8; i++) {
            r->coeffs[8*i + 0] = (a[3*i + 0] >> 0) & 7;
            r->coeffs[8*i + 1] = (a[3*i + 0] >> 3) & 7;
            r->coeffs[8*i + 2] = ((a[3*i + 0] >> 6) | (a[3*i + 1] << 2)) & 7;
            r->coeffs[8*i + 3] = (a[3*i + 1] >> 1) & 7;
            r->coeffs[8*i + 4] = (a[3*i + 1] >> 4) & 7;
            r->coeffs[8*i + 5] = ((a[3*i + 1] >> 7) | (a[3*i + 2] << 1)) & 7;
            r->coeffs[8*i + 6] = (a[3*i + 2] >> 2) & 7;
            r->coeffs[8*i + 7] = (a[3*i + 2] >> 5) & 7;
            for (unsigned int j = 0; j < 8; j++) {
                r->coeffs[8*i + j] = eta - r->coeffs[8*i + j];
            }
        }
    } else {            /* eta == 4 */
        for (unsigned int i = 0; i < N / 2; i++) {
            r->coeffs[2*i + 0] = eta - (int32_t)(a[i] & 0x0F);
            r->coeffs[2*i + 1] = eta - (int32_t)(a[i] >> 4);
        }
    }
}

void pqcmcu_mldsa_polyz_pack(uint8_t *r, const pqcmcu_mldsa_poly *a, int32_t gamma1)
{
    uint32_t t[4];
    if (gamma1 == (1L << 17)) {
        /* 18 bits/coeff: 4 coeffs → 9 bytes. */
        for (unsigned int i = 0; i < N / 4; i++) {
            for (unsigned int j = 0; j < 4; j++) {
                t[j] = (uint32_t)(gamma1 - a->coeffs[4*i + j]);
            }
            r[9*i + 0] = (uint8_t)(t[0]);
            r[9*i + 1] = (uint8_t)(t[0] >> 8);
            r[9*i + 2] = (uint8_t)(t[0] >> 16) | (uint8_t)(t[1] << 2);
            r[9*i + 3] = (uint8_t)(t[1] >> 6);
            r[9*i + 4] = (uint8_t)(t[1] >> 14) | (uint8_t)(t[2] << 4);
            r[9*i + 5] = (uint8_t)(t[2] >> 4);
            r[9*i + 6] = (uint8_t)(t[2] >> 12) | (uint8_t)(t[3] << 6);
            r[9*i + 7] = (uint8_t)(t[3] >> 2);
            r[9*i + 8] = (uint8_t)(t[3] >> 10);
        }
    } else {            /* gamma1 == 1<<19 */
        /* 20 bits/coeff: 2 coeffs → 5 bytes. */
        for (unsigned int i = 0; i < N / 2; i++) {
            t[0] = (uint32_t)(gamma1 - a->coeffs[2*i + 0]);
            t[1] = (uint32_t)(gamma1 - a->coeffs[2*i + 1]);
            r[5*i + 0] = (uint8_t)(t[0]);
            r[5*i + 1] = (uint8_t)(t[0] >> 8);
            r[5*i + 2] = (uint8_t)(t[0] >> 16) | (uint8_t)(t[1] << 4);
            r[5*i + 3] = (uint8_t)(t[1] >> 4);
            r[5*i + 4] = (uint8_t)(t[1] >> 12);
        }
    }
}

void pqcmcu_mldsa_polyz_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a, int32_t gamma1)
{
    if (gamma1 == (1L << 17)) {
        for (unsigned int i = 0; i < N / 4; i++) {
            int32_t t0 = (int32_t)((uint32_t)a[9*i + 0]
                                  | ((uint32_t)a[9*i + 1] << 8)
                                  | ((uint32_t)a[9*i + 2] << 16)) & 0x3FFFF;
            int32_t t1 = (int32_t)(((uint32_t)a[9*i + 2] >> 2)
                                  | ((uint32_t)a[9*i + 3] << 6)
                                  | ((uint32_t)a[9*i + 4] << 14)) & 0x3FFFF;
            int32_t t2 = (int32_t)(((uint32_t)a[9*i + 4] >> 4)
                                  | ((uint32_t)a[9*i + 5] << 4)
                                  | ((uint32_t)a[9*i + 6] << 12)) & 0x3FFFF;
            int32_t t3 = (int32_t)(((uint32_t)a[9*i + 6] >> 6)
                                  | ((uint32_t)a[9*i + 7] << 2)
                                  | ((uint32_t)a[9*i + 8] << 10)) & 0x3FFFF;
            r->coeffs[4*i + 0] = gamma1 - t0;
            r->coeffs[4*i + 1] = gamma1 - t1;
            r->coeffs[4*i + 2] = gamma1 - t2;
            r->coeffs[4*i + 3] = gamma1 - t3;
        }
    } else {            /* gamma1 == 1<<19 */
        for (unsigned int i = 0; i < N / 2; i++) {
            int32_t t0 = (int32_t)((uint32_t)a[5*i + 0]
                                  | ((uint32_t)a[5*i + 1] << 8)
                                  | ((uint32_t)a[5*i + 2] << 16)) & 0xFFFFF;
            int32_t t1 = (int32_t)(((uint32_t)a[5*i + 2] >> 4)
                                  | ((uint32_t)a[5*i + 3] << 4)
                                  | ((uint32_t)a[5*i + 4] << 12)) & 0xFFFFF;
            r->coeffs[2*i + 0] = gamma1 - t0;
            r->coeffs[2*i + 1] = gamma1 - t1;
        }
    }
}

void pqcmcu_mldsa_polyw1_pack(uint8_t *r, const pqcmcu_mldsa_poly *a, int32_t gamma2)
{
    if (gamma2 == (Q - 1) / 88) {
        /* 6 bits/coeff: 4 coeffs → 3 bytes. */
        for (unsigned int i = 0; i < N / 4; i++) {
            r[3*i + 0] = (uint8_t)(a->coeffs[4*i + 0]) | (uint8_t)(a->coeffs[4*i + 1] << 6);
            r[3*i + 1] = (uint8_t)(a->coeffs[4*i + 1] >> 2) | (uint8_t)(a->coeffs[4*i + 2] << 4);
            r[3*i + 2] = (uint8_t)(a->coeffs[4*i + 2] >> 4) | (uint8_t)(a->coeffs[4*i + 3] << 2);
        }
    } else {            /* gamma2 == (Q-1)/32 */
        /* 4 bits/coeff: 2 coeffs → 1 byte. */
        for (unsigned int i = 0; i < N / 2; i++) {
            r[i] = (uint8_t)(a->coeffs[2*i + 0]) | (uint8_t)(a->coeffs[2*i + 1] << 4);
        }
    }
}
