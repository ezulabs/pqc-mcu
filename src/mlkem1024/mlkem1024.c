/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-KEM-1024 (FIPS 203 security level 5) — single-file implementation.
 *
 * Differences from ML-KEM-768:
 *   - K = 4  (matrix is 4x4)
 *   - DU = 11 (was 10)
 *   - DV = 5 (was 4)
 *   - Uses pqcmcu_poly_compress_du11/du11 and dv5/dv5 helpers
 *
 * Memory-efficient matrix sampling:
 *   keypair and enc generate the public matrix one *row* at a time,
 *   perform the immediate multiply-accumulate against the secret vector,
 *   then discard.  Keeps peak stack under 6 KB (vs ~14 KB for full A
 *   matrix storage).
 *
 * Reuses the parameter-independent layers (NTT, basemul, poly serialization,
 * fips202, reduce, ct) from src/mlkem512/ and src/common/.
 */

#include "pqcmcu/mlkem1024.h"
#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/reduce.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"
#include "pqcmcu/internal/ct.h"

#define K1024           4
#define SYMBYTES        32
#define POLYBYTES       384
#define POLYVECBYTES    (K1024 * POLYBYTES)              /* 1536 */
#define POLYCOMP_DV5    160
#define POLYVECCOMP_DU11 (K1024 * 352)                   /* 1408 */
#define INDCPA_PKBYTES  (POLYVECBYTES + SYMBYTES)        /* 1568 */
#define INDCPA_SKBYTES  POLYVECBYTES                     /* 1536 */
#define INDCPA_CTBYTES  (POLYVECCOMP_DU11 + POLYCOMP_DV5)/* 1568 */
#define MSGBYTES        SYMBYTES
#define MLKEM_PKBYTES   PQCMCU_MLKEM1024_PUBLICKEYBYTES   /* 1568 */
#define MLKEM_SKBYTES   PQCMCU_MLKEM1024_SECRETKEYBYTES   /* 3168 */
#define MLKEM_CTBYTES   PQCMCU_MLKEM1024_CIPHERTEXTBYTES  /* 1568 */
#define MLKEM_SSBYTES   PQCMCU_MLKEM1024_SSBYTES

#define SK_INDCPA_OFFSET   0
#define SK_PK_OFFSET       INDCPA_SKBYTES                                  /* 1536 */
#define SK_HPK_OFFSET      (SK_PK_OFFSET + INDCPA_PKBYTES)                 /* 3104 */
#define SK_Z_OFFSET        (SK_HPK_OFFSET + SYMBYTES)                      /* 3136 */

#define FI_OK      0xA5C319E7U
#define FI_FAIL    0x5A3CE618U

/* --- Polyvec (K=4) ------------------------------------------------------ */

typedef struct {
    pqcmcu_poly vec[K1024];
} polyvec4;

static void polyvec4_add(polyvec4 *r, const polyvec4 *a, const polyvec4 *b)
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}

static void polyvec4_reduce(polyvec4 *r)
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_reduce(&r->vec[i]);
}

static void polyvec4_ntt(polyvec4 *r)
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_ntt(&r->vec[i]);
}

static void polyvec4_invntt_tomont(polyvec4 *r)
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_invntt_tomont(&r->vec[i]);
}

static void polyvec4_basemul_acc_montgomery(pqcmcu_poly *r,
                                            const polyvec4 *a, const polyvec4 *b)
{
    pqcmcu_poly tmp;
    pqcmcu_poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);
    for (int i = 1; i < K1024; i++) {
        pqcmcu_poly_basemul_montgomery(&tmp, &a->vec[i], &b->vec[i]);
        pqcmcu_poly_add(r, r, &tmp);
    }
    pqcmcu_poly_reduce(r);
}

static void polyvec4_tobytes(uint8_t r[POLYVECBYTES], const polyvec4 *a)
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_tobytes(r + i * POLYBYTES, &a->vec[i]);
}

static void polyvec4_frombytes(polyvec4 *r, const uint8_t a[POLYVECBYTES])
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_frombytes(&r->vec[i], a + i * POLYBYTES);
}

static void polyvec4_compress_du11(uint8_t r[POLYVECCOMP_DU11], const polyvec4 *a)
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_compress_du11(r + i * 352, &a->vec[i]);
}

static void polyvec4_decompress_du11(polyvec4 *r, const uint8_t a[POLYVECCOMP_DU11])
{
    for (int i = 0; i < K1024; i++) pqcmcu_poly_decompress_du11(&r->vec[i], a + i * 352);
}

/* --- Matrix sampling (row-by-row, memory-efficient) --------------------- */

static unsigned int rej_uniform(int16_t *r, unsigned int len,
                                const uint8_t *buf, unsigned int buflen)
{
    unsigned int ctr = 0, pos = 0;
    while (ctr < len && pos + 3 <= buflen) {
        uint16_t v0 = (uint16_t)((uint16_t)buf[pos] | ((uint16_t)buf[pos + 1] << 8));
        uint16_t v1 = (uint16_t)(((uint16_t)buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
        v0 &= 0x0FFFU; v1 &= 0x0FFFU;
        pos += 3;
        if (v0 < PQCMCU_Q)              r[ctr++] = (int16_t)v0;
        if (ctr < len && v1 < PQCMCU_Q) r[ctr++] = (int16_t)v1;
    }
    return ctr;
}

/* Sample a single matrix entry A[i][j] (or A^T[i][j]) into out_poly. */
static void sample_matrix_entry(pqcmcu_poly *out,
                                const uint8_t seed[SYMBYTES],
                                int i, int j, int transposed)
{
    uint8_t buf[PQCMCU_SHAKE128_RATE * 3];
    uint8_t input[SYMBYTES + 2];
    pqcmcu_memcpy(input, seed, SYMBYTES);
    if (transposed) { input[SYMBYTES] = (uint8_t)i; input[SYMBYTES + 1] = (uint8_t)j; }
    else            { input[SYMBYTES] = (uint8_t)j; input[SYMBYTES + 1] = (uint8_t)i; }

    pqcmcu_shake128_ctx ctx;
    pqcmcu_shake128_absorb_once(&ctx, input, SYMBYTES + 2);
    pqcmcu_shake128_squeezeblocks(buf, 2, &ctx);
    unsigned int buflen = 2 * PQCMCU_SHAKE128_RATE;
    unsigned int ctr = rej_uniform(out->coeffs, 256, buf, buflen);
    while (ctr < 256) {
        unsigned int off = buflen - (buflen % 3);
        unsigned int tail = buflen - off;
        pqcmcu_memmove(buf, buf + off, tail);
        pqcmcu_shake128_squeezeblocks(buf + tail, 1, &ctx);
        buflen = tail + PQCMCU_SHAKE128_RATE;
        ctr += rej_uniform(out->coeffs + ctr, 256 - ctr, buf, buflen);
    }
}

static void prf(uint8_t *out, size_t outlen, const uint8_t key[SYMBYTES], uint8_t nonce)
{
    uint8_t buf[SYMBYTES + 1];
    pqcmcu_memcpy(buf, key, SYMBYTES);
    buf[SYMBYTES] = nonce;
    pqcmcu_shake256(out, outlen, buf, SYMBYTES + 1);
}

/* --- K-PKE (memory-efficient row-by-row matrix gen) -------------------- */

static void indcpa_keypair(uint8_t pk[INDCPA_PKBYTES],
                           uint8_t sk[INDCPA_SKBYTES],
                           const uint8_t coins[SYMBYTES])
{
    uint8_t buf[2 * SYMBYTES];
    {
        uint8_t hash_in[SYMBYTES + 1];
        pqcmcu_memcpy(hash_in, coins, SYMBYTES);
        hash_in[SYMBYTES] = (uint8_t)K1024;
        pqcmcu_sha3_512(buf, hash_in, SYMBYTES + 1);
    }
    const uint8_t *rho   = buf;
    const uint8_t *sigma = buf + SYMBYTES;

    polyvec4 s, e;
    uint8_t noise_buf[2 * 256 / 4];
    uint8_t nonce = 0;
    for (int i = 0; i < K1024; i++) { prf(noise_buf, sizeof(noise_buf), sigma, nonce++); pqcmcu_poly_cbd_eta2(&s.vec[i], noise_buf); }
    for (int i = 0; i < K1024; i++) { prf(noise_buf, sizeof(noise_buf), sigma, nonce++); pqcmcu_poly_cbd_eta2(&e.vec[i], noise_buf); }

    polyvec4_ntt(&s);
    polyvec4_ntt(&e);

    /* t[i] = sum_j A[i][j] * s[j] + e[i].  Generate one row of A at a time. */
    polyvec4 t;
    pqcmcu_poly Aij, tmp;
    for (int i = 0; i < K1024; i++) {
        /* First entry initializes the accumulator. */
        sample_matrix_entry(&Aij, rho, i, 0, 0);
        pqcmcu_poly_basemul_montgomery(&t.vec[i], &Aij, &s.vec[0]);
        for (int j = 1; j < K1024; j++) {
            sample_matrix_entry(&Aij, rho, i, j, 0);
            pqcmcu_poly_basemul_montgomery(&tmp, &Aij, &s.vec[j]);
            pqcmcu_poly_add(&t.vec[i], &t.vec[i], &tmp);
        }
        pqcmcu_poly_reduce(&t.vec[i]);
        pqcmcu_poly_tomont(&t.vec[i]);
    }
    polyvec4_add(&t, &t, &e);
    polyvec4_reduce(&t);

    polyvec4_tobytes(pk, &t);
    pqcmcu_memcpy(pk + POLYVECBYTES, rho, SYMBYTES);
    polyvec4_tobytes(sk, &s);
}

static void indcpa_enc(uint8_t ct[INDCPA_CTBYTES],
                       const uint8_t m[MSGBYTES],
                       const uint8_t pk[INDCPA_PKBYTES],
                       const uint8_t coins[SYMBYTES])
{
    polyvec4 t;
    polyvec4_frombytes(&t, pk);
    const uint8_t *rho = pk + POLYVECBYTES;

    polyvec4 r, e1;
    pqcmcu_poly e2;
    uint8_t buf[2 * 256 / 4];
    uint8_t nonce = 0;
    for (int i = 0; i < K1024; i++) { prf(buf, sizeof(buf), coins, nonce++); pqcmcu_poly_cbd_eta2(&r.vec[i],  buf); }
    for (int i = 0; i < K1024; i++) { prf(buf, sizeof(buf), coins, nonce++); pqcmcu_poly_cbd_eta2(&e1.vec[i], buf); }
    prf(buf, sizeof(buf), coins, nonce++); pqcmcu_poly_cbd_eta2(&e2, buf);

    polyvec4_ntt(&r);

    /* u[i] = sum_j A^T[i][j] * r[j] + e1[i].  Row-by-row A^T. */
    polyvec4 u;
    pqcmcu_poly Aij, tmp;
    for (int i = 0; i < K1024; i++) {
        sample_matrix_entry(&Aij, rho, i, 0, 1);
        pqcmcu_poly_basemul_montgomery(&u.vec[i], &Aij, &r.vec[0]);
        for (int j = 1; j < K1024; j++) {
            sample_matrix_entry(&Aij, rho, i, j, 1);
            pqcmcu_poly_basemul_montgomery(&tmp, &Aij, &r.vec[j]);
            pqcmcu_poly_add(&u.vec[i], &u.vec[i], &tmp);
        }
        pqcmcu_poly_reduce(&u.vec[i]);
    }
    polyvec4_invntt_tomont(&u);
    polyvec4_add(&u, &u, &e1);
    polyvec4_reduce(&u);

    /* v = t . r + e2 + Decompress(m) */
    pqcmcu_poly v, k_poly;
    polyvec4_basemul_acc_montgomery(&v, &t, &r);
    pqcmcu_poly_invntt_tomont(&v);
    pqcmcu_poly_frommsg(&k_poly, m);
    pqcmcu_poly_add(&v, &v, &e2);
    pqcmcu_poly_add(&v, &v, &k_poly);
    pqcmcu_poly_reduce(&v);

    polyvec4_compress_du11(ct, &u);
    pqcmcu_poly_compress_dv5(ct + POLYVECCOMP_DU11, &v);
}

static void indcpa_dec(uint8_t m[MSGBYTES],
                       const uint8_t ct[INDCPA_CTBYTES],
                       const uint8_t sk[INDCPA_SKBYTES])
{
    polyvec4 u, s;
    pqcmcu_poly v, mp;

    polyvec4_decompress_du11(&u, ct);
    pqcmcu_poly_decompress_dv5(&v, ct + POLYVECCOMP_DU11);
    polyvec4_frombytes(&s, sk);

    polyvec4_ntt(&u);
    polyvec4_basemul_acc_montgomery(&mp, &s, &u);
    pqcmcu_poly_invntt_tomont(&mp);

    pqcmcu_poly_sub(&mp, &v, &mp);
    pqcmcu_poly_reduce(&mp);
    pqcmcu_poly_tomsg(m, &mp);
}

/* --- ML-KEM-1024 FO wrapper -------------------------------------------- */

void pqcmcu_mlkem1024_keypair(uint8_t pk[MLKEM_PKBYTES],
                             uint8_t sk[MLKEM_SKBYTES],
                             const uint8_t randomness[64])
{
    const uint8_t *coins_d = randomness;
    const uint8_t *z       = randomness + SYMBYTES;

    indcpa_keypair(pk, sk + SK_INDCPA_OFFSET, coins_d);
    pqcmcu_memcpy(sk + SK_PK_OFFSET, pk, INDCPA_PKBYTES);
    pqcmcu_sha3_256(sk + SK_HPK_OFFSET, pk, INDCPA_PKBYTES);
    pqcmcu_memcpy(sk + SK_Z_OFFSET, z, SYMBYTES);
}

void pqcmcu_mlkem1024_enc(uint8_t ct[MLKEM_CTBYTES],
                         uint8_t ss[MLKEM_SSBYTES],
                         const uint8_t pk[MLKEM_PKBYTES],
                         const uint8_t randomness[32])
{
    uint8_t kr[2 * SYMBYTES];
    uint8_t buf[2 * SYMBYTES];

    pqcmcu_memcpy(buf, randomness, SYMBYTES);
    pqcmcu_sha3_256(buf + SYMBYTES, pk, INDCPA_PKBYTES);
    pqcmcu_sha3_512(kr, buf, 2 * SYMBYTES);
    indcpa_enc(ct, randomness, pk, kr + SYMBYTES);
    pqcmcu_memcpy(ss, kr, MLKEM_SSBYTES);

    pqcmcu_explicit_bzero(kr, sizeof(kr));
    pqcmcu_explicit_bzero(buf, sizeof(buf));
}

void pqcmcu_mlkem1024_dec(uint8_t ss[MLKEM_SSBYTES],
                         const uint8_t ct[MLKEM_CTBYTES],
                         const uint8_t sk[MLKEM_SKBYTES])
{
    uint8_t m_prime[SYMBYTES];
    uint8_t kr[2 * SYMBYTES];
    uint8_t buf[2 * SYMBYTES];
    uint8_t ct_prime[MLKEM_CTBYTES];
    uint8_t k_bar[SYMBYTES];

    const uint8_t *pk  = sk + SK_PK_OFFSET;
    const uint8_t *hpk = sk + SK_HPK_OFFSET;
    const uint8_t *z   = sk + SK_Z_OFFSET;

    indcpa_dec(m_prime, ct, sk + SK_INDCPA_OFFSET);

    pqcmcu_memcpy(buf, m_prime, SYMBYTES);
    pqcmcu_memcpy(buf + SYMBYTES, hpk, SYMBYTES);
    pqcmcu_sha3_512(kr, buf, 2 * SYMBYTES);

    indcpa_enc(ct_prime, m_prime, pk, kr + SYMBYTES);

    {
        uint8_t zbuf[SYMBYTES + MLKEM_CTBYTES];
        pqcmcu_memcpy(zbuf, z, SYMBYTES);
        pqcmcu_memcpy(zbuf + SYMBYTES, ct, MLKEM_CTBYTES);
        pqcmcu_shake256(k_bar, MLKEM_SSBYTES, zbuf, sizeof(zbuf));
        pqcmcu_explicit_bzero(zbuf, sizeof(zbuf));
    }

    /* FI-resistant dual-path verification. */
    uint8_t eq1 = pqcmcu_ct_memeq(ct, ct_prime, MLKEM_CTBYTES);
    uint32_t diff2 = 0;
    for (size_t i = MLKEM_CTBYTES; i > 0; i--) {
        diff2 |= (uint32_t)((uint32_t)ct[i - 1] ^ (uint32_t)ct_prime[i - 1]);
    }
    uint8_t eq2 = (uint8_t)(1U & ((diff2 - 1U) >> 8));

    uint32_t mask1 = (uint32_t)0U - (uint32_t)(eq1 & 1U);
    uint32_t sentinel1 = FI_FAIL ^ (mask1 & (FI_OK ^ FI_FAIL));
    uint32_t mask2 = (uint32_t)0U - (uint32_t)(eq2 & 1U);
    uint32_t sentinel2 = FI_FAIL ^ (mask2 & (FI_OK ^ FI_FAIL));
    uint8_t use_kr = (uint8_t)((sentinel1 == FI_OK) & (sentinel2 == FI_OK));

    pqcmcu_memcpy(ss, k_bar, MLKEM_SSBYTES);
    pqcmcu_ct_cmov(ss, kr, MLKEM_SSBYTES, use_kr);

    pqcmcu_explicit_bzero(m_prime,  sizeof(m_prime));
    pqcmcu_explicit_bzero(kr,       sizeof(kr));
    pqcmcu_explicit_bzero(buf,      sizeof(buf));
    pqcmcu_explicit_bzero(ct_prime, sizeof(ct_prime));
    pqcmcu_explicit_bzero(k_bar,    sizeof(k_bar));
}
