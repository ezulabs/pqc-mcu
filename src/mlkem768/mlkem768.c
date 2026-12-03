/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-KEM-768 (FIPS 203 security level 3) — single-file implementation.
 *
 * Reuses the parameter-independent layers from src/mlkem512/ (NTT,
 * basemul, poly_compress dv=4, poly serialization, fips202, reduce)
 * and adds the K=3 specific polyvec and K-PKE / KEM logic.
 *
 * Differences from ML-KEM-512:
 *   - K = 3  (matrix is 3x3, vectors have 3 polynomials)
 *   - ETA1 = 2  (same as ETA2 — both noise PRFs use cbd_eta2)
 *   - DU = 10 (same as 512), DV = 4 (same as 512)
 *   - Public-key seed includes K byte = 3
 *
 * Public symbols: pqcmcu_mlkem768_keypair / _enc / _dec.
 */

#include "pqcmcu/mlkem768.h"
#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/reduce.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"
#include "pqcmcu/internal/ct.h"

/* --- ML-KEM-768 parameters ---------------------------------------------- */
#define K768            3
#define ETA1_768        2
#define SYMBYTES        32
#define POLYBYTES       384
#define POLYVECBYTES    (K768 * POLYBYTES)              /* 1152 */
#define POLYCOMP_DV     128                              /* dv=4 */
#define POLYVECCOMP_DU  (K768 * 320)                     /* 960 */
#define INDCPA_PKBYTES  (POLYVECBYTES + SYMBYTES)        /* 1184 */
#define INDCPA_SKBYTES  POLYVECBYTES                     /* 1152 */
#define INDCPA_CTBYTES  (POLYVECCOMP_DU + POLYCOMP_DV)   /* 1088 */
#define MSGBYTES        SYMBYTES
#define MLKEM_PKBYTES   PQCMCU_MLKEM768_PUBLICKEYBYTES    /* 1184 */
#define MLKEM_SKBYTES   PQCMCU_MLKEM768_SECRETKEYBYTES    /* 2400 */
#define MLKEM_CTBYTES   PQCMCU_MLKEM768_CIPHERTEXTBYTES   /* 1088 */
#define MLKEM_SSBYTES   PQCMCU_MLKEM768_SSBYTES           /* 32 */

#define SK_INDCPA_OFFSET   0
#define SK_PK_OFFSET       INDCPA_SKBYTES                                /* 1152 */
#define SK_HPK_OFFSET      (SK_PK_OFFSET + INDCPA_PKBYTES)               /* 2336 */
#define SK_Z_OFFSET        (SK_HPK_OFFSET + SYMBYTES)                    /* 2368 */

#define FI_OK      0xA5C319E7U
#define FI_FAIL    0x5A3CE618U

/* --- Polyvec (K=3) ------------------------------------------------------ */

typedef struct {
    pqcmcu_poly vec[K768];
} polyvec3;

static void polyvec3_add(polyvec3 *r, const polyvec3 *a, const polyvec3 *b)
{
    for (int i = 0; i < K768; i++) pqcmcu_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}

static void polyvec3_reduce(polyvec3 *r)
{
    for (int i = 0; i < K768; i++) pqcmcu_poly_reduce(&r->vec[i]);
}

static void polyvec3_ntt(polyvec3 *r)
{
    for (int i = 0; i < K768; i++) pqcmcu_poly_ntt(&r->vec[i]);
}

static void polyvec3_invntt_tomont(polyvec3 *r)
{
    for (int i = 0; i < K768; i++) pqcmcu_poly_invntt_tomont(&r->vec[i]);
}

static void polyvec3_basemul_acc_montgomery(pqcmcu_poly *r,
                                            const polyvec3 *a, const polyvec3 *b)
{
    pqcmcu_poly tmp;
    pqcmcu_poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);
    for (int i = 1; i < K768; i++) {
        pqcmcu_poly_basemul_montgomery(&tmp, &a->vec[i], &b->vec[i]);
        pqcmcu_poly_add(r, r, &tmp);
    }
    pqcmcu_poly_reduce(r);
}

static void polyvec3_tobytes(uint8_t r[POLYVECBYTES], const polyvec3 *a)
{
    for (int i = 0; i < K768; i++) pqcmcu_poly_tobytes(r + i * POLYBYTES, &a->vec[i]);
}

static void polyvec3_frombytes(polyvec3 *r, const uint8_t a[POLYVECBYTES])
{
    for (int i = 0; i < K768; i++) pqcmcu_poly_frombytes(&r->vec[i], a + i * POLYBYTES);
}

/* Compress one polynomial to du=10 (320 bytes).  Identical to ML-KEM-512's
 * inner function but local-static here to avoid symbol collision. */
static void poly_compress_du10_local(uint8_t r[320], const pqcmcu_poly *a)
{
    uint16_t t[4];
    for (int i = 0; i < 256 / 4; i++) {
        for (int j = 0; j < 4; j++) {
            int16_t u = a->coeffs[4 * i + j];
            u = (int16_t)(u + ((u >> 15) & PQCMCU_Q));
            uint32_t tmp = ((uint32_t)u << 10) + (PQCMCU_Q / 2);
            t[j] = (uint16_t)(pqcmcu_ct_div_q(tmp) & 0x3FFU);
        }
        r[5 * i + 0] = (uint8_t)t[0];
        r[5 * i + 1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
        r[5 * i + 2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
        r[5 * i + 3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
        r[5 * i + 4] = (uint8_t)(t[3] >> 2);
    }
}

static void poly_decompress_du10_local(pqcmcu_poly *r, const uint8_t a[320])
{
    uint16_t t[4];
    for (int i = 0; i < 256 / 4; i++) {
        t[0] = (uint16_t)( (uint16_t)a[5 * i + 0]       | ((uint16_t)a[5 * i + 1] << 8) );
        t[1] = (uint16_t)(((uint16_t)a[5 * i + 1] >> 2) | ((uint16_t)a[5 * i + 2] << 6) );
        t[2] = (uint16_t)(((uint16_t)a[5 * i + 2] >> 4) | ((uint16_t)a[5 * i + 3] << 4) );
        t[3] = (uint16_t)(((uint16_t)a[5 * i + 3] >> 6) | ((uint16_t)a[5 * i + 4] << 2) );
        for (int j = 0; j < 4; j++) {
            uint32_t v = (uint32_t)(t[j] & 0x3FFU) * PQCMCU_Q;
            r->coeffs[4 * i + j] = (int16_t)((v + 512U) >> 10);
        }
    }
}

static void polyvec3_compress(uint8_t r[POLYVECCOMP_DU], const polyvec3 *a)
{
    for (int i = 0; i < K768; i++) poly_compress_du10_local(r + i * 320, &a->vec[i]);
}

static void polyvec3_decompress(polyvec3 *r, const uint8_t a[POLYVECCOMP_DU])
{
    for (int i = 0; i < K768; i++) poly_decompress_du10_local(&r->vec[i], a + i * 320);
}

/* --- Matrix generation -------------------------------------------------- */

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

static void gen_matrix(polyvec3 a[K768], const uint8_t seed[SYMBYTES], int transposed)
{
    uint8_t buf[PQCMCU_SHAKE128_RATE * 3];
    uint8_t input[SYMBYTES + 2];
    pqcmcu_memcpy(input, seed, SYMBYTES);

    for (int i = 0; i < K768; i++) {
        for (int j = 0; j < K768; j++) {
            if (transposed) { input[SYMBYTES] = (uint8_t)i; input[SYMBYTES + 1] = (uint8_t)j; }
            else            { input[SYMBYTES] = (uint8_t)j; input[SYMBYTES + 1] = (uint8_t)i; }

            pqcmcu_shake128_ctx ctx;
            pqcmcu_shake128_absorb_once(&ctx, input, SYMBYTES + 2);
            pqcmcu_shake128_squeezeblocks(buf, 2, &ctx);
            unsigned int buflen = 2 * PQCMCU_SHAKE128_RATE;
            unsigned int ctr = rej_uniform(a[i].vec[j].coeffs, 256, buf, buflen);
            while (ctr < 256) {
                unsigned int off = buflen - (buflen % 3);
                unsigned int tail = buflen - off;
                pqcmcu_memmove(buf, buf + off, tail);
                pqcmcu_shake128_squeezeblocks(buf + tail, 1, &ctx);
                buflen = tail + PQCMCU_SHAKE128_RATE;
                ctr += rej_uniform(a[i].vec[j].coeffs + ctr, 256 - ctr, buf, buflen);
            }
        }
    }
}

static void prf(uint8_t *out, size_t outlen, const uint8_t key[SYMBYTES], uint8_t nonce)
{
    uint8_t buf[SYMBYTES + 1];
    pqcmcu_memcpy(buf, key, SYMBYTES);
    buf[SYMBYTES] = nonce;
    pqcmcu_shake256(out, outlen, buf, SYMBYTES + 1);
}

/* --- K-PKE (ML-KEM-768) ------------------------------------------------- */

static void indcpa_keypair(uint8_t pk[INDCPA_PKBYTES],
                           uint8_t sk[INDCPA_SKBYTES],
                           const uint8_t coins[SYMBYTES])
{
    uint8_t buf[2 * SYMBYTES];
    {
        uint8_t hash_in[SYMBYTES + 1];
        pqcmcu_memcpy(hash_in, coins, SYMBYTES);
        hash_in[SYMBYTES] = (uint8_t)K768;
        pqcmcu_sha3_512(buf, hash_in, SYMBYTES + 1);
    }
    const uint8_t *rho   = buf;
    const uint8_t *sigma = buf + SYMBYTES;

    polyvec3 A[K768];
    gen_matrix(A, rho, 0);

    polyvec3 s, e;
    uint8_t noise_buf[2 * 256 / 4];   /* eta=2 buffer = 128 bytes */
    uint8_t nonce = 0;
    for (int i = 0; i < K768; i++) { prf(noise_buf, sizeof(noise_buf), sigma, nonce++); pqcmcu_poly_cbd_eta2(&s.vec[i], noise_buf); }
    for (int i = 0; i < K768; i++) { prf(noise_buf, sizeof(noise_buf), sigma, nonce++); pqcmcu_poly_cbd_eta2(&e.vec[i], noise_buf); }

    polyvec3_ntt(&s);
    polyvec3_ntt(&e);

    polyvec3 t;
    for (int i = 0; i < K768; i++) {
        polyvec3_basemul_acc_montgomery(&t.vec[i], &A[i], &s);
        pqcmcu_poly_tomont(&t.vec[i]);
    }
    polyvec3_add(&t, &t, &e);
    polyvec3_reduce(&t);

    polyvec3_tobytes(pk, &t);
    pqcmcu_memcpy(pk + POLYVECBYTES, rho, SYMBYTES);
    polyvec3_tobytes(sk, &s);
}

static void indcpa_enc(uint8_t ct[INDCPA_CTBYTES],
                       const uint8_t m[MSGBYTES],
                       const uint8_t pk[INDCPA_PKBYTES],
                       const uint8_t coins[SYMBYTES])
{
    polyvec3 t;
    polyvec3_frombytes(&t, pk);
    const uint8_t *rho = pk + POLYVECBYTES;

    polyvec3 At[K768];
    gen_matrix(At, rho, 1);

    polyvec3 r, e1;
    pqcmcu_poly e2;
    uint8_t buf[2 * 256 / 4];   /* eta=2 buffer = 128 bytes */
    uint8_t nonce = 0;
    for (int i = 0; i < K768; i++) { prf(buf, sizeof(buf), coins, nonce++); pqcmcu_poly_cbd_eta2(&r.vec[i],  buf); }
    for (int i = 0; i < K768; i++) { prf(buf, sizeof(buf), coins, nonce++); pqcmcu_poly_cbd_eta2(&e1.vec[i], buf); }
    prf(buf, sizeof(buf), coins, nonce++); pqcmcu_poly_cbd_eta2(&e2, buf);

    polyvec3_ntt(&r);

    polyvec3 u;
    for (int i = 0; i < K768; i++) polyvec3_basemul_acc_montgomery(&u.vec[i], &At[i], &r);
    polyvec3_invntt_tomont(&u);
    polyvec3_add(&u, &u, &e1);
    polyvec3_reduce(&u);

    pqcmcu_poly v, k_poly;
    polyvec3_basemul_acc_montgomery(&v, &t, &r);
    pqcmcu_poly_invntt_tomont(&v);
    pqcmcu_poly_frommsg(&k_poly, m);
    pqcmcu_poly_add(&v, &v, &e2);
    pqcmcu_poly_add(&v, &v, &k_poly);
    pqcmcu_poly_reduce(&v);

    polyvec3_compress(ct, &u);
    pqcmcu_poly_compress(ct + POLYVECCOMP_DU, &v);
}

static void indcpa_dec(uint8_t m[MSGBYTES],
                       const uint8_t ct[INDCPA_CTBYTES],
                       const uint8_t sk[INDCPA_SKBYTES])
{
    polyvec3 u, s;
    pqcmcu_poly v, mp;

    polyvec3_decompress(&u, ct);
    pqcmcu_poly_decompress(&v, ct + POLYVECCOMP_DU);
    polyvec3_frombytes(&s, sk);

    polyvec3_ntt(&u);
    polyvec3_basemul_acc_montgomery(&mp, &s, &u);
    pqcmcu_poly_invntt_tomont(&mp);

    pqcmcu_poly_sub(&mp, &v, &mp);
    pqcmcu_poly_reduce(&mp);
    pqcmcu_poly_tomsg(m, &mp);
}

/* --- ML-KEM wrapper (FIPS 203 §6) --------------------------------------- */

void pqcmcu_mlkem768_keypair(uint8_t pk[MLKEM_PKBYTES],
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

void pqcmcu_mlkem768_enc(uint8_t ct[MLKEM_CTBYTES],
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

void pqcmcu_mlkem768_dec(uint8_t ss[MLKEM_SSBYTES],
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
    uint8_t  eq1 = pqcmcu_ct_memeq(ct, ct_prime, MLKEM_CTBYTES);
    uint32_t diff2 = 0;
    for (size_t i = MLKEM_CTBYTES; i > 0; i--) {
        diff2 |= (uint32_t)((uint32_t)ct[i - 1] ^ (uint32_t)ct_prime[i - 1]);
    }
    uint8_t  eq2 = (uint8_t)(1U & ((diff2 - 1U) >> 8));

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
