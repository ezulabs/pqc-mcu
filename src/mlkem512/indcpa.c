/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * K-PKE for ML-KEM-512 (FIPS 203 §5).
 *
 *   keypair(coins) -> (pk, sk)
 *   enc(pk, m, coins) -> ct
 *   dec(sk, ct) -> m
 */

#include "pqcmcu/internal/indcpa.h"
#include "pqcmcu/internal/polyvec.h"
#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/reduce.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"

/* Rejection sampling: read SHAKE128 output stream, accept 12-bit values < q. */
static unsigned int rej_uniform(int16_t *r, unsigned int len,
                                const uint8_t *buf, unsigned int buflen)
{
    unsigned int ctr = 0, pos = 0;
    while (ctr < len && pos + 3 <= buflen) {
        uint16_t v0 = (uint16_t)( (uint16_t)buf[pos]            | ((uint16_t)buf[pos + 1] << 8) );
        uint16_t v1 = (uint16_t)(((uint16_t)buf[pos + 1] >> 4)  | ((uint16_t)buf[pos + 2] << 4) );
        v0 &= 0x0FFFU;
        v1 &= 0x0FFFU;
        pos += 3;
        if (v0 < PQCMCU_Q)            r[ctr++] = (int16_t)v0;
        if (ctr < len && v1 < PQCMCU_Q) r[ctr++] = (int16_t)v1;
    }
    return ctr;
}

/* Generate the public matrix A from a seed.
 * When transposed=0: A[i][j] = SampleNTT(rho || j || i).
 * When transposed=1: A[i][j] = SampleNTT(rho || i || j). */
static void gen_matrix(pqcmcu_polyvec a[PQCMCU_K],
                       const uint8_t seed[PQCMCU_SYMBYTES],
                       int transposed)
{
    /* Each call uses one streaming SHAKE128. We squeeze blocks until we have
     * enough accepted samples for one polynomial (256 coefficients). */
    uint8_t buf[PQCMCU_SHAKE128_RATE * 3];   /* hold up to 3 squeezed blocks */
    uint8_t input[PQCMCU_SYMBYTES + 2];

    pqcmcu_memcpy(input, seed, PQCMCU_SYMBYTES);

    for (int i = 0; i < PQCMCU_K; i++) {
        for (int j = 0; j < PQCMCU_K; j++) {
            if (transposed) {
                input[PQCMCU_SYMBYTES]     = (uint8_t)i;
                input[PQCMCU_SYMBYTES + 1] = (uint8_t)j;
            } else {
                input[PQCMCU_SYMBYTES]     = (uint8_t)j;
                input[PQCMCU_SYMBYTES + 1] = (uint8_t)i;
            }

            pqcmcu_shake128_ctx ctx;
            pqcmcu_shake128_absorb_once(&ctx, input, PQCMCU_SYMBYTES + 2);

            /* First two blocks usually enough; loop if not. */
            pqcmcu_shake128_squeezeblocks(buf, 2, &ctx);
            unsigned int buflen = 2 * PQCMCU_SHAKE128_RATE;
            unsigned int ctr = rej_uniform(a[i].vec[j].coeffs, PQCMCU_N, buf, buflen);

            while (ctr < PQCMCU_N) {
                /* Carry over unprocessed tail bytes, squeeze one more block. */
                unsigned int off = buflen - (buflen % 3);
                unsigned int tail = buflen - off;
                pqcmcu_memmove(buf, buf + off, tail);
                pqcmcu_shake128_squeezeblocks(buf + tail, 1, &ctx);
                buflen = tail + PQCMCU_SHAKE128_RATE;
                ctr += rej_uniform(a[i].vec[j].coeffs + ctr,
                                   PQCMCU_N - ctr,
                                   buf, buflen);
            }
        }
    }
}

/* PRF: SHAKE256(key || nonce) -> outlen bytes. */
static void prf(uint8_t *out, size_t outlen, const uint8_t key[PQCMCU_SYMBYTES],
                uint8_t nonce)
{
    uint8_t buf[PQCMCU_SYMBYTES + 1];
    pqcmcu_memcpy(buf, key, PQCMCU_SYMBYTES);
    buf[PQCMCU_SYMBYTES] = nonce;
    pqcmcu_shake256(out, outlen, buf, PQCMCU_SYMBYTES + 1);
}

void pqcmcu_indcpa_keypair(uint8_t pk[PQCMCU_INDCPA_PUBLICKEYBYTES],
                          uint8_t sk[PQCMCU_INDCPA_SECRETKEYBYTES],
                          const uint8_t coins[PQCMCU_SYMBYTES])
{
    uint8_t buf[2 * PQCMCU_SYMBYTES];

    /* Hash coins to get (rho, sigma).  rho is public matrix seed; sigma is PRF key. */
    {
        uint8_t hash_in[PQCMCU_SYMBYTES + 1];
        pqcmcu_memcpy(hash_in, coins, PQCMCU_SYMBYTES);
        hash_in[PQCMCU_SYMBYTES] = (uint8_t)PQCMCU_K;
        pqcmcu_sha3_512(buf, hash_in, PQCMCU_SYMBYTES + 1);
    }
    const uint8_t *rho   = buf;
    const uint8_t *sigma = buf + PQCMCU_SYMBYTES;

    pqcmcu_polyvec A[PQCMCU_K];
    gen_matrix(A, rho, 0);

    pqcmcu_polyvec s, e;
    uint8_t noise_buf[PQCMCU_ETA1 * PQCMCU_N / 4];
    uint8_t nonce = 0;

    for (int i = 0; i < PQCMCU_K; i++) {
        prf(noise_buf, sizeof(noise_buf), sigma, nonce++);
        pqcmcu_poly_cbd_eta1(&s.vec[i], noise_buf);
    }
    for (int i = 0; i < PQCMCU_K; i++) {
        prf(noise_buf, sizeof(noise_buf), sigma, nonce++);
        pqcmcu_poly_cbd_eta1(&e.vec[i], noise_buf);
    }

    pqcmcu_polyvec_ntt(&s);
    pqcmcu_polyvec_ntt(&e);

    /* t = A o s + e (in NTT domain). */
    pqcmcu_polyvec t;
    for (int i = 0; i < PQCMCU_K; i++) {
        pqcmcu_polyvec_basemul_acc_montgomery(&t.vec[i], &A[i], &s);
        pqcmcu_poly_tomont(&t.vec[i]);
    }
    pqcmcu_polyvec_add(&t, &t, &e);
    pqcmcu_polyvec_reduce(&t);

    /* pk = encode(t) || rho.  sk = encode(s). */
    pqcmcu_polyvec_tobytes(pk, &t);
    pqcmcu_memcpy(pk + PQCMCU_POLYVECBYTES, rho, PQCMCU_SYMBYTES);
    pqcmcu_polyvec_tobytes(sk, &s);
}

void pqcmcu_indcpa_enc(uint8_t ct[PQCMCU_INDCPA_BYTES],
                      const uint8_t m[PQCMCU_INDCPA_MSGBYTES],
                      const uint8_t pk[PQCMCU_INDCPA_PUBLICKEYBYTES],
                      const uint8_t coins[PQCMCU_SYMBYTES])
{
    pqcmcu_polyvec t;
    pqcmcu_polyvec_frombytes(&t, pk);
    const uint8_t *rho = pk + PQCMCU_POLYVECBYTES;

    pqcmcu_polyvec At[PQCMCU_K];          /* A-transpose */
    gen_matrix(At, rho, 1);

    pqcmcu_polyvec r, e1;
    pqcmcu_poly e2;
    uint8_t buf_e1[PQCMCU_ETA1 * PQCMCU_N / 4];
    uint8_t buf_e2[PQCMCU_ETA2 * PQCMCU_N / 4];
    uint8_t nonce = 0;

    for (int i = 0; i < PQCMCU_K; i++) {
        prf(buf_e1, sizeof(buf_e1), coins, nonce++);
        pqcmcu_poly_cbd_eta1(&r.vec[i], buf_e1);
    }
    for (int i = 0; i < PQCMCU_K; i++) {
        prf(buf_e2, sizeof(buf_e2), coins, nonce++);
        pqcmcu_poly_cbd_eta2(&e1.vec[i], buf_e2);
    }
    prf(buf_e2, sizeof(buf_e2), coins, nonce++);
    pqcmcu_poly_cbd_eta2(&e2, buf_e2);

    pqcmcu_polyvec_ntt(&r);

    /* u = invntt(A^T o r) + e1 */
    pqcmcu_polyvec u;
    for (int i = 0; i < PQCMCU_K; i++) {
        pqcmcu_polyvec_basemul_acc_montgomery(&u.vec[i], &At[i], &r);
    }
    pqcmcu_polyvec_invntt_tomont(&u);
    pqcmcu_polyvec_add(&u, &u, &e1);
    pqcmcu_polyvec_reduce(&u);

    /* v = invntt(t o r) + e2 + decompress(m) */
    pqcmcu_poly v, k_poly;
    pqcmcu_polyvec_basemul_acc_montgomery(&v, &t, &r);
    pqcmcu_poly_invntt_tomont(&v);
    pqcmcu_poly_frommsg(&k_poly, m);
    pqcmcu_poly_add(&v, &v, &e2);
    pqcmcu_poly_add(&v, &v, &k_poly);
    pqcmcu_poly_reduce(&v);

    pqcmcu_polyvec_compress(ct, &u);
    pqcmcu_poly_compress(ct + PQCMCU_POLYVECCOMPRESSEDBYTES_DU, &v);
}

void pqcmcu_indcpa_dec(uint8_t m[PQCMCU_INDCPA_MSGBYTES],
                      const uint8_t ct[PQCMCU_INDCPA_BYTES],
                      const uint8_t sk[PQCMCU_INDCPA_SECRETKEYBYTES])
{
    pqcmcu_polyvec u, s;
    pqcmcu_poly v, mp;

    pqcmcu_polyvec_decompress(&u, ct);
    pqcmcu_poly_decompress(&v, ct + PQCMCU_POLYVECCOMPRESSEDBYTES_DU);
    pqcmcu_polyvec_frombytes(&s, sk);

    /* m = round(v - invntt(s o ntt(u))) */
    pqcmcu_polyvec_ntt(&u);
    pqcmcu_polyvec_basemul_acc_montgomery(&mp, &s, &u);
    pqcmcu_poly_invntt_tomont(&mp);

    pqcmcu_poly_sub(&mp, &v, &mp);
    pqcmcu_poly_reduce(&mp);
    pqcmcu_poly_tomsg(m, &mp);
}
