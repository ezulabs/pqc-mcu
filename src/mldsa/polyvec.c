/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA polynomial-vector helpers.
 *
 * Length-parameterized maps over per-poly primitives.  No struct
 * boxing: caller passes a (poly_array, len) pair and these helpers
 * fan out across the array.
 *
 * Matrix helpers go here too because matrix-vector multiply is the
 * structural reason polyvec exists at all (and the variant-independent
 * core fits naturally alongside the other vector ops).
 */

#include "pqcmcu/internal/mldsa/polyvec.h"

void pqcmcu_mldsa_polyvec_ntt(pqcmcu_mldsa_poly *v, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) pqcmcu_mldsa_poly_ntt(&v[i]);
}

void pqcmcu_mldsa_polyvec_invntt_tomont(pqcmcu_mldsa_poly *v, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) pqcmcu_mldsa_poly_invntt_tomont(&v[i]);
}

void pqcmcu_mldsa_polyvec_add(pqcmcu_mldsa_poly *c,
                             const pqcmcu_mldsa_poly *a,
                             const pqcmcu_mldsa_poly *b, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) pqcmcu_mldsa_poly_add(&c[i], &a[i], &b[i]);
}

void pqcmcu_mldsa_polyvec_sub(pqcmcu_mldsa_poly *c,
                             const pqcmcu_mldsa_poly *a,
                             const pqcmcu_mldsa_poly *b, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) pqcmcu_mldsa_poly_sub(&c[i], &a[i], &b[i]);
}

void pqcmcu_mldsa_polyvec_reduce(pqcmcu_mldsa_poly *v, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) pqcmcu_mldsa_poly_reduce(&v[i]);
}

void pqcmcu_mldsa_polyvec_caddq(pqcmcu_mldsa_poly *v, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) pqcmcu_mldsa_poly_caddq(&v[i]);
}

void pqcmcu_mldsa_polyvec_shiftl(pqcmcu_mldsa_poly *v, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) pqcmcu_mldsa_poly_shiftl(&v[i]);
}

int pqcmcu_mldsa_polyvec_chknorm(const pqcmcu_mldsa_poly *v,
                                unsigned int len, int32_t B)
{
    int acc = 0;
    for (unsigned int i = 0; i < len; i++) {
        acc |= pqcmcu_mldsa_poly_chknorm(&v[i], B);
    }
    return acc;
}

void pqcmcu_mldsa_polyvec_power2round(pqcmcu_mldsa_poly *v1,
                                     pqcmcu_mldsa_poly *v0,
                                     const pqcmcu_mldsa_poly *v,
                                     unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) {
        pqcmcu_mldsa_poly_power2round(&v1[i], &v0[i], &v[i]);
    }
}

void pqcmcu_mldsa_polyvec_decompose(pqcmcu_mldsa_poly *v1,
                                   pqcmcu_mldsa_poly *v0,
                                   const pqcmcu_mldsa_poly *v,
                                   unsigned int len, int32_t gamma2)
{
    for (unsigned int i = 0; i < len; i++) {
        pqcmcu_mldsa_poly_decompose(&v1[i], &v0[i], &v[i], gamma2);
    }
}

unsigned int pqcmcu_mldsa_polyvec_make_hint(pqcmcu_mldsa_poly *h,
                                           const pqcmcu_mldsa_poly *v0,
                                           const pqcmcu_mldsa_poly *v1,
                                           unsigned int len, int32_t gamma2)
{
    unsigned int s = 0;
    for (unsigned int i = 0; i < len; i++) {
        s += pqcmcu_mldsa_poly_make_hint(&h[i], &v0[i], &v1[i], gamma2);
    }
    return s;
}

void pqcmcu_mldsa_polyvec_use_hint(pqcmcu_mldsa_poly *b,
                                  const pqcmcu_mldsa_poly *a,
                                  const pqcmcu_mldsa_poly *h,
                                  unsigned int len, int32_t gamma2)
{
    for (unsigned int i = 0; i < len; i++) {
        pqcmcu_mldsa_poly_use_hint(&b[i], &a[i], &h[i], gamma2);
    }
}

void pqcmcu_mldsa_polyvec_pointwise_poly_montgomery(
    pqcmcu_mldsa_poly *r,
    const pqcmcu_mldsa_poly *c,
    const pqcmcu_mldsa_poly *v, unsigned int len)
{
    for (unsigned int i = 0; i < len; i++) {
        pqcmcu_mldsa_poly_pointwise_montgomery(&r[i], c, &v[i]);
    }
}

void pqcmcu_mldsa_polyvec_pointwise_acc_montgomery(
    pqcmcu_mldsa_poly *r,
    const pqcmcu_mldsa_poly *a,
    const pqcmcu_mldsa_poly *b, unsigned int l)
{
    pqcmcu_mldsa_poly tmp;
    pqcmcu_mldsa_poly_pointwise_montgomery(r, &a[0], &b[0]);
    for (unsigned int i = 1; i < l; i++) {
        pqcmcu_mldsa_poly_pointwise_montgomery(&tmp, &a[i], &b[i]);
        pqcmcu_mldsa_poly_add(r, r, &tmp);
    }
}

/* Matrix expand A from rho: entry A[i][j] is RejNTTPoly with nonce
 * (i << 8) | j.  Row-major flat array. */
void pqcmcu_mldsa_polyvec_matrix_expand(pqcmcu_mldsa_poly *mat,
                                       const uint8_t rho[PQCMCU_MLDSA_SEEDBYTES],
                                       unsigned int k, unsigned int l)
{
    for (unsigned int i = 0; i < k; i++) {
        for (unsigned int j = 0; j < l; j++) {
            pqcmcu_mldsa_poly_uniform(&mat[i * l + j], rho,
                                     (uint16_t)((i << 8) | j));
        }
    }
}

/* t = A · v: for each row i, accumulate the dot product. */
void pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery(
    pqcmcu_mldsa_poly *t,
    const pqcmcu_mldsa_poly *mat,
    const pqcmcu_mldsa_poly *v,
    unsigned int k, unsigned int l)
{
    for (unsigned int i = 0; i < k; i++) {
        pqcmcu_mldsa_polyvec_pointwise_acc_montgomery(&t[i], &mat[i * l], v, l);
    }
}

/* t = A · v with A expanded on the fly from rho.  Only 2 polys of scratch
 * (Aij + tmp) ever live, instead of the K·L poly matrix the non-streamed
 * version requires.  Bit-identical output (same nonces, same sampling). */
void pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery_streamed(
    pqcmcu_mldsa_poly *t,
    const uint8_t rho[PQCMCU_MLDSA_SEEDBYTES],
    const pqcmcu_mldsa_poly *v,
    unsigned int k, unsigned int l)
{
    pqcmcu_mldsa_poly Aij, tmp;
    for (unsigned int i = 0; i < k; i++) {
        pqcmcu_mldsa_poly_uniform(&Aij, rho, (uint16_t)((i << 8) | 0));
        pqcmcu_mldsa_poly_pointwise_montgomery(&t[i], &Aij, &v[0]);
        for (unsigned int j = 1; j < l; j++) {
            pqcmcu_mldsa_poly_uniform(&Aij, rho, (uint16_t)((i << 8) | j));
            pqcmcu_mldsa_poly_pointwise_montgomery(&tmp, &Aij, &v[j]);
            pqcmcu_mldsa_poly_add(&t[i], &t[i], &tmp);
        }
    }
}
