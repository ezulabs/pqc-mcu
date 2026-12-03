/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Polynomial-vector helpers for ML-DSA.
 *
 * No struct typedef per variant — the caller declares the appropriate
 * `pqcmcu_mldsa_poly v[K]` / `[L]` array on the stack and passes a
 * pointer plus length to these helpers.  This avoids the proliferation
 * of polyvec_l_44 / polyvec_k_44 / polyvec_l_65 / ... types at no
 * runtime cost (the length is a compile-time constant in every caller).
 *
 * Matrix helpers (matrix_expand, matrix_pointwise) take both K and L
 * since the matrix is K rows of L polynomials.
 */
#ifndef PQCMCU_INTERNAL_MLDSA_POLYVEC_H
#define PQCMCU_INTERNAL_MLDSA_POLYVEC_H

#include <stdint.h>
#include "pqcmcu/internal/mldsa/poly.h"

/* --- Per-poly maps applied across a vector ------------------------------ */
void pqcmcu_mldsa_polyvec_ntt(pqcmcu_mldsa_poly *v, unsigned int len);
void pqcmcu_mldsa_polyvec_invntt_tomont(pqcmcu_mldsa_poly *v, unsigned int len);
void pqcmcu_mldsa_polyvec_add(pqcmcu_mldsa_poly *c,
                             const pqcmcu_mldsa_poly *a,
                             const pqcmcu_mldsa_poly *b, unsigned int len);
void pqcmcu_mldsa_polyvec_sub(pqcmcu_mldsa_poly *c,
                             const pqcmcu_mldsa_poly *a,
                             const pqcmcu_mldsa_poly *b, unsigned int len);
void pqcmcu_mldsa_polyvec_reduce(pqcmcu_mldsa_poly *v, unsigned int len);
void pqcmcu_mldsa_polyvec_caddq(pqcmcu_mldsa_poly *v, unsigned int len);
void pqcmcu_mldsa_polyvec_shiftl(pqcmcu_mldsa_poly *v, unsigned int len);

/* Returns 1 if max(|coeff|) in any poly >= B, else 0.  Const-time over
 * the entire vector. */
int pqcmcu_mldsa_polyvec_chknorm(const pqcmcu_mldsa_poly *v,
                                unsigned int len, int32_t B);

/* power2round / decompose / make_hint / use_hint per-poly across the
 * vector.  Same gamma2 semantics as the per-poly version. */
void pqcmcu_mldsa_polyvec_power2round(pqcmcu_mldsa_poly *v1,
                                     pqcmcu_mldsa_poly *v0,
                                     const pqcmcu_mldsa_poly *v,
                                     unsigned int len);
void pqcmcu_mldsa_polyvec_decompose(pqcmcu_mldsa_poly *v1,
                                   pqcmcu_mldsa_poly *v0,
                                   const pqcmcu_mldsa_poly *v,
                                   unsigned int len, int32_t gamma2);
unsigned int pqcmcu_mldsa_polyvec_make_hint(pqcmcu_mldsa_poly *h,
                                           const pqcmcu_mldsa_poly *v0,
                                           const pqcmcu_mldsa_poly *v1,
                                           unsigned int len, int32_t gamma2);
void pqcmcu_mldsa_polyvec_use_hint(pqcmcu_mldsa_poly *b,
                                  const pqcmcu_mldsa_poly *a,
                                  const pqcmcu_mldsa_poly *h,
                                  unsigned int len, int32_t gamma2);

/* Multiply each poly in v by the same scalar poly c (in NTT form).
 * Pointwise Montgomery: r[i] = c * v[i] / R, all in NTT form. */
void pqcmcu_mldsa_polyvec_pointwise_poly_montgomery(
    pqcmcu_mldsa_poly *r,
    const pqcmcu_mldsa_poly *c,
    const pqcmcu_mldsa_poly *v, unsigned int len);

/* Inner-product accumulate:  r = sum_{i=0..l-1} a[i] * b[i] / R.
 * Inputs in NTT form; result in NTT form. */
void pqcmcu_mldsa_polyvec_pointwise_acc_montgomery(
    pqcmcu_mldsa_poly *r,
    const pqcmcu_mldsa_poly *a,
    const pqcmcu_mldsa_poly *b, unsigned int l);

/* --- Matrix helpers ----------------------------------------------------- *
 * mat is a K-by-L matrix, stored row-major as a flat array of K*L polys. */

/* Expand matrix A from the public seed rho. */
void pqcmcu_mldsa_polyvec_matrix_expand(pqcmcu_mldsa_poly *mat,
                                       const uint8_t rho[PQCMCU_MLDSA_SEEDBYTES],
                                       unsigned int k, unsigned int l);

/* t = A · v, where A is K-by-L matrix, v is L-vector.  Inputs in NTT form,
 * result in NTT form (Montgomery-domain pointwise sum). */
void pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery(
    pqcmcu_mldsa_poly *t,
    const pqcmcu_mldsa_poly *mat,
    const pqcmcu_mldsa_poly *v,
    unsigned int k, unsigned int l);

/* Streamed variant: expands A row-by-row from rho on the fly instead of
 * taking a precomputed matrix.  Saves K·L poly slots (16 KB for ML-DSA-44,
 * up to 57 KB for ML-DSA-87) at the cost of re-running poly_uniform per
 * call — significant for ML-DSA Sign which calls this once per rejection
 * iteration (~4 expected), but the memory savings make ML-DSA-44 feasible
 * on tight-RAM targets.  Output is bit-identical to the non-streamed
 * version (same SHAKE128 sampling, same nonces). */
void pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery_streamed(
    pqcmcu_mldsa_poly *t,
    const uint8_t rho[PQCMCU_MLDSA_SEEDBYTES],
    const pqcmcu_mldsa_poly *v,
    unsigned int k, unsigned int l);

#endif /* PQCMCU_INTERNAL_MLDSA_POLYVEC_H */
