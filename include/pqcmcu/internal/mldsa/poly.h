/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Polynomials in Z_q[X] / (X^256 + 1) for ML-DSA (q = 8380417).
 *
 * Layout:
 *   coeffs[i] is the i-th coefficient as a signed int32.  The polynomial
 *   is held either in standard order (after sampling, before NTT, after
 *   invNTT) or in NTT (bit-reversed evaluation) order.  Callers track
 *   the form implicitly; the type itself does not distinguish.
 *
 * Notation in the comments:
 *   Q     = 8380417 (the Dilithium prime)
 *   N     = 256     (polynomial degree)
 *   D     = 13      (low-bit drop for Power2Round)
 *   R     = 2^32    (Montgomery factor)
 *   MONT  = R mod q (the constant used to lift values into Montgomery form)
 */
#ifndef PQCMCU_INTERNAL_MLDSA_POLY_H
#define PQCMCU_INTERNAL_MLDSA_POLY_H

#include <stdint.h>
#include <stddef.h>
#include "pqcmcu/internal/mldsa/params.h"

typedef struct {
    int32_t coeffs[PQCMCU_MLDSA_N];
} pqcmcu_mldsa_poly;

/* --- NTT / invNTT --------------------------------------------------------
 * Forward and inverse number-theoretic transforms.  invNTT lifts the
 * result into Montgomery form (multiplies each coefficient by R/N mod q),
 * so a round trip leaves coefficients multiplied by R relative to input.
 * Per FIPS 204 NTT spec. */
void pqcmcu_mldsa_poly_ntt(pqcmcu_mldsa_poly *a);
void pqcmcu_mldsa_poly_invntt_tomont(pqcmcu_mldsa_poly *a);

/* --- Coefficient arithmetic ---------------------------------------------- */
void pqcmcu_mldsa_poly_add(pqcmcu_mldsa_poly *c,
                          const pqcmcu_mldsa_poly *a,
                          const pqcmcu_mldsa_poly *b);
void pqcmcu_mldsa_poly_sub(pqcmcu_mldsa_poly *c,
                          const pqcmcu_mldsa_poly *a,
                          const pqcmcu_mldsa_poly *b);

/* Pointwise multiplication in Montgomery domain:
 *   c[i] = a[i] * b[i] * R^{-1} mod q
 * Inputs assumed in NTT form. */
void pqcmcu_mldsa_poly_pointwise_montgomery(pqcmcu_mldsa_poly *c,
                                           const pqcmcu_mldsa_poly *a,
                                           const pqcmcu_mldsa_poly *b);

/* In-place per-coefficient operations. */
void pqcmcu_mldsa_poly_reduce(pqcmcu_mldsa_poly *a);   /* reduce32 each coeff */
void pqcmcu_mldsa_poly_caddq(pqcmcu_mldsa_poly *a);    /* caddq each coeff */
void pqcmcu_mldsa_poly_shiftl(pqcmcu_mldsa_poly *a);   /* multiply each coeff by 2^D */

/* --- Bounds check --------------------------------------------------------
 * Returns 1 if max(|coeffs[i]|) >= B, else 0.  Constant-time over the
 * coefficients; never short-circuits.  Used to reject z, r0 in Sign. */
int pqcmcu_mldsa_poly_chknorm(const pqcmcu_mldsa_poly *a, int32_t B);

/* --- Rounding (FIPS 204 Algorithms 35, 36, 39, 40) ----------------------- *
 * power2round: a = a1*2^D + a0, |a0| <= 2^{D-1}.
 * decompose:   a = a1*(2*gamma2) + a0, |a0| <= gamma2 (with edge case at q).
 * make_hint:   produces 1 if the high-bits of (a + a0_correction) change.
 * use_hint:    applies the hint to recover the high-bits of (a + correction).
 *
 * gamma2 is a runtime parameter so all three ML-DSA variants share one
 * implementation.  ML-DSA-44 uses gamma2 = (q-1)/88; ML-DSA-65 and -87
 * use gamma2 = (q-1)/32.  The decompose/make_hint/use_hint formulas pick
 * a code path internally based on the supplied gamma2. */
void pqcmcu_mldsa_poly_power2round(pqcmcu_mldsa_poly *a1,
                                  pqcmcu_mldsa_poly *a0,
                                  const pqcmcu_mldsa_poly *a);
void pqcmcu_mldsa_poly_decompose(pqcmcu_mldsa_poly *a1,
                                pqcmcu_mldsa_poly *a0,
                                const pqcmcu_mldsa_poly *a,
                                int32_t gamma2);
unsigned int pqcmcu_mldsa_poly_make_hint(pqcmcu_mldsa_poly *h,
                                        const pqcmcu_mldsa_poly *a0,
                                        const pqcmcu_mldsa_poly *a1,
                                        int32_t gamma2);
void pqcmcu_mldsa_poly_use_hint(pqcmcu_mldsa_poly *b,
                               const pqcmcu_mldsa_poly *a,
                               const pqcmcu_mldsa_poly *h,
                               int32_t gamma2);

/* --- T0/T1 bit-packing (variant-independent, depend only on D=13) -------- *
 * Power2Round splits each coefficient into a 13-bit signed t0 in
 * (-2^{D-1}, 2^{D-1}] and a non-negative t1 of up to 10 bits.  These
 * packings serialize the per-coefficient values into byte arrays. */
void pqcmcu_mldsa_polyt0_pack(uint8_t *r, const pqcmcu_mldsa_poly *a);
void pqcmcu_mldsa_polyt0_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a);
void pqcmcu_mldsa_polyt1_pack(uint8_t *r, const pqcmcu_mldsa_poly *a);
void pqcmcu_mldsa_polyt1_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a);

/* --- Sampling (FIPS 204 §7) ---------------------------------------------- *
 * All four samplers are deterministic: same (seed, nonce) → same poly.
 *
 * uniform        — rejection sampling for a single matrix-A entry.  Reads
 *                  3 bytes at a time from SHAKE128(rho || nonce), masks
 *                  the top bit, accepts if < q.  N=256 accepts per poly.
 * uniform_eta    — small-coefficient secret sampling for s1/s2.  Reads
 *                  4-bit nibbles (eta=2) or 4-bit nibbles (eta=4) from
 *                  SHAKE256(rhoprime || nonce), maps to [-eta, eta].
 * uniform_gamma1 — sampling for y (mask in Sign).  Packs (gamma1=2^17) or
 *                  unpacks 20-bit (gamma1=2^19) chunks from SHAKE256,
 *                  maps to (-gamma1, gamma1].
 * challenge      — SampleInBall: produces c with Hamming weight tau and
 *                  values in {-1, 0, 1}.  Uses SHAKE256(c_tilde) seed. */
void pqcmcu_mldsa_poly_uniform(pqcmcu_mldsa_poly *a,
                              const uint8_t seed[PQCMCU_MLDSA_SEEDBYTES],
                              uint16_t nonce);
void pqcmcu_mldsa_poly_uniform_eta(pqcmcu_mldsa_poly *a,
                                  const uint8_t seed[PQCMCU_MLDSA_CRHBYTES],
                                  uint16_t nonce,
                                  int32_t eta);
void pqcmcu_mldsa_poly_uniform_gamma1(pqcmcu_mldsa_poly *a,
                                     const uint8_t seed[PQCMCU_MLDSA_CRHBYTES],
                                     uint16_t nonce,
                                     int32_t gamma1);
void pqcmcu_mldsa_poly_challenge(pqcmcu_mldsa_poly *c,
                                const uint8_t *seed, size_t seedlen,
                                unsigned int tau);

/* --- Variant-specific packing -------------------------------------------- *
 * eta:    3-bit/coeff when eta=2; 4-bit/coeff when eta=4
 * gamma1: 18-bit/coeff when gamma1=2^17; 20-bit/coeff when gamma1=2^19
 * gamma2: 6-bit/coeff when gamma2=(q-1)/88; 4-bit/coeff when gamma2=(q-1)/32
 *
 * The pack/unpack functions take the per-variant parameter at runtime
 * (consistent with poly_decompose / poly_uniform_eta / poly_uniform_gamma1).
 * The runtime branch is on a per-variant constant; perfectly predicted. */
void pqcmcu_mldsa_polyeta_pack(uint8_t *r, const pqcmcu_mldsa_poly *a, int32_t eta);
void pqcmcu_mldsa_polyeta_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a, int32_t eta);
void pqcmcu_mldsa_polyz_pack(uint8_t *r, const pqcmcu_mldsa_poly *a, int32_t gamma1);
void pqcmcu_mldsa_polyz_unpack(pqcmcu_mldsa_poly *r, const uint8_t *a, int32_t gamma1);
void pqcmcu_mldsa_polyw1_pack(uint8_t *r, const pqcmcu_mldsa_poly *a, int32_t gamma2);

/* --- Zeta table (defined in src/mldsa/zetas.c) --------------------------- */
extern const int32_t pqcmcu_mldsa_zetas[PQCMCU_MLDSA_N];

#endif /* PQCMCU_INTERNAL_MLDSA_POLY_H */
