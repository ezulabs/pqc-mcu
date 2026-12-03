/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Polynomials in Z_q[X] / (X^256 + 1) for ML-KEM-512.
 */
#ifndef PQCMCU_INTERNAL_POLY_H
#define PQCMCU_INTERNAL_POLY_H

#include <stdint.h>
#include <stddef.h>
#include "pqcmcu/internal/params.h"

/*
 * 4-byte alignment lets the M4 SIMD-pair NTT use 32-bit LDR/STR to fetch
 * two coefficients at once.  Native alignment of int16_t is 2 bytes, so we
 * widen explicitly.  Size is unchanged (512 bytes = 256 · int16).  M3 and
 * M0 scalar code paths use LDRSH/STRH and tolerate either alignment.
 */
typedef struct __attribute__((aligned(4))) {
    int16_t coeffs[PQCMCU_N];
} pqcmcu_poly;

/* Arithmetic in coefficient or NTT domain. */
void pqcmcu_poly_add(pqcmcu_poly *r, const pqcmcu_poly *a, const pqcmcu_poly *b);
void pqcmcu_poly_sub(pqcmcu_poly *r, const pqcmcu_poly *a, const pqcmcu_poly *b);
void pqcmcu_poly_reduce(pqcmcu_poly *r);          /* in-place Barrett reduce */
void pqcmcu_poly_tomont(pqcmcu_poly *r);          /* multiply each coeff by MONT */

/* NTT */
void pqcmcu_poly_ntt(pqcmcu_poly *r);             /* forward NTT, in-place */
void pqcmcu_poly_invntt_tomont(pqcmcu_poly *r);   /* inverse NTT + Montgomery factor */
void pqcmcu_poly_basemul_montgomery(pqcmcu_poly *r,
                                   const pqcmcu_poly *a,
                                   const pqcmcu_poly *b);

/* Sampling */
void pqcmcu_poly_cbd_eta1(pqcmcu_poly *r, const uint8_t buf[PQCMCU_ETA1 * PQCMCU_N / 4]);
void pqcmcu_poly_cbd_eta2(pqcmcu_poly *r, const uint8_t buf[PQCMCU_ETA2 * PQCMCU_N / 4]);

/* Serialization */
void pqcmcu_poly_tobytes(uint8_t r[PQCMCU_POLYBYTES], const pqcmcu_poly *a);
void pqcmcu_poly_frombytes(pqcmcu_poly *r, const uint8_t a[PQCMCU_POLYBYTES]);

/* Compression — dv=4 (used by ML-KEM-512 and ML-KEM-768) */
void pqcmcu_poly_compress(uint8_t r[PQCMCU_POLYCOMPRESSEDBYTES_DV], const pqcmcu_poly *a);
void pqcmcu_poly_decompress(pqcmcu_poly *r, const uint8_t a[PQCMCU_POLYCOMPRESSEDBYTES_DV]);

/* Compression — dv=5 (used by ML-KEM-1024).  160 bytes per polynomial. */
void pqcmcu_poly_compress_dv5(uint8_t r[160], const pqcmcu_poly *a);
void pqcmcu_poly_decompress_dv5(pqcmcu_poly *r, const uint8_t a[160]);

/* Compression — du=11 (used by ML-KEM-1024 vectors).  352 bytes per polynomial. */
void pqcmcu_poly_compress_du11(uint8_t r[352], const pqcmcu_poly *a);
void pqcmcu_poly_decompress_du11(pqcmcu_poly *r, const uint8_t a[352]);

/* Message encoding/decoding */
void pqcmcu_poly_frommsg(pqcmcu_poly *r, const uint8_t msg[PQCMCU_INDCPA_MSGBYTES]);
void pqcmcu_poly_tomsg(uint8_t msg[PQCMCU_INDCPA_MSGBYTES], const pqcmcu_poly *a);

#endif /* PQCMCU_INTERNAL_POLY_H */
