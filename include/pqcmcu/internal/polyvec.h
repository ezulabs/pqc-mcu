/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Vectors of polynomials for ML-KEM-512 (K = 2).
 */
#ifndef PQCMCU_INTERNAL_POLYVEC_H
#define PQCMCU_INTERNAL_POLYVEC_H

#include "pqcmcu/internal/poly.h"

typedef struct {
    pqcmcu_poly vec[PQCMCU_K];
} pqcmcu_polyvec;

void pqcmcu_polyvec_add(pqcmcu_polyvec *r, const pqcmcu_polyvec *a, const pqcmcu_polyvec *b);
void pqcmcu_polyvec_reduce(pqcmcu_polyvec *r);
void pqcmcu_polyvec_ntt(pqcmcu_polyvec *r);
void pqcmcu_polyvec_invntt_tomont(pqcmcu_polyvec *r);

/* Dot-product-style accumulator in NTT/Montgomery domain. */
void pqcmcu_polyvec_basemul_acc_montgomery(pqcmcu_poly *r,
                                          const pqcmcu_polyvec *a,
                                          const pqcmcu_polyvec *b);

/* Serialization */
void pqcmcu_polyvec_tobytes(uint8_t r[PQCMCU_POLYVECBYTES], const pqcmcu_polyvec *a);
void pqcmcu_polyvec_frombytes(pqcmcu_polyvec *r, const uint8_t a[PQCMCU_POLYVECBYTES]);

/* Compression to du=10 bits: PQCMCU_K * 256 -> PQCMCU_K * 320 bytes = 640. */
void pqcmcu_polyvec_compress(uint8_t r[PQCMCU_POLYVECCOMPRESSEDBYTES_DU],
                            const pqcmcu_polyvec *a);
void pqcmcu_polyvec_decompress(pqcmcu_polyvec *r,
                              const uint8_t a[PQCMCU_POLYVECCOMPRESSEDBYTES_DU]);

#endif /* PQCMCU_INTERNAL_POLYVEC_H */
