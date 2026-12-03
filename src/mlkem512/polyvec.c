/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Vector-of-polynomials operations for ML-KEM-512.
 */

#include "pqcmcu/internal/polyvec.h"
#include "pqcmcu/internal/reduce.h"
#include "pqcmcu/internal/ct.h"

void pqcmcu_polyvec_add(pqcmcu_polyvec *r, const pqcmcu_polyvec *a, const pqcmcu_polyvec *b)
{
    for (int i = 0; i < PQCMCU_K; i++) {
        pqcmcu_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

void pqcmcu_polyvec_reduce(pqcmcu_polyvec *r)
{
    for (int i = 0; i < PQCMCU_K; i++) pqcmcu_poly_reduce(&r->vec[i]);
}

void pqcmcu_polyvec_ntt(pqcmcu_polyvec *r)
{
    for (int i = 0; i < PQCMCU_K; i++) pqcmcu_poly_ntt(&r->vec[i]);
}

void pqcmcu_polyvec_invntt_tomont(pqcmcu_polyvec *r)
{
    for (int i = 0; i < PQCMCU_K; i++) pqcmcu_poly_invntt_tomont(&r->vec[i]);
}

void pqcmcu_polyvec_basemul_acc_montgomery(pqcmcu_poly *r,
                                          const pqcmcu_polyvec *a,
                                          const pqcmcu_polyvec *b)
{
    pqcmcu_poly tmp;
    pqcmcu_poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);
    for (int i = 1; i < PQCMCU_K; i++) {
        pqcmcu_poly_basemul_montgomery(&tmp, &a->vec[i], &b->vec[i]);
        pqcmcu_poly_add(r, r, &tmp);
    }
    pqcmcu_poly_reduce(r);
}

void pqcmcu_polyvec_tobytes(uint8_t r[PQCMCU_POLYVECBYTES], const pqcmcu_polyvec *a)
{
    for (int i = 0; i < PQCMCU_K; i++) {
        pqcmcu_poly_tobytes(r + i * PQCMCU_POLYBYTES, &a->vec[i]);
    }
}

void pqcmcu_polyvec_frombytes(pqcmcu_polyvec *r, const uint8_t a[PQCMCU_POLYVECBYTES])
{
    for (int i = 0; i < PQCMCU_K; i++) {
        pqcmcu_poly_frombytes(&r->vec[i], a + i * PQCMCU_POLYBYTES);
    }
}

/* Compress one polynomial to du=10 bits per coefficient.
 * 256 coeffs * 10 bits = 2560 bits = 320 bytes per polynomial.
 * Uses CT divide-by-q (input max ~3.4M, within domain of pqcmcu_ct_div_q). */
static void poly_compress_du10(uint8_t r[320], const pqcmcu_poly *a)
{
    uint16_t t[4];
    for (int i = 0; i < PQCMCU_N / 4; i++) {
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

static void poly_decompress_du10(pqcmcu_poly *r, const uint8_t a[320])
{
    uint16_t t[4];
    for (int i = 0; i < PQCMCU_N / 4; i++) {
        t[0] = (uint16_t)( (uint16_t)a[5 * i + 0]            | ((uint16_t)a[5 * i + 1] << 8) );
        t[1] = (uint16_t)(((uint16_t)a[5 * i + 1] >> 2)      | ((uint16_t)a[5 * i + 2] << 6) );
        t[2] = (uint16_t)(((uint16_t)a[5 * i + 2] >> 4)      | ((uint16_t)a[5 * i + 3] << 4) );
        t[3] = (uint16_t)(((uint16_t)a[5 * i + 3] >> 6)      | ((uint16_t)a[5 * i + 4] << 2) );
        for (int j = 0; j < 4; j++) {
            uint32_t v = (uint32_t)(t[j] & 0x3FFU) * PQCMCU_Q;
            r->coeffs[4 * i + j] = (int16_t)((v + 512U) >> 10);
        }
    }
}

void pqcmcu_polyvec_compress(uint8_t r[PQCMCU_POLYVECCOMPRESSEDBYTES_DU],
                            const pqcmcu_polyvec *a)
{
    for (int i = 0; i < PQCMCU_K; i++) {
        poly_compress_du10(r + i * 320, &a->vec[i]);
    }
}

void pqcmcu_polyvec_decompress(pqcmcu_polyvec *r,
                              const uint8_t a[PQCMCU_POLYVECCOMPRESSEDBYTES_DU])
{
    for (int i = 0; i < PQCMCU_K; i++) {
        poly_decompress_du10(&r->vec[i], a + i * 320);
    }
}
