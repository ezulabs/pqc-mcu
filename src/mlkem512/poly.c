/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Polynomial arithmetic in Z_q[X] / (X^256 + 1), ML-KEM-512.
 *
 * Includes the NTT, inverse NTT (with Montgomery scaling), and basemul.
 * Zeta table per the FIPS 203 NTT parameter set.
 */

#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/reduce.h"
#include "pqcmcu/internal/mem.h"
#include "pqcmcu/internal/ct.h"

/* Precomputed zeta values: pqcmcu_zetas[i] = zeta^(BitRev_7(i)) * R mod q,
 * where zeta = 17 is the primitive 256th root of unity mod q.
 * These are public-domain reference values. */
/* The pqcmcu_zetas table is referenced by both the C NTT below and (when
 * PQCMCU_USE_ASM_NTT is defined) the hand-tuned assembly in
 * src/asm/ntt_*.S.  Exposed with a pqcmcu_ prefix so the asm files
 * can resolve it through normal linker lookup. */
const int16_t pqcmcu_zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

void pqcmcu_poly_add(pqcmcu_poly *r, const pqcmcu_poly *a, const pqcmcu_poly *b)
{
    for (int i = 0; i < PQCMCU_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] + b->coeffs[i]);
    }
}

void pqcmcu_poly_sub(pqcmcu_poly *r, const pqcmcu_poly *a, const pqcmcu_poly *b)
{
    for (int i = 0; i < PQCMCU_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] - b->coeffs[i]);
    }
}

void pqcmcu_poly_reduce(pqcmcu_poly *r)
{
    for (int i = 0; i < PQCMCU_N; i++) {
        r->coeffs[i] = pqcmcu_barrett_reduce(r->coeffs[i]);
    }
}

void pqcmcu_poly_tomont(pqcmcu_poly *r)
{
    /* Convert each coefficient to Montgomery form: x -> x * R (mod q).
     * fqmul(x, f) = x * f * R^-1 mod q. Pick f = R^2 mod q so result = x * R. */
    const int16_t f = 1353;   /* = 2^32 mod q = (R mod q)^2 mod q */
    for (int i = 0; i < PQCMCU_N; i++) {
        r->coeffs[i] = pqcmcu_fqmul(r->coeffs[i], f);
    }
}

/* Forward NTT, in-place. After call, coefficients are in NTT representation
 * with coefficients pairwise representing elements of Z_q[X] / (X^2 - zeta^k).
 * Final Barrett reduce keeps coefficients in (-q/2, q/2] so downstream
 * poly_tobytes never truncates info mod q.
 *
 * Hand-tuned assembly versions in src/asm/ntt_m3m4.S replace this C body
 * when PQCMCU_USE_ASM_NTT is defined (selected by the Makefile for
 * M3/M4 ASM=1 builds). */
#ifndef PQCMCU_USE_ASM_NTT
void pqcmcu_poly_ntt(pqcmcu_poly *r)
{
    int16_t *p = r->coeffs;
    unsigned int k = 1;

    for (unsigned int len = 128; len >= 2; len >>= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            int16_t zeta = pqcmcu_zetas[k++];
            for (unsigned int j = start; j < start + len; j++) {
                int16_t t = pqcmcu_fqmul(zeta, p[j + len]);
                p[j + len] = (int16_t)(p[j] - t);
                p[j]       = (int16_t)(p[j] + t);
            }
        }
    }

    pqcmcu_poly_reduce(r);
}
#endif /* PQCMCU_USE_ASM_NTT */

/* Inverse NTT + multiplication by Montgomery factor.
 * After call, the result is the inverse-NTT of input, additionally multiplied
 * by R (i.e., still in Montgomery form).
 *
 * Hand-tuned assembly in src/asm/ntt_m3m4.S replaces this when
 * PQCMCU_USE_ASM_NTT is defined. */
#ifndef PQCMCU_USE_ASM_NTT
void pqcmcu_poly_invntt_tomont(pqcmcu_poly *r)
{
    /* f = R^2 / 128 mod q, accounts for both the 1/n scaling of inverse NTT
     * and the Montgomery factor. f = 1441 for ML-KEM. */
    const int16_t f = 1441;
    int16_t *p = r->coeffs;
    unsigned int k = 127;

    for (unsigned int len = 2; len <= 128; len <<= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            int16_t zeta = pqcmcu_zetas[k--];
            for (unsigned int j = start; j < start + len; j++) {
                int16_t t = p[j];
                p[j]       = pqcmcu_barrett_reduce((int16_t)(t + p[j + len]));
                p[j + len] = (int16_t)(p[j + len] - t);
                p[j + len] = pqcmcu_fqmul(zeta, p[j + len]);
            }
        }
    }

    for (int j = 0; j < PQCMCU_N; j++) {
        p[j] = pqcmcu_fqmul(p[j], f);
    }
}
#endif /* PQCMCU_USE_ASM_NTT */

/* Basemul: 2-coefficient multiplication mod (X^2 - zeta).
 * (a0 + a1 X)(b0 + b1 X) = a0 b0 + zeta a1 b1 + (a0 b1 + a1 b0) X. */
static void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta)
{
    r[0] = pqcmcu_fqmul(a[1], b[1]);
    r[0] = pqcmcu_fqmul(r[0], zeta);
    r[0] = (int16_t)(r[0] + pqcmcu_fqmul(a[0], b[0]));
    r[1] = pqcmcu_fqmul(a[0], b[1]);
    r[1] = (int16_t)(r[1] + pqcmcu_fqmul(a[1], b[0]));
}

void pqcmcu_poly_basemul_montgomery(pqcmcu_poly *r,
                                   const pqcmcu_poly *a,
                                   const pqcmcu_poly *b)
{
    /* The basemul uses pqcmcu_zetas[64..127] in a specific pairwise pattern. */
    for (int i = 0; i < PQCMCU_N / 4; i++) {
        basemul(&r->coeffs[4 * i],
                &a->coeffs[4 * i],
                &b->coeffs[4 * i],
                 pqcmcu_zetas[64 + i]);
        basemul(&r->coeffs[4 * i + 2],
                &a->coeffs[4 * i + 2],
                &b->coeffs[4 * i + 2],
                (int16_t)(-pqcmcu_zetas[64 + i]));
    }
}

/* CBD with eta=3: 384 bytes -> polynomial. Used for secret/error in ML-KEM-512. */
void pqcmcu_poly_cbd_eta1(pqcmcu_poly *r, const uint8_t buf[PQCMCU_ETA1 * PQCMCU_N / 4])
{
    /* eta1 = 3: each coefficient is sampled from sum of 3 bits minus sum of 3 bits.
     * Process 3 bytes (24 bits) at a time to produce 4 coefficients. */
    for (int i = 0; i < PQCMCU_N / 4; i++) {
        uint32_t t = (uint32_t)buf[3 * i] |
                    ((uint32_t)buf[3 * i + 1] << 8) |
                    ((uint32_t)buf[3 * i + 2] << 16);
        /* d = sum of bits in each 3-bit group (0b001001001001...) of t */
        uint32_t d = t & 0x00249249U;
        d += (t >> 1) & 0x00249249U;
        d += (t >> 2) & 0x00249249U;

        for (int j = 0; j < 4; j++) {
            int16_t a = (int16_t)((d >> (6 * j))     & 0x7);
            int16_t b = (int16_t)((d >> (6 * j + 3)) & 0x7);
            r->coeffs[4 * i + j] = (int16_t)(a - b);
        }
    }
}

/* CBD with eta=2: 128 bytes -> polynomial. Used for noise in ML-KEM. */
void pqcmcu_poly_cbd_eta2(pqcmcu_poly *r, const uint8_t buf[PQCMCU_ETA2 * PQCMCU_N / 4])
{
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        uint32_t t = (uint32_t)buf[4 * i] |
                    ((uint32_t)buf[4 * i + 1] << 8) |
                    ((uint32_t)buf[4 * i + 2] << 16) |
                    ((uint32_t)buf[4 * i + 3] << 24);
        uint32_t d = t & 0x55555555U;
        d += (t >> 1) & 0x55555555U;

        for (int j = 0; j < 8; j++) {
            int16_t a = (int16_t)((d >> (4 * j))     & 0x3);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3);
            r->coeffs[8 * i + j] = (int16_t)(a - b);
        }
    }
}

/* Pack 256 coefficients into 384 bytes (12 bits each). */
void pqcmcu_poly_tobytes(uint8_t r[PQCMCU_POLYBYTES], const pqcmcu_poly *a)
{
    for (int i = 0; i < PQCMCU_N / 2; i++) {
        /* Bring each coefficient to canonical [0, q) range. */
        int16_t t0 = a->coeffs[2 * i];
        int16_t t1 = a->coeffs[2 * i + 1];
        t0 = (int16_t)(t0 + ((t0 >> 15) & PQCMCU_Q));
        t1 = (int16_t)(t1 + ((t1 >> 15) & PQCMCU_Q));
        uint16_t u0 = (uint16_t)t0;
        uint16_t u1 = (uint16_t)t1;

        r[3 * i + 0] = (uint8_t)(u0);
        r[3 * i + 1] = (uint8_t)((u0 >> 8) | (u1 << 4));
        r[3 * i + 2] = (uint8_t)(u1 >> 4);
    }
}

/* Unpack 384 bytes into 256 coefficients. */
void pqcmcu_poly_frombytes(pqcmcu_poly *r, const uint8_t a[PQCMCU_POLYBYTES])
{
    for (int i = 0; i < PQCMCU_N / 2; i++) {
        uint32_t lo = (uint32_t)a[3 * i]     | ((uint32_t)a[3 * i + 1] << 8);
        uint32_t hi = ((uint32_t)a[3 * i + 1] >> 4) | ((uint32_t)a[3 * i + 2] << 4);
        r->coeffs[2 * i]     = (int16_t)(lo & 0x0FFFU);
        r->coeffs[2 * i + 1] = (int16_t)(hi & 0x0FFFU);
    }
}

/* Compress to dv=4 bits: 256 -> 128 bytes.  Uses CT divide-by-q. */
void pqcmcu_poly_compress(uint8_t r[PQCMCU_POLYCOMPRESSEDBYTES_DV], const pqcmcu_poly *a)
{
    uint8_t t[8];
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t u = a->coeffs[8 * i + j];
            u = (int16_t)(u + ((u >> 15) & PQCMCU_Q));
            /* round((16 * u) / q) mod 16; constant-time. */
            uint32_t tmp = ((uint32_t)u << 4) + (PQCMCU_Q / 2);
            t[j] = (uint8_t)(pqcmcu_ct_div_q(tmp) & 0x0F);
        }
        r[4 * i + 0] = (uint8_t)(t[0] | (t[1] << 4));
        r[4 * i + 1] = (uint8_t)(t[2] | (t[3] << 4));
        r[4 * i + 2] = (uint8_t)(t[4] | (t[5] << 4));
        r[4 * i + 3] = (uint8_t)(t[6] | (t[7] << 4));
    }
}

void pqcmcu_poly_decompress(pqcmcu_poly *r, const uint8_t a[PQCMCU_POLYCOMPRESSEDBYTES_DV])
{
    for (int i = 0; i < PQCMCU_N / 2; i++) {
        r->coeffs[2 * i]     = (int16_t)((((uint32_t)(a[i] & 15) * PQCMCU_Q) + 8) >> 4);
        r->coeffs[2 * i + 1] = (int16_t)((((uint32_t)(a[i] >> 4)  * PQCMCU_Q) + 8) >> 4);
    }
}

/* dv=5 compress: 8 coefficients (5 bits each) packed into 5 bytes. */
void pqcmcu_poly_compress_dv5(uint8_t r[160], const pqcmcu_poly *a)
{
    uint8_t t[8];
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t u = a->coeffs[8 * i + j];
            u = (int16_t)(u + ((u >> 15) & PQCMCU_Q));
            uint32_t tmp = ((uint32_t)u << 5) + (PQCMCU_Q / 2);
            t[j] = (uint8_t)(pqcmcu_ct_div_q(tmp) & 0x1FU);
        }
        r[5 * i + 0] = (uint8_t)( t[0]       | (t[1] << 5));
        r[5 * i + 1] = (uint8_t)((t[1] >> 3) | (t[2] << 2) | (t[3] << 7));
        r[5 * i + 2] = (uint8_t)((t[3] >> 1) | (t[4] << 4));
        r[5 * i + 3] = (uint8_t)((t[4] >> 4) | (t[5] << 1) | (t[6] << 6));
        r[5 * i + 4] = (uint8_t)((t[6] >> 2) | (t[7] << 3));
    }
}

void pqcmcu_poly_decompress_dv5(pqcmcu_poly *r, const uint8_t a[160])
{
    uint8_t t[8];
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        t[0] = (uint8_t)(  a[5 * i + 0]                                          & 0x1F);
        t[1] = (uint8_t)(((a[5 * i + 0] >> 5) | (a[5 * i + 1] << 3))             & 0x1F);
        t[2] = (uint8_t)( (a[5 * i + 1] >> 2)                                    & 0x1F);
        t[3] = (uint8_t)(((a[5 * i + 1] >> 7) | (a[5 * i + 2] << 1))             & 0x1F);
        t[4] = (uint8_t)(((a[5 * i + 2] >> 4) | (a[5 * i + 3] << 4))             & 0x1F);
        t[5] = (uint8_t)( (a[5 * i + 3] >> 1)                                    & 0x1F);
        t[6] = (uint8_t)(((a[5 * i + 3] >> 6) | (a[5 * i + 4] << 2))             & 0x1F);
        t[7] = (uint8_t)( (a[5 * i + 4] >> 3)                                    & 0x1F);
        for (int j = 0; j < 8; j++) {
            uint32_t v = (uint32_t)t[j] * PQCMCU_Q;
            r->coeffs[8 * i + j] = (int16_t)((v + 16U) >> 5);
        }
    }
}

/* du=11 compress: 8 coefficients (11 bits each) packed into 11 bytes. */
void pqcmcu_poly_compress_du11(uint8_t r[352], const pqcmcu_poly *a)
{
    uint16_t t[8];
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t u = a->coeffs[8 * i + j];
            u = (int16_t)(u + ((u >> 15) & PQCMCU_Q));
            uint32_t tmp = ((uint32_t)u << 11) + (PQCMCU_Q / 2);
            t[j] = (uint16_t)(pqcmcu_ct_div_q(tmp) & 0x7FFU);
        }
        r[11 * i + 0]  = (uint8_t)( t[0]);
        r[11 * i + 1]  = (uint8_t)((t[0] >>  8) | (t[1] << 3));
        r[11 * i + 2]  = (uint8_t)((t[1] >>  5) | (t[2] << 6));
        r[11 * i + 3]  = (uint8_t)( t[2] >>  2);
        r[11 * i + 4]  = (uint8_t)((t[2] >> 10) | (t[3] << 1));
        r[11 * i + 5]  = (uint8_t)((t[3] >>  7) | (t[4] << 4));
        r[11 * i + 6]  = (uint8_t)((t[4] >>  4) | (t[5] << 7));
        r[11 * i + 7]  = (uint8_t)( t[5] >>  1);
        r[11 * i + 8]  = (uint8_t)((t[5] >>  9) | (t[6] << 2));
        r[11 * i + 9]  = (uint8_t)((t[6] >>  6) | (t[7] << 5));
        r[11 * i + 10] = (uint8_t)( t[7] >>  3);
    }
}

void pqcmcu_poly_decompress_du11(pqcmcu_poly *r, const uint8_t a[352])
{
    uint16_t t[8];
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        t[0] = (uint16_t)( ((uint16_t)a[11*i +  0])       | ((uint16_t)a[11*i +  1] << 8));
        t[1] = (uint16_t)(((uint16_t)a[11*i +  1] >>  3)  | ((uint16_t)a[11*i +  2] << 5));
        t[2] = (uint16_t)(((uint16_t)a[11*i +  2] >>  6)  | ((uint16_t)a[11*i +  3] << 2)
                                                          | ((uint16_t)a[11*i +  4] << 10));
        t[3] = (uint16_t)(((uint16_t)a[11*i +  4] >>  1)  | ((uint16_t)a[11*i +  5] << 7));
        t[4] = (uint16_t)(((uint16_t)a[11*i +  5] >>  4)  | ((uint16_t)a[11*i +  6] << 4));
        t[5] = (uint16_t)(((uint16_t)a[11*i +  6] >>  7)  | ((uint16_t)a[11*i +  7] << 1)
                                                          | ((uint16_t)a[11*i +  8] << 9));
        t[6] = (uint16_t)(((uint16_t)a[11*i +  8] >>  2)  | ((uint16_t)a[11*i +  9] << 6));
        t[7] = (uint16_t)(((uint16_t)a[11*i +  9] >>  5)  | ((uint16_t)a[11*i + 10] << 3));
        for (int j = 0; j < 8; j++) {
            uint32_t v = (uint32_t)(t[j] & 0x7FFU) * PQCMCU_Q;
            r->coeffs[8 * i + j] = (int16_t)((v + 1024U) >> 11);
        }
    }
}

/* Convert a 32-byte message to a polynomial whose coefficients are q/2 or 0. */
void pqcmcu_poly_frommsg(pqcmcu_poly *r, const uint8_t msg[PQCMCU_INDCPA_MSGBYTES])
{
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t mask = (int16_t)(-(int16_t)((msg[i] >> j) & 1));
            r->coeffs[8 * i + j] = (int16_t)(mask & ((PQCMCU_Q + 1) / 2));
        }
    }
}

/* Convert polynomial to 32-byte message via constant-time round-to-{0, q/2}. */
void pqcmcu_poly_tomsg(uint8_t msg[PQCMCU_INDCPA_MSGBYTES], const pqcmcu_poly *a)
{
    for (int i = 0; i < PQCMCU_N / 8; i++) {
        msg[i] = 0;
        for (int j = 0; j < 8; j++) {
            int16_t u = a->coeffs[8 * i + j];
            u = (int16_t)(u + ((u >> 15) & PQCMCU_Q));
            uint32_t tmp = ((uint32_t)u << 1) + (PQCMCU_Q / 2);
            uint8_t bit = (uint8_t)(pqcmcu_ct_div_q(tmp) & 1);
            msg[i] = (uint8_t)(msg[i] | (bit << j));
        }
    }
}
