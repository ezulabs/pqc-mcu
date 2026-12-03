/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-44 parameter set (FIPS 204 security level 2).
 *
 * Sizes:
 *   public key    1312 bytes
 *   secret key    2560 bytes
 *   signature     2420 bytes
 *
 * Per FIPS 204 Table 1:
 *   q = 8380417   (shared via params.h)
 *   tau    = 39       challenge weight (Hamming weight of c)
 *   gamma1 = 2^17     z bound; uses 18-bit packing
 *   gamma2 = (q-1)/88 low-bit-drop bound for w (high bits); 6-bit w1 packing
 *   k = 4, l = 4      matrix A is 4x4
 *   eta = 2           secret bound: 3-bit s1/s2 packing
 *   beta = tau * eta = 78
 *   omega = 80        hint vector weight bound
 */
#ifndef PQCMCU_INTERNAL_MLDSA_MLDSA44_PARAMS_H
#define PQCMCU_INTERNAL_MLDSA_MLDSA44_PARAMS_H

#include "pqcmcu/internal/mldsa/params.h"

#define PQCMCU_MLDSA44_K            4
#define PQCMCU_MLDSA44_L            4
#define PQCMCU_MLDSA44_TAU          39
#define PQCMCU_MLDSA44_ETA          2
#define PQCMCU_MLDSA44_GAMMA1       (1L << 17)
#define PQCMCU_MLDSA44_GAMMA2       ((PQCMCU_MLDSA_Q - 1) / 88)
#define PQCMCU_MLDSA44_BETA         (PQCMCU_MLDSA44_TAU * PQCMCU_MLDSA44_ETA)
#define PQCMCU_MLDSA44_OMEGA        80
#define PQCMCU_MLDSA44_CTILDEBYTES  32       /* 2 * 128 / 8 */

/* Per-variant bit-pack widths */
#define PQCMCU_MLDSA44_POLYZ_PACKEDBYTES     576   /* gamma1 = 2^17 → 18 bits × 256 / 8 */
#define PQCMCU_MLDSA44_POLYW1_PACKEDBYTES    192   /* gamma2 = (q-1)/88 → 6 bits × 256 / 8 */
#define PQCMCU_MLDSA44_POLYETA_PACKEDBYTES    96   /* eta = 2 → 3 bits × 256 / 8 */

/* Public/secret-key and signature sizes (deterministic from above) */
#define PQCMCU_MLDSA44_PUBLICKEYBYTES \
    (PQCMCU_MLDSA_SEEDBYTES + \
     PQCMCU_MLDSA44_K * PQCMCU_MLDSA_POLYT1_PACKEDBYTES)

#define PQCMCU_MLDSA44_SECRETKEYBYTES \
    (2 * PQCMCU_MLDSA_SEEDBYTES + PQCMCU_MLDSA_TRBYTES + \
     (PQCMCU_MLDSA44_L + PQCMCU_MLDSA44_K) * PQCMCU_MLDSA44_POLYETA_PACKEDBYTES + \
     PQCMCU_MLDSA44_K * PQCMCU_MLDSA_POLYT0_PACKEDBYTES)

#define PQCMCU_MLDSA44_SIGNATUREBYTES \
    (PQCMCU_MLDSA44_CTILDEBYTES + \
     PQCMCU_MLDSA44_L * PQCMCU_MLDSA44_POLYZ_PACKEDBYTES + \
     PQCMCU_MLDSA44_OMEGA + PQCMCU_MLDSA44_K)

/* Sanity: these must equal the FIPS 204 values exactly. */
_Static_assert(PQCMCU_MLDSA44_PUBLICKEYBYTES   == 1312, "ML-DSA-44 pk size");
_Static_assert(PQCMCU_MLDSA44_SECRETKEYBYTES   == 2560, "ML-DSA-44 sk size");
_Static_assert(PQCMCU_MLDSA44_SIGNATUREBYTES   == 2420, "ML-DSA-44 sig size");

#endif /* PQCMCU_INTERNAL_MLDSA_MLDSA44_PARAMS_H */
