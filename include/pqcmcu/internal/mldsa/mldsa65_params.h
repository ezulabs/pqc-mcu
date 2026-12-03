/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-65 parameter set (FIPS 204 security level 3).
 *
 * Sizes:
 *   public key    1952 bytes
 *   secret key    4032 bytes
 *   signature     3309 bytes
 *
 * Per FIPS 204 Table 1:
 *   tau    = 49
 *   gamma1 = 2^19      (z bound; 20-bit packing)
 *   gamma2 = (q-1)/32  (4-bit w1 packing)
 *   k = 6, l = 5
 *   eta = 4            (4-bit s1/s2 packing)
 *   beta = tau * eta = 196
 *   omega = 55
 */
#ifndef PQCMCU_INTERNAL_MLDSA_MLDSA65_PARAMS_H
#define PQCMCU_INTERNAL_MLDSA_MLDSA65_PARAMS_H

#include "pqcmcu/internal/mldsa/params.h"

#define PQCMCU_MLDSA65_K            6
#define PQCMCU_MLDSA65_L            5
#define PQCMCU_MLDSA65_TAU          49
#define PQCMCU_MLDSA65_ETA          4
#define PQCMCU_MLDSA65_GAMMA1       (1L << 19)
#define PQCMCU_MLDSA65_GAMMA2       ((PQCMCU_MLDSA_Q - 1) / 32)
#define PQCMCU_MLDSA65_BETA         (PQCMCU_MLDSA65_TAU * PQCMCU_MLDSA65_ETA)
#define PQCMCU_MLDSA65_OMEGA        55
#define PQCMCU_MLDSA65_CTILDEBYTES  48       /* 2 * 192 / 8 */

#define PQCMCU_MLDSA65_POLYZ_PACKEDBYTES     640   /* gamma1 = 2^19 → 20 bits × 256 / 8 */
#define PQCMCU_MLDSA65_POLYW1_PACKEDBYTES    128   /* gamma2 = (q-1)/32 → 4 bits × 256 / 8 */
#define PQCMCU_MLDSA65_POLYETA_PACKEDBYTES   128   /* eta = 4 → 4 bits × 256 / 8 */

#define PQCMCU_MLDSA65_PUBLICKEYBYTES \
    (PQCMCU_MLDSA_SEEDBYTES + \
     PQCMCU_MLDSA65_K * PQCMCU_MLDSA_POLYT1_PACKEDBYTES)

#define PQCMCU_MLDSA65_SECRETKEYBYTES \
    (2 * PQCMCU_MLDSA_SEEDBYTES + PQCMCU_MLDSA_TRBYTES + \
     (PQCMCU_MLDSA65_L + PQCMCU_MLDSA65_K) * PQCMCU_MLDSA65_POLYETA_PACKEDBYTES + \
     PQCMCU_MLDSA65_K * PQCMCU_MLDSA_POLYT0_PACKEDBYTES)

#define PQCMCU_MLDSA65_SIGNATUREBYTES \
    (PQCMCU_MLDSA65_CTILDEBYTES + \
     PQCMCU_MLDSA65_L * PQCMCU_MLDSA65_POLYZ_PACKEDBYTES + \
     PQCMCU_MLDSA65_OMEGA + PQCMCU_MLDSA65_K)

_Static_assert(PQCMCU_MLDSA65_PUBLICKEYBYTES   == 1952, "ML-DSA-65 pk size");
_Static_assert(PQCMCU_MLDSA65_SECRETKEYBYTES   == 4032, "ML-DSA-65 sk size");
_Static_assert(PQCMCU_MLDSA65_SIGNATUREBYTES   == 3309, "ML-DSA-65 sig size");

#endif /* PQCMCU_INTERNAL_MLDSA_MLDSA65_PARAMS_H */
