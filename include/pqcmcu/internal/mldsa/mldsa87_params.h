/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-87 parameter set (FIPS 204 security level 5).
 *
 * Sizes:
 *   public key    2592 bytes
 *   secret key    4896 bytes
 *   signature     4627 bytes
 *
 * Per FIPS 204 Table 1:
 *   tau    = 60
 *   gamma1 = 2^19      (z bound; 20-bit packing — same as ML-DSA-65)
 *   gamma2 = (q-1)/32  (4-bit w1 packing — same as ML-DSA-65)
 *   k = 8, l = 7
 *   eta = 2            (3-bit s1/s2 packing — same as ML-DSA-44)
 *   beta = tau * eta = 120
 *   omega = 75
 *
 * Note: ML-DSA-87 with k=8, l=7 has a worst-case stack much larger than
 * ML-DSA-44 — running on M0 with 16 KB SRAM will require row-by-row
 * matrix sampling (same technique we use for ML-KEM-1024).
 */
#ifndef PQCMCU_INTERNAL_MLDSA_MLDSA87_PARAMS_H
#define PQCMCU_INTERNAL_MLDSA_MLDSA87_PARAMS_H

#include "pqcmcu/internal/mldsa/params.h"

#define PQCMCU_MLDSA87_K            8
#define PQCMCU_MLDSA87_L            7
#define PQCMCU_MLDSA87_TAU          60
#define PQCMCU_MLDSA87_ETA          2
#define PQCMCU_MLDSA87_GAMMA1       (1L << 19)
#define PQCMCU_MLDSA87_GAMMA2       ((PQCMCU_MLDSA_Q - 1) / 32)
#define PQCMCU_MLDSA87_BETA         (PQCMCU_MLDSA87_TAU * PQCMCU_MLDSA87_ETA)
#define PQCMCU_MLDSA87_OMEGA        75
#define PQCMCU_MLDSA87_CTILDEBYTES  64       /* 2 * 256 / 8 */

#define PQCMCU_MLDSA87_POLYZ_PACKEDBYTES     640
#define PQCMCU_MLDSA87_POLYW1_PACKEDBYTES    128
#define PQCMCU_MLDSA87_POLYETA_PACKEDBYTES    96

#define PQCMCU_MLDSA87_PUBLICKEYBYTES \
    (PQCMCU_MLDSA_SEEDBYTES + \
     PQCMCU_MLDSA87_K * PQCMCU_MLDSA_POLYT1_PACKEDBYTES)

#define PQCMCU_MLDSA87_SECRETKEYBYTES \
    (2 * PQCMCU_MLDSA_SEEDBYTES + PQCMCU_MLDSA_TRBYTES + \
     (PQCMCU_MLDSA87_L + PQCMCU_MLDSA87_K) * PQCMCU_MLDSA87_POLYETA_PACKEDBYTES + \
     PQCMCU_MLDSA87_K * PQCMCU_MLDSA_POLYT0_PACKEDBYTES)

#define PQCMCU_MLDSA87_SIGNATUREBYTES \
    (PQCMCU_MLDSA87_CTILDEBYTES + \
     PQCMCU_MLDSA87_L * PQCMCU_MLDSA87_POLYZ_PACKEDBYTES + \
     PQCMCU_MLDSA87_OMEGA + PQCMCU_MLDSA87_K)

_Static_assert(PQCMCU_MLDSA87_PUBLICKEYBYTES   == 2592, "ML-DSA-87 pk size");
_Static_assert(PQCMCU_MLDSA87_SECRETKEYBYTES   == 4896, "ML-DSA-87 sk size");
_Static_assert(PQCMCU_MLDSA87_SIGNATUREBYTES   == 4627, "ML-DSA-87 sig size");

#endif /* PQCMCU_INTERNAL_MLDSA_MLDSA87_PARAMS_H */
