/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-KEM-512 parameter set (FIPS 203, security level 1).
 */
#ifndef PQCMCU_INTERNAL_PARAMS_H
#define PQCMCU_INTERNAL_PARAMS_H

#define PQCMCU_N            256       /* polynomial degree */
#define PQCMCU_K            2         /* dimension k */
#define PQCMCU_ETA1         3         /* CBD parameter for secret/error */
#define PQCMCU_ETA2         2         /* CBD parameter for noise */
#define PQCMCU_DU           10        /* compression bits for ciphertext u */
#define PQCMCU_DV           4         /* compression bits for ciphertext v */

#define PQCMCU_SYMBYTES     32        /* hash/seed/randomness size */
#define PQCMCU_SSBYTES      32        /* shared secret size */
#define PQCMCU_POLYBYTES    384       /* 256 * 12 / 8 */
#define PQCMCU_POLYVECBYTES (PQCMCU_K * PQCMCU_POLYBYTES)

/* Compressed sizes */
#define PQCMCU_POLYCOMPRESSEDBYTES_DV     (PQCMCU_DV * PQCMCU_N / 8)   /* 128 */
#define PQCMCU_POLYVECCOMPRESSEDBYTES_DU  (PQCMCU_K * PQCMCU_DU * PQCMCU_N / 8)  /* 640 */

/* IND-CPA sizes */
#define PQCMCU_INDCPA_MSGBYTES        PQCMCU_SYMBYTES
#define PQCMCU_INDCPA_PUBLICKEYBYTES  (PQCMCU_POLYVECBYTES + PQCMCU_SYMBYTES)         /* 800 */
#define PQCMCU_INDCPA_SECRETKEYBYTES  PQCMCU_POLYVECBYTES                            /* 768 */
#define PQCMCU_INDCPA_BYTES \
    (PQCMCU_POLYVECCOMPRESSEDBYTES_DU + PQCMCU_POLYCOMPRESSEDBYTES_DV)               /* 768 */

/* ML-KEM sizes */
#define PQCMCU_MLKEM_PUBLICKEYBYTES   PQCMCU_INDCPA_PUBLICKEYBYTES                   /* 800 */
#define PQCMCU_MLKEM_SECRETKEYBYTES \
    (PQCMCU_INDCPA_SECRETKEYBYTES + PQCMCU_INDCPA_PUBLICKEYBYTES + 2 * PQCMCU_SYMBYTES) /* 1632 */
#define PQCMCU_MLKEM_CIPHERTEXTBYTES  PQCMCU_INDCPA_BYTES                            /* 768 */

#endif /* PQCMCU_INTERNAL_PARAMS_H */
