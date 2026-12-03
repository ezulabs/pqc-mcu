/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * pqc-mcu: ML-KEM-512 (FIPS 203 security level 1)
 *
 * Public API.  All randomness must be supplied by the caller; the library
 * does not perform any I/O or read system entropy.
 *
 *   pqcmcu_mlkem512_keypair(pk, sk, randomness[64]) - generate key pair
 *   pqcmcu_mlkem512_enc(ct, ss, pk, randomness[32]) - encapsulate
 *   pqcmcu_mlkem512_dec(ss, ct, sk)                 - decapsulate
 *
 * Sizes (bytes):
 *   pk = 800, sk = 1632, ct = 768, ss = 32
 */
#ifndef PQCMCU_MLKEM512_H
#define PQCMCU_MLKEM512_H

#include "pqcmcu/internal/params.h"
#include <stdint.h>

#define PQCMCU_MLKEM512_PUBLICKEYBYTES  PQCMCU_MLKEM_PUBLICKEYBYTES   /* 800 */
#define PQCMCU_MLKEM512_SECRETKEYBYTES  PQCMCU_MLKEM_SECRETKEYBYTES   /* 1632 */
#define PQCMCU_MLKEM512_CIPHERTEXTBYTES PQCMCU_MLKEM_CIPHERTEXTBYTES  /* 768 */
#define PQCMCU_MLKEM512_SSBYTES         PQCMCU_SSBYTES                /* 32 */
#define PQCMCU_MLKEM512_KEYGEN_RANDBYTES (2 * PQCMCU_SYMBYTES)         /* 64 */
#define PQCMCU_MLKEM512_ENC_RANDBYTES    PQCMCU_SYMBYTES               /* 32 */

void pqcmcu_mlkem512_keypair(uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES],
                            uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES],
                            const uint8_t randomness[PQCMCU_MLKEM512_KEYGEN_RANDBYTES]);

void pqcmcu_mlkem512_enc(uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES],
                        uint8_t ss[PQCMCU_MLKEM512_SSBYTES],
                        const uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES],
                        const uint8_t randomness[PQCMCU_MLKEM512_ENC_RANDBYTES]);

void pqcmcu_mlkem512_dec(uint8_t ss[PQCMCU_MLKEM512_SSBYTES],
                        const uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES],
                        const uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES]);

#endif /* PQCMCU_MLKEM512_H */
