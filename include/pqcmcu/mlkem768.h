/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * pqc-mcu: ML-KEM-768 (FIPS 203 security level 3)
 *
 * Public API.  All randomness must be supplied by the caller; the library
 * does not perform any I/O or read system entropy.
 *
 * Sizes (bytes):
 *   pk = 1184, sk = 2400, ct = 1088, ss = 32
 */
#ifndef PQCMCU_MLKEM768_H
#define PQCMCU_MLKEM768_H

#include <stdint.h>

#define PQCMCU_MLKEM768_PUBLICKEYBYTES   1184
#define PQCMCU_MLKEM768_SECRETKEYBYTES   2400
#define PQCMCU_MLKEM768_CIPHERTEXTBYTES  1088
#define PQCMCU_MLKEM768_SSBYTES          32
#define PQCMCU_MLKEM768_KEYGEN_RANDBYTES 64
#define PQCMCU_MLKEM768_ENC_RANDBYTES    32

void pqcmcu_mlkem768_keypair(uint8_t pk[PQCMCU_MLKEM768_PUBLICKEYBYTES],
                            uint8_t sk[PQCMCU_MLKEM768_SECRETKEYBYTES],
                            const uint8_t randomness[PQCMCU_MLKEM768_KEYGEN_RANDBYTES]);

void pqcmcu_mlkem768_enc(uint8_t ct[PQCMCU_MLKEM768_CIPHERTEXTBYTES],
                        uint8_t ss[PQCMCU_MLKEM768_SSBYTES],
                        const uint8_t pk[PQCMCU_MLKEM768_PUBLICKEYBYTES],
                        const uint8_t randomness[PQCMCU_MLKEM768_ENC_RANDBYTES]);

void pqcmcu_mlkem768_dec(uint8_t ss[PQCMCU_MLKEM768_SSBYTES],
                        const uint8_t ct[PQCMCU_MLKEM768_CIPHERTEXTBYTES],
                        const uint8_t sk[PQCMCU_MLKEM768_SECRETKEYBYTES]);

#endif /* PQCMCU_MLKEM768_H */
