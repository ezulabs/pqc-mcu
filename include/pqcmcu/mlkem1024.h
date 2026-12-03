/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * pqc-mcu: ML-KEM-1024 (FIPS 203 security level 5)
 *
 * Sizes (bytes):
 *   pk = 1568, sk = 3168, ct = 1568, ss = 32
 *
 * RAM note: ML-KEM-1024 needs roughly 10–14 KB of stack during keypair/enc
 * with full A-matrix storage.  This implementation uses row-by-row matrix
 * generation to keep peak stack under 6 KB — suitable for RP2040 (264KB)
 * and STM32G0 with >= 16KB RAM.  Smallest M0+ parts (4–8KB SRAM) will
 * not fit this variant; use ML-KEM-512 instead.
 */
#ifndef PQCMCU_MLKEM1024_H
#define PQCMCU_MLKEM1024_H

#include <stdint.h>

#define PQCMCU_MLKEM1024_PUBLICKEYBYTES   1568
#define PQCMCU_MLKEM1024_SECRETKEYBYTES   3168
#define PQCMCU_MLKEM1024_CIPHERTEXTBYTES  1568
#define PQCMCU_MLKEM1024_SSBYTES          32
#define PQCMCU_MLKEM1024_KEYGEN_RANDBYTES 64
#define PQCMCU_MLKEM1024_ENC_RANDBYTES    32

void pqcmcu_mlkem1024_keypair(uint8_t pk[PQCMCU_MLKEM1024_PUBLICKEYBYTES],
                             uint8_t sk[PQCMCU_MLKEM1024_SECRETKEYBYTES],
                             const uint8_t randomness[PQCMCU_MLKEM1024_KEYGEN_RANDBYTES]);

void pqcmcu_mlkem1024_enc(uint8_t ct[PQCMCU_MLKEM1024_CIPHERTEXTBYTES],
                         uint8_t ss[PQCMCU_MLKEM1024_SSBYTES],
                         const uint8_t pk[PQCMCU_MLKEM1024_PUBLICKEYBYTES],
                         const uint8_t randomness[PQCMCU_MLKEM1024_ENC_RANDBYTES]);

void pqcmcu_mlkem1024_dec(uint8_t ss[PQCMCU_MLKEM1024_SSBYTES],
                         const uint8_t ct[PQCMCU_MLKEM1024_CIPHERTEXTBYTES],
                         const uint8_t sk[PQCMCU_MLKEM1024_SECRETKEYBYTES]);

#endif /* PQCMCU_MLKEM1024_H */
