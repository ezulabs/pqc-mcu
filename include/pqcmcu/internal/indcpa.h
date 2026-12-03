/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * K-PKE (IND-CPA secure public-key encryption) layer of ML-KEM-512.
 * FIPS 203 §5.
 */
#ifndef PQCMCU_INTERNAL_INDCPA_H
#define PQCMCU_INTERNAL_INDCPA_H

#include "pqcmcu/internal/params.h"
#include <stdint.h>

void pqcmcu_indcpa_keypair(uint8_t pk[PQCMCU_INDCPA_PUBLICKEYBYTES],
                          uint8_t sk[PQCMCU_INDCPA_SECRETKEYBYTES],
                          const uint8_t coins[PQCMCU_SYMBYTES]);

void pqcmcu_indcpa_enc(uint8_t ct[PQCMCU_INDCPA_BYTES],
                      const uint8_t m[PQCMCU_INDCPA_MSGBYTES],
                      const uint8_t pk[PQCMCU_INDCPA_PUBLICKEYBYTES],
                      const uint8_t coins[PQCMCU_SYMBYTES]);

void pqcmcu_indcpa_dec(uint8_t m[PQCMCU_INDCPA_MSGBYTES],
                      const uint8_t ct[PQCMCU_INDCPA_BYTES],
                      const uint8_t sk[PQCMCU_INDCPA_SECRETKEYBYTES]);

#endif /* PQCMCU_INTERNAL_INDCPA_H */
