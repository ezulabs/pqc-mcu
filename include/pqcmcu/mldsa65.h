/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-65 (FIPS 204, NIST security level 3) — public API.
 *
 * Sizes:
 *   public key    1952 bytes
 *   secret key    4032 bytes
 *   signature     3309 bytes
 *
 * See pqcmcu/mldsa44.h for the API contract and usage notes — ML-DSA-65
 * differs only in parameter sizes.
 */
#ifndef PQCMCU_MLDSA65_H
#define PQCMCU_MLDSA65_H

#include <stdint.h>
#include <stddef.h>
#include "pqcmcu/internal/mldsa/mldsa65_params.h"

#define PQCMCU_MLDSA65_KEYGEN_RANDBYTES   PQCMCU_MLDSA_SEEDBYTES

void pqcmcu_mldsa65_keypair(uint8_t pk[PQCMCU_MLDSA65_PUBLICKEYBYTES],
                           uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES],
                           const uint8_t seed[PQCMCU_MLDSA65_KEYGEN_RANDBYTES]);

int pqcmcu_mldsa65_sign(uint8_t sig[PQCMCU_MLDSA65_SIGNATUREBYTES],
                       size_t *sig_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES]);

int pqcmcu_mldsa65_verify(const uint8_t *sig, size_t sig_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t pk[PQCMCU_MLDSA65_PUBLICKEYBYTES]);

int pqcmcu_mldsa65_sign_with_ctx(uint8_t sig[PQCMCU_MLDSA65_SIGNATUREBYTES],
                                size_t *sig_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *ctx, size_t ctx_len,
                                const uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES]);

int pqcmcu_mldsa65_verify_with_ctx(const uint8_t *sig, size_t sig_len,
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t *ctx, size_t ctx_len,
                                  const uint8_t pk[PQCMCU_MLDSA65_PUBLICKEYBYTES]);

int pqcmcu_mldsa65_sign_internal(uint8_t sig[PQCMCU_MLDSA65_SIGNATUREBYTES],
                                size_t *sig_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *ctx, size_t ctx_len,
                                const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                const uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES]);

int pqcmcu_mldsa65_sign_internal_raw(uint8_t sig[PQCMCU_MLDSA65_SIGNATUREBYTES],
                                    size_t *sig_len,
                                    const uint8_t *msg, size_t msg_len,
                                    const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                    const uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES]);

int pqcmcu_mldsa65_sign_with_external_mu(uint8_t sig[PQCMCU_MLDSA65_SIGNATUREBYTES],
                                        size_t *sig_len,
                                        const uint8_t mu[PQCMCU_MLDSA_CRHBYTES],
                                        const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                        const uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES]);

int pqcmcu_mldsa65_verify_internal_raw(const uint8_t *sig, size_t sig_len,
                                      const uint8_t *msg, size_t msg_len,
                                      const uint8_t pk[PQCMCU_MLDSA65_PUBLICKEYBYTES]);

int pqcmcu_mldsa65_verify_with_external_mu(const uint8_t *sig, size_t sig_len,
                                          const uint8_t mu[PQCMCU_MLDSA_CRHBYTES],
                                          const uint8_t pk[PQCMCU_MLDSA65_PUBLICKEYBYTES]);

/* Metrics variant of sign_internal — see mldsa44.h for full semantics. */
int pqcmcu_mldsa65_sign_internal_metrics(
    uint8_t sig[PQCMCU_MLDSA65_SIGNATUREBYTES],
    size_t *sig_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
    const uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES],
    unsigned int *iters_out);

#endif /* PQCMCU_MLDSA65_H */
