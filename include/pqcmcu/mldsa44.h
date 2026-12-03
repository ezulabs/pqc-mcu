/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-44 (FIPS 204, NIST security level 2) — public API.
 *
 * Signature key sizes:
 *   public key    1312 bytes
 *   secret key    2560 bytes
 *   signature     2420 bytes
 *
 * Determinism: the signing API here is the deterministic variant —
 * randomness for the y mask is derived from K (secret) ⊕ mu (message
 * hash).  FIPS 204 also defines a randomized variant; pqc-mcu currently
 * ships only the deterministic flavor (no per-signature entropy).
 *
 * Usage:
 *   uint8_t seed[32];        // KeyGen randomness (from your CSPRNG)
 *   uint8_t pk[1312], sk[2560];
 *   pqcmcu_mldsa44_keypair(pk, sk, seed);
 *
 *   uint8_t sig[2420];
 *   size_t  sig_len;
 *   pqcmcu_mldsa44_sign(sig, &sig_len, msg, msg_len, sk);
 *
 *   int ok = pqcmcu_mldsa44_verify(sig, sig_len, msg, msg_len, pk);
 *   // ok == 1 → signature is valid; ok == 0 → invalid
 */
#ifndef PQCMCU_MLDSA44_H
#define PQCMCU_MLDSA44_H

#include <stdint.h>
#include <stddef.h>
#include "pqcmcu/internal/mldsa/mldsa44_params.h"

#define PQCMCU_MLDSA44_KEYGEN_RANDBYTES   PQCMCU_MLDSA_SEEDBYTES

void pqcmcu_mldsa44_keypair(uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES],
                           uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES],
                           const uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES]);

/*
 * Sign:  produces a signature in `sig`, length written to *sig_len.
 *        *sig_len is always PQCMCU_MLDSA44_SIGNATUREBYTES on success.
 * Returns 0 on success; non-zero is reserved for future error paths
 * (the current pipeline always succeeds given a valid sk).
 */
int pqcmcu_mldsa44_sign(uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES],
                       size_t *sig_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES]);

/*
 * Verify: returns 1 if the signature is valid for (msg, pk), 0 otherwise.
 * Reject reasons (all yield 0): wrong sig_len, malformed h encoding,
 * z norm out of bounds, c_tilde mismatch.
 */
int pqcmcu_mldsa44_verify(const uint8_t *sig, size_t sig_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES]);

/*
 * Context-string variants — FIPS 204 §5.4.  The ctx byte string is
 * included in the mu computation as `pre = 0x00 || len(ctx) || ctx`,
 * providing domain separation.  ctx_len must be ≤ 255; the simple
 * APIs above call these with ctx=NULL, ctx_len=0 (which still emits
 * the 2-byte pre prefix "0x00 0x00" — required for FIPS 204
 * compliance, even with empty context).
 */
int pqcmcu_mldsa44_sign_with_ctx(uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES],
                                size_t *sig_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *ctx, size_t ctx_len,
                                const uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES]);

int pqcmcu_mldsa44_verify_with_ctx(const uint8_t *sig, size_t sig_len,
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t *ctx, size_t ctx_len,
                                  const uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES]);

/*
 * Lowest-level sign with explicit `rnd` byte string for the randomized
 * mode (FIPS 204 §5.4 randomized Sign).  Pass 32 fresh bytes from a
 * CSPRNG for actual randomized signing; pass zeros for deterministic.
 * The simple `sign` and `sign_with_ctx` wrappers above call this with
 * all-zero rnd.  Exposed for KAT cross-checks that need explicit rnd.
 */
int pqcmcu_mldsa44_sign_internal(uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES],
                                size_t *sig_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *ctx, size_t ctx_len,
                                const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                const uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES]);

/*
 * sign_internal_raw / sign_with_external_mu — FIPS 204 §5.4 internal
 * signature interface, exposing the lower-level entry points that the
 * NIST ACVP "signatureInterface=internal" groups exercise:
 *   - _raw    : caller supplies a fully pre-prefixed M' (= 0x00||ctxlen||ctx||M)
 *   - _ext_mu : caller supplies a precomputed mu = SHAKE256(tr||M', 64)
 * Both take rnd explicitly; pass {0} for FIPS 204 deterministic mode.
 */
int pqcmcu_mldsa44_sign_internal_raw(uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES],
                                    size_t *sig_len,
                                    const uint8_t *msg, size_t msg_len,
                                    const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                    const uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES]);

int pqcmcu_mldsa44_sign_with_external_mu(uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES],
                                        size_t *sig_len,
                                        const uint8_t mu[PQCMCU_MLDSA_CRHBYTES],
                                        const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                        const uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES]);

int pqcmcu_mldsa44_verify_internal_raw(const uint8_t *sig, size_t sig_len,
                                      const uint8_t *msg, size_t msg_len,
                                      const uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES]);

int pqcmcu_mldsa44_verify_with_external_mu(const uint8_t *sig, size_t sig_len,
                                          const uint8_t mu[PQCMCU_MLDSA_CRHBYTES],
                                          const uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES]);

/*
 * sign_internal_metrics: same semantics as sign_internal but on success
 * writes the rejection-loop iteration count to *iters_out (>= 1).
 * iters_out may be NULL — in which case behavior is bit-identical to
 * sign_internal.  Surfaced for SCA/timing analysis hooks that need to
 * align sample windows with rejection iterations.
 */
int pqcmcu_mldsa44_sign_internal_metrics(
    uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES],
    size_t *sig_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
    const uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES],
    unsigned int *iters_out);

#endif /* PQCMCU_MLDSA44_H */
