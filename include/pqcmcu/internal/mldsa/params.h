/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Parameters shared by all ML-DSA variants (FIPS 204).
 *
 * Per-variant constants (K, L, ETA, GAMMA1, GAMMA2, TAU, OMEGA, BETA)
 * are defined in the per-variant header (mldsa44_params.h, etc.) so that
 * each variant compiles to its own set of pre-sized objects.
 *
 * Math constants:
 *   Q     = 8380417 = 2^23 - 2^13 + 1   (the Dilithium prime)
 *   D     = 13                            (low-bit drop for Power2Round)
 *   N     = 256                           (polynomial degree)
 *
 * Reduction-helper constants (used by Montgomery and Barrett):
 *   QINV  = 58728449 = q^-1 mod 2^32      (note: 32-bit, not 16-bit like ML-KEM)
 *   MONT  = 4193792  = 2^32 mod q         (the Montgomery factor)
 *
 * Storage:
 *   Coefficients are int32_t (23-bit values + sign room).  Polynomials
 *   are 256 * int32_t = 1024 bytes — much larger than ML-KEM's 512 byte
 *   poly (int16_t).  Stack budgeting matters more for ML-DSA than for
 *   ML-KEM, especially on M0 with 16 KB SRAM.
 */
#ifndef PQCMCU_INTERNAL_MLDSA_PARAMS_H
#define PQCMCU_INTERNAL_MLDSA_PARAMS_H

#define PQCMCU_MLDSA_N             256
#define PQCMCU_MLDSA_Q             8380417L
#define PQCMCU_MLDSA_QINV          58728449L
#define PQCMCU_MLDSA_MONT          4193792L
#define PQCMCU_MLDSA_D             13

/*
 * Symmetric primitives sizes.
 *
 * Variant-independent:
 *   SEEDBYTES   xi (KeyGen randomness) and derived seeds (rho, rhoprime, K)
 *   CRHBYTES    "collision-resistant hash" output size (used for mu, rhoprime)
 *   TRBYTES     tr = SHAKE256(pk, 64) — bound into the secret key
 *   RNDBYTES    optional per-signature randomness; 0 for deterministic
 *
 * Variant-specific (defined in mldsa{44,65,87}_params.h):
 *   CTILDEBYTES  challenge-hash size = 2*lambda/8 = 32 (D44) / 48 (D65) /
 *                64 (D87).  Pre-final-FIPS-204 implementations used
 *                CRHBYTES = 64 universally; the final spec made this
 *                variant-specific to match the security level.
 */
#define PQCMCU_MLDSA_SEEDBYTES     32
#define PQCMCU_MLDSA_CRHBYTES      64
#define PQCMCU_MLDSA_TRBYTES       64
#define PQCMCU_MLDSA_RNDBYTES      32

/*
 * Bit-pack widths shared across variants (depend only on Q, D, not on K/L).
 *   T0  is 13-bit  (mod 2^D)            → 256 * 13 / 8 = 416 bytes
 *   T1  is 10-bit  ((q-1) >> D fits in 10) → 256 * 10 / 8 = 320 bytes
 */
#define PQCMCU_MLDSA_POLYT0_PACKEDBYTES   416
#define PQCMCU_MLDSA_POLYT1_PACKEDBYTES   320

#endif /* PQCMCU_INTERNAL_MLDSA_PARAMS_H */
