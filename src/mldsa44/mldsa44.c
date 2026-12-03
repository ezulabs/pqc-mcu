/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-44 (FIPS 204 security level 2).
 *
 * Thin variant wrapper: sets the per-variant constants and pulls in
 * the shared KeyGen / Sign / Verify body from
 * include/pqcmcu/internal/mldsa/_variant_impl.h.  See that header for
 * algorithmic detail and the constraints it places on its includer.
 *
 * Sizes (pinned by _Static_assert in mldsa44_params.h):
 *   pk  1312 bytes
 *   sk  2560 bytes
 *   sig 2420 bytes
 *
 * Determinism: this is the FIPS 204 deterministic Sign variant.  The
 * y-mask randomness for each rejection iteration is derived from
 * (K_seed ⊕ mu); no per-signature entropy is consumed.
 */

#include "pqcmcu/mldsa44.h"
#include "pqcmcu/internal/mldsa/poly.h"
#include "pqcmcu/internal/mldsa/polyvec.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"
#include "pqcmcu/internal/ct.h"

#define PQCMCU_VARIANT_PREFIX  pqcmcu_mldsa44

#define K        4
#define L        4
#define TAU      39
#define ETA      2
#define BETA     78           /* TAU * ETA */
#define OMEGA    80
#define GAMMA1   (1L << 17)
#define GAMMA2   ((PQCMCU_MLDSA_Q - 1) / 88)
#define CTILDE   PQCMCU_MLDSA44_CTILDEBYTES

#define POLYETA_PACKEDBYTES   PQCMCU_MLDSA44_POLYETA_PACKEDBYTES
#define POLYZ_PACKEDBYTES     PQCMCU_MLDSA44_POLYZ_PACKEDBYTES
#define POLYW1_PACKEDBYTES    PQCMCU_MLDSA44_POLYW1_PACKEDBYTES

#define PK_BYTES   PQCMCU_MLDSA44_PUBLICKEYBYTES
#define SK_BYTES   PQCMCU_MLDSA44_SECRETKEYBYTES
#define SIG_BYTES  PQCMCU_MLDSA44_SIGNATUREBYTES

#define SEEDBYTES  PQCMCU_MLDSA_SEEDBYTES
#define CRHBYTES   PQCMCU_MLDSA_CRHBYTES
#define TRBYTES    PQCMCU_MLDSA_TRBYTES

#include "pqcmcu/internal/mldsa/_variant_impl.h"
