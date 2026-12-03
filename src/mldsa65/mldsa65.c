/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-65 (FIPS 204 security level 3).
 *
 * Thin variant wrapper around the shared body in
 * include/pqcmcu/internal/mldsa/_variant_impl.h.
 *
 * Sizes (pinned by _Static_assert in mldsa65_params.h):
 *   pk  1952 bytes
 *   sk  4032 bytes
 *   sig 3309 bytes
 */

#include "pqcmcu/mldsa65.h"
#include "pqcmcu/internal/mldsa/poly.h"
#include "pqcmcu/internal/mldsa/polyvec.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"
#include "pqcmcu/internal/ct.h"

#define PQCMCU_VARIANT_PREFIX  pqcmcu_mldsa65

#define K        6
#define L        5
#define TAU      49
#define ETA      4
#define BETA     196          /* TAU * ETA */
#define OMEGA    55
#define GAMMA1   (1L << 19)
#define GAMMA2   ((PQCMCU_MLDSA_Q - 1) / 32)
#define CTILDE   PQCMCU_MLDSA65_CTILDEBYTES

#define POLYETA_PACKEDBYTES   PQCMCU_MLDSA65_POLYETA_PACKEDBYTES
#define POLYZ_PACKEDBYTES     PQCMCU_MLDSA65_POLYZ_PACKEDBYTES
#define POLYW1_PACKEDBYTES    PQCMCU_MLDSA65_POLYW1_PACKEDBYTES

#define PK_BYTES   PQCMCU_MLDSA65_PUBLICKEYBYTES
#define SK_BYTES   PQCMCU_MLDSA65_SECRETKEYBYTES
#define SIG_BYTES  PQCMCU_MLDSA65_SIGNATUREBYTES

#define SEEDBYTES  PQCMCU_MLDSA_SEEDBYTES
#define CRHBYTES   PQCMCU_MLDSA_CRHBYTES
#define TRBYTES    PQCMCU_MLDSA_TRBYTES

#include "pqcmcu/internal/mldsa/_variant_impl.h"
