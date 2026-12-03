/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA-87 (FIPS 204 security level 5).
 *
 * Thin variant wrapper around the shared body in
 * include/pqcmcu/internal/mldsa/_variant_impl.h.
 *
 * Sizes (pinned by _Static_assert in mldsa87_params.h):
 *   pk  2592 bytes
 *   sk  4896 bytes
 *   sig 4627 bytes
 */

#include "pqcmcu/mldsa87.h"
#include "pqcmcu/internal/mldsa/poly.h"
#include "pqcmcu/internal/mldsa/polyvec.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mem.h"
#include "pqcmcu/internal/ct.h"

#define PQCMCU_VARIANT_PREFIX  pqcmcu_mldsa87

#define K        8
#define L        7
#define TAU      60
#define ETA      2
#define BETA     120          /* TAU * ETA */
#define OMEGA    75
#define GAMMA1   (1L << 19)
#define GAMMA2   ((PQCMCU_MLDSA_Q - 1) / 32)
#define CTILDE   PQCMCU_MLDSA87_CTILDEBYTES

#define POLYETA_PACKEDBYTES   PQCMCU_MLDSA87_POLYETA_PACKEDBYTES
#define POLYZ_PACKEDBYTES     PQCMCU_MLDSA87_POLYZ_PACKEDBYTES
#define POLYW1_PACKEDBYTES    PQCMCU_MLDSA87_POLYW1_PACKEDBYTES

#define PK_BYTES   PQCMCU_MLDSA87_PUBLICKEYBYTES
#define SK_BYTES   PQCMCU_MLDSA87_SECRETKEYBYTES
#define SIG_BYTES  PQCMCU_MLDSA87_SIGNATUREBYTES

#define SEEDBYTES  PQCMCU_MLDSA_SEEDBYTES
#define CRHBYTES   PQCMCU_MLDSA_CRHBYTES
#define TRBYTES    PQCMCU_MLDSA_TRBYTES

#include "pqcmcu/internal/mldsa/_variant_impl.h"
