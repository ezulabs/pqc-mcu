/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * SHA-2 family (FIPS 180-4) — test-only, used by the ML-DSA ACVP
 * harness to compute PH(M) for HashML-DSA test vectors.
 *
 * Production users of pqc-mcu who want HashML-DSA should pre-hash their
 * message with whatever SHA-2 implementation their platform provides
 * (often hardware-accelerated on modern MCUs) and pass the resulting
 * digest plus the OID into `pqcmcu_mldsa*_sign_internal_raw` after
 * constructing M' per FIPS 204 §5.4.1.  We keep SHA-2 out of the
 * shipping library to avoid bloat.
 */
#ifndef PQCMCU_TESTS_SHA2_H
#define PQCMCU_TESTS_SHA2_H

#include <stdint.h>
#include <stddef.h>

void test_sha224     (uint8_t out[28], const uint8_t *in, size_t inlen);
void test_sha256     (uint8_t out[32], const uint8_t *in, size_t inlen);
void test_sha384     (uint8_t out[48], const uint8_t *in, size_t inlen);
void test_sha512     (uint8_t out[64], const uint8_t *in, size_t inlen);
void test_sha512_224 (uint8_t out[28], const uint8_t *in, size_t inlen);
void test_sha512_256 (uint8_t out[32], const uint8_t *in, size_t inlen);

#endif
