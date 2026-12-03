/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * NIST CAVP `.rsp` KAT file format support (pq-crystals/Kyber convention).
 *
 * Format:
 *   # <header line>
 *   <blank>
 *   count = 0
 *   seed = <96 hex chars (48 bytes)>
 *   pk = <hex>
 *   sk = <hex>
 *   ct = <hex>
 *   ss = <hex>
 *   <blank>
 *   count = 1
 *   ...
 */
#ifndef PQCMCU_TEST_KAT_RSP_H
#define PQCMCU_TEST_KAT_RSP_H

#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

typedef struct {
    int     count;
    uint8_t seed[48];
    /* Variable-length hex fields stored as raw bytes.  Caller provides
     * enough storage for the largest variant (pk=1568, sk=3168, ct=1568). */
    size_t  pk_len, sk_len, ct_len, ss_len;
    uint8_t pk[1568];
    uint8_t sk[3168];
    uint8_t ct[1568];
    uint8_t ss[32];
} pqcmcu_kat_record_t;

/* Read one record from `fp`.  Returns 1 on success, 0 on EOF, -1 on parse error. */
int pqcmcu_kat_read(FILE *fp, pqcmcu_kat_record_t *rec);

/* Write one record (with hex encoding). */
void pqcmcu_kat_write(FILE *fp, const pqcmcu_kat_record_t *rec);

#endif
