/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Verify a NIST CAVP-style `.rsp` file against our ML-KEM implementation.
 *
 * For each record in the file:
 *   1. Re-seed AES-256-CTR-DRBG with `seed`.
 *   2. Derive r_kg (64 bytes) and r_enc (32 bytes).
 *   3. Run keypair + enc + dec.
 *   4. Verify pk, sk, ct, ss match the record byte-for-byte.
 *   5. Verify the decapsulation reproduces ss.
 *
 * Usage:  verify_kat <variant: 512|768|1024> <path-to-rsp>
 * Exit code: 0 on full success, 1 on any mismatch.
 *
 * Plug in real NIST CAVP files the same way:
 *     ./build/verify_kat 512 path/to/PQCkemKAT_1632.rsp
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aes_drbg.h"
#include "kat_rsp.h"
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/mlkem768.h"
#include "pqcmcu/mlkem1024.h"

typedef void (*kp_fn)(uint8_t *, uint8_t *, const uint8_t *);
typedef void (*enc_fn)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
typedef void (*dec_fn)(uint8_t *, const uint8_t *, const uint8_t *);

static int verify_file(const char *path, kp_fn kp, enc_fn enc, dec_fn dec,
                       size_t pkn, size_t skn, size_t ctn)
{
    FILE *fp = fopen(path, "r");
    if (!fp) { perror(path); return 1; }

    pqcmcu_kat_record_t rec;
    static uint8_t pk_got[1568], sk_got[3168], ct_got[1568];
    int n_pass = 0, n_fail = 0;

    int r;
    while ((r = pqcmcu_kat_read(fp, &rec)) > 0) {
        if (rec.pk_len != pkn || rec.sk_len != skn || rec.ct_len != ctn) {
            fprintf(stderr, "record %d: size mismatch (got pk=%zu sk=%zu ct=%zu, "
                            "expected pk=%zu sk=%zu ct=%zu)\n",
                    rec.count, rec.pk_len, rec.sk_len, rec.ct_len, pkn, skn, ctn);
            n_fail++;
            continue;
        }

        pqcmcu_test_drbg_ctx kat;
        pqcmcu_test_drbg_init(&kat, rec.seed);
        uint8_t r_kg[64], r_enc[32];
        pqcmcu_test_drbg_bytes(&kat, r_kg, 64);
        pqcmcu_test_drbg_bytes(&kat, r_enc, 32);

        uint8_t ss_got[32], ss_dec[32];
        kp(pk_got, sk_got, r_kg);
        enc(ct_got, ss_got, pk_got, r_enc);
        dec(ss_dec, ct_got, sk_got);

        int ok = (memcmp(pk_got, rec.pk, pkn) == 0)
              && (memcmp(sk_got, rec.sk, skn) == 0)
              && (memcmp(ct_got, rec.ct, ctn) == 0)
              && (memcmp(ss_got, rec.ss, 32)  == 0)
              && (memcmp(ss_dec, rec.ss, 32)  == 0);
        if (ok) n_pass++; else {
            n_fail++;
            fprintf(stderr, "record %d: MISMATCH\n", rec.count);
        }
    }
    fclose(fp);

    if (r < 0) {
        fprintf(stderr, "parse error in %s\n", path);
        return 1;
    }

    printf("%-30s  %d pass, %d fail\n", path, n_pass, n_fail);
    return n_fail == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <512|768|1024> <path.rsp>\n", argv[0]);
        return 2;
    }

    const char *variant = argv[1];
    const char *path    = argv[2];

    if (strcmp(variant, "512") == 0) {
        return verify_file(path, pqcmcu_mlkem512_keypair, pqcmcu_mlkem512_enc,
                           pqcmcu_mlkem512_dec, 800, 1632, 768);
    }
    if (strcmp(variant, "768") == 0) {
        return verify_file(path, pqcmcu_mlkem768_keypair, pqcmcu_mlkem768_enc,
                           pqcmcu_mlkem768_dec, 1184, 2400, 1088);
    }
    if (strcmp(variant, "1024") == 0) {
        return verify_file(path, pqcmcu_mlkem1024_keypair, pqcmcu_mlkem1024_enc,
                           pqcmcu_mlkem1024_dec, 1568, 3168, 1568);
    }
    fprintf(stderr, "unknown variant '%s'; expected 512|768|1024\n", variant);
    return 2;
}
