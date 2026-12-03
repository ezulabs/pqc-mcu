/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * NIST CAVP KAT pipeline test.
 *
 * Mirrors pq-crystals/kyber's PQCgenKAT_kem.c structure:
 *   master DRBG (seed = 0..47)
 *   for count in 0..N-1:
 *       seed = master_drbg.bytes(48)
 *       kat_drbg.init(seed)
 *       r_kg  = kat_drbg.bytes(64)
 *       r_enc = kat_drbg.bytes(32)
 *       (pk, sk) = keypair(r_kg)
 *       (ct, ss) = enc(pk, r_enc)
 *       ss_dec   = dec(ct, sk)
 *       assert ss == ss_dec
 *
 * For each of the three ML-KEM variants we:
 *   1. Generate N=5 records.
 *   2. Verify each individual roundtrip (enc/dec agree).
 *   3. Hash all (count, seed, pk, sk, ct, ss) tuples and pin the
 *      fingerprint.  If anything in the AES-CTR-DRBG, KAT format, or
 *      ML-KEM pipeline changes, this hash will diverge.
 *
 * The .rsp parser/writer round-trip is also exercised: we write the
 * records to an in-memory buffer using `pqcmcu_kat_write`, parse them
 * back with `pqcmcu_kat_read`, and verify field equality.
 */

#include "test_runner.h"
#include "aes_drbg.h"
#include "kat_rsp.h"
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/mlkem768.h"
#include "pqcmcu/mlkem1024.h"
#include "pqcmcu/internal/fips202.h"

#define KAT_COUNT 5

typedef enum { MLKEM_512, MLKEM_768, MLKEM_1024 } variant_t;

static void variant_sizes(variant_t v, size_t *pk, size_t *sk, size_t *ct)
{
    switch (v) {
        case MLKEM_512:  *pk = 800;  *sk = 1632; *ct = 768;  break;
        case MLKEM_768:  *pk = 1184; *sk = 2400; *ct = 1088; break;
        case MLKEM_1024: *pk = 1568; *sk = 3168; *ct = 1568; break;
    }
}

static int run_kem(variant_t v,
                   const uint8_t r_kg[64], const uint8_t r_enc[32],
                   uint8_t *pk, uint8_t *sk, uint8_t *ct,
                   uint8_t ss_enc[32], uint8_t ss_dec[32])
{
    switch (v) {
        case MLKEM_512:
            pqcmcu_mlkem512_keypair(pk, sk, r_kg);
            pqcmcu_mlkem512_enc(ct, ss_enc, pk, r_enc);
            pqcmcu_mlkem512_dec(ss_dec, ct, sk);
            return 0;
        case MLKEM_768:
            pqcmcu_mlkem768_keypair(pk, sk, r_kg);
            pqcmcu_mlkem768_enc(ct, ss_enc, pk, r_enc);
            pqcmcu_mlkem768_dec(ss_dec, ct, sk);
            return 0;
        case MLKEM_1024:
            pqcmcu_mlkem1024_keypair(pk, sk, r_kg);
            pqcmcu_mlkem1024_enc(ct, ss_enc, pk, r_enc);
            pqcmcu_mlkem1024_dec(ss_dec, ct, sk);
            return 0;
    }
    return -1;
}

/* Generate KAT_COUNT records for variant v.
 * Returns the SHA3-256 fingerprint of concatenated (count|seed|pk|sk|ct|ss)
 * over all records.  Also returns the records in *out_records (caller
 * provides storage). */
static void generate_kat(variant_t v, pqcmcu_kat_record_t *out_records,
                         uint8_t fingerprint_out[32])
{
    size_t pk_len, sk_len, ct_len;
    variant_sizes(v, &pk_len, &sk_len, &ct_len);

    /* Master DRBG (seeds the per-record seeds). */
    uint8_t master_seed[48];
    for (int i = 0; i < 48; i++) master_seed[i] = (uint8_t)i;
    pqcmcu_test_drbg_ctx master;
    pqcmcu_test_drbg_init(&master, master_seed);

    /* Hash buffer: prev_hash (32) + count (4) + seed (48) + pk + sk + ct + ss
     * for the largest variant (ML-KEM-1024 = 1568 + 3168 + 1568 + 32). */
    uint8_t hash_buf[32 + 4 + 48 + 1568 + 3168 + 1568 + 32];

    /* For SHA3-256 over all records, we accumulate by hashing
     * H = sha3(prev_h || record_bytes). */
    uint8_t accum[32] = {0};

    for (int c = 0; c < KAT_COUNT; c++) {
        pqcmcu_kat_record_t *rec = &out_records[c];
        rec->count = c;
        pqcmcu_test_drbg_bytes(&master, rec->seed, 48);

        pqcmcu_test_drbg_ctx kat;
        pqcmcu_test_drbg_init(&kat, rec->seed);
        uint8_t r_kg[64], r_enc[32];
        pqcmcu_test_drbg_bytes(&kat, r_kg, 64);
        pqcmcu_test_drbg_bytes(&kat, r_enc, 32);

        uint8_t ss_dec[32];
        run_kem(v, r_kg, r_enc, rec->pk, rec->sk, rec->ct, rec->ss, ss_dec);
        rec->pk_len = pk_len;
        rec->sk_len = sk_len;
        rec->ct_len = ct_len;
        rec->ss_len = 32;

        /* Sanity: encap and decap must agree. */
        if (memcmp(rec->ss, ss_dec, 32) != 0) {
            fprintf(stderr, "  [FAIL] KAT count %d enc/dec disagree\n", c);
            pqcmcu_tests_failed++;
            return;
        }

        /* Roll the cumulative hash. */
        size_t off = 0;
        memcpy(hash_buf + off, accum, 32); off += 32;
        hash_buf[off++] = (uint8_t)(rec->count >> 24);
        hash_buf[off++] = (uint8_t)(rec->count >> 16);
        hash_buf[off++] = (uint8_t)(rec->count >> 8);
        hash_buf[off++] = (uint8_t)(rec->count);
        memcpy(hash_buf + off, rec->seed, 48);                  off += 48;
        memcpy(hash_buf + off, rec->pk,   rec->pk_len);         off += rec->pk_len;
        memcpy(hash_buf + off, rec->sk,   rec->sk_len);         off += rec->sk_len;
        memcpy(hash_buf + off, rec->ct,   rec->ct_len);         off += rec->ct_len;
        memcpy(hash_buf + off, rec->ss,   rec->ss_len);         off += rec->ss_len;
        pqcmcu_sha3_256(accum, hash_buf, off);
    }
    memcpy(fingerprint_out, accum, 32);
}

static void check_fingerprint(const char *label, variant_t v,
                              const char *expected_hex)
{
    pqcmcu_kat_record_t recs[KAT_COUNT];
    uint8_t got[32], want[32];
    generate_kat(v, recs, got);

    for (int i = 0; i < 32; i++) {
        unsigned x;
        sscanf(&expected_hex[2 * i], "%2x", &x);
        want[i] = (uint8_t)x;
    }
    if (memcmp(got, want, 32) != 0) {
        fprintf(stderr, "  [FAIL] %s: fingerprint mismatch\n", label);
        fprintf(stderr, "    want: %s\n", expected_hex);
        fprintf(stderr, "    got:  ");
        for (int i = 0; i < 32; i++) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\n");
        pqcmcu_tests_failed++;
    }
}

/*
 * Fingerprints below are the SHA3-256 of a 5-record NIST-style KAT file
 * generated from the canonical seed (master DRBG seeded 0..47), with
 * each record produced via AES-256-CTR-DRBG seeded from the master.
 *
 * Captured after AES-256-ECB was independently validated against
 * FIPS 197 Appendix C and NIST CAVP, and the DRBG was independently
 * pinned by `drbg_canonical_seed_1024_byte_fingerprint`.
 */
TEST(kat_pipeline_mlkem512) {
    check_fingerprint("ML-KEM-512", MLKEM_512,
        "bdbac7a9a2ad617a6a55f232391adf670ef6c01b71b13c6da14caea13b363d58");
}

TEST(kat_pipeline_mlkem768) {
    check_fingerprint("ML-KEM-768", MLKEM_768,
        "ab5f93b98a01343474f03ffb4d35c9dedcaf36ab7dc382f432b80b966cee12f3");
}

TEST(kat_pipeline_mlkem1024) {
    check_fingerprint("ML-KEM-1024", MLKEM_1024,
        "725dd78007456e23658b1b767603d9523747fc7d949e0f907e36191c17a0f0f8");
}

/* Round-trip the .rsp writer/parser: write to a tmp file, parse back,
 * verify byte-exact field equality. */
TEST(rsp_writer_parser_roundtrip) {
    pqcmcu_kat_record_t rec_w, rec_r;
    rec_w.count   = 7;
    rec_w.pk_len  = 800;
    rec_w.sk_len  = 1632;
    rec_w.ct_len  = 768;
    rec_w.ss_len  = 32;
    for (size_t i = 0; i < 48; i++) rec_w.seed[i] = (uint8_t)(i * 11 + 3);
    for (size_t i = 0; i < rec_w.pk_len; i++) rec_w.pk[i] = (uint8_t)(i * 7);
    for (size_t i = 0; i < rec_w.sk_len; i++) rec_w.sk[i] = (uint8_t)(i * 13);
    for (size_t i = 0; i < rec_w.ct_len; i++) rec_w.ct[i] = (uint8_t)(i * 17);
    for (size_t i = 0; i < rec_w.ss_len; i++) rec_w.ss[i] = (uint8_t)(i * 19);

    FILE *fp = tmpfile();
    ASSERT_TRUE(fp != NULL);
    pqcmcu_kat_write(fp, &rec_w);
    rewind(fp);
    int rc = pqcmcu_kat_read(fp, &rec_r);
    fclose(fp);
    ASSERT_EQ_INT(1, rc);
    ASSERT_EQ_INT(rec_w.count, rec_r.count);
    ASSERT_EQ_BYTES(rec_w.seed, rec_r.seed, 48);
    ASSERT_EQ_INT((int)rec_w.pk_len, (int)rec_r.pk_len);
    ASSERT_EQ_BYTES(rec_w.pk, rec_r.pk, rec_w.pk_len);
    ASSERT_EQ_BYTES(rec_w.sk, rec_r.sk, rec_w.sk_len);
    ASSERT_EQ_BYTES(rec_w.ct, rec_r.ct, rec_w.ct_len);
    ASSERT_EQ_BYTES(rec_w.ss, rec_r.ss, 32);
}

int main(void) {
    RUN_TEST(rsp_writer_parser_roundtrip);
    RUN_TEST(kat_pipeline_mlkem512);
    RUN_TEST(kat_pipeline_mlkem768);
    RUN_TEST(kat_pipeline_mlkem1024);
    TEST_SUMMARY();
}
