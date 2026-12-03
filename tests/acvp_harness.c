/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * NIST ACVP-Server JSON harness for ML-KEM (FIPS 203).
 *
 * Reads the canonical ACVP test-vector files (prompt.json + expectedResults.json)
 * from the NIST ACVP-Server repository:
 *   https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
 *
 * Supported groups:
 *   keyGen                    : 25 tests × 3 variants
 *   encapDecap encapsulation  : 25 tests × 3 variants
 *   encapDecap decapsulation  : 10 tests × 3 variants
 *   encap/decapKeyCheck       : skipped (just validates key parsing — out of scope)
 *
 * Implementation note: the ACVP-Server JSON is pretty-printed in a
 * predictable, fixed-schema layout (one field per line, consistent
 * indentation).  We parse it with a small line-oriented state machine
 * rather than pulling in a full JSON library — the harness lives in
 * tests/ and is never linked into the shipping library.
 *
 * Usage:
 *   acvp_harness keygen <prompt.json> <expectedResults.json>
 *   acvp_harness encapdecap <prompt.json> <expectedResults.json>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/mlkem768.h"
#include "pqcmcu/mlkem1024.h"

typedef enum { V512, V768, V1024, V_UNKNOWN } variant_t;
typedef enum { F_NONE, F_ENCAP, F_DECAP, F_KEY_CHECK } func_t;

static variant_t parse_variant(const char *s)
{
    if (strstr(s, "512"))  return V512;
    if (strstr(s, "768"))  return V768;
    if (strstr(s, "1024")) return V1024;
    return V_UNKNOWN;
}

static func_t parse_function(const char *s)
{
    if (strstr(s, "encapsulation"))     return F_ENCAP;
    if (strstr(s, "decapsulation"))     return F_DECAP;
    if (strstr(s, "encapsulationKeyCheck")) return F_KEY_CHECK;
    if (strstr(s, "decapsulationKeyCheck")) return F_KEY_CHECK;
    return F_NONE;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen)
{
    for (size_t i = 0; i < outlen; i++) {
        unsigned int v;
        if (sscanf(&hex[2 * i], "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* Read one line.  Strip trailing whitespace. */
static int read_line(FILE *fp, char *buf, size_t buflen)
{
    if (!fgets(buf, (int)buflen, fp)) return 0;
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' '  || buf[n - 1] == '\t' ||
                     buf[n - 1] == ',')) buf[--n] = 0;
    return 1;
}

/* Match a line of the form `"name": value` (with leading whitespace).
 * Returns 1 if matched; populates *value_out (pointing into buf, possibly
 * stripped of surrounding quotes for strings). */
static int match_field(char *line, const char *name, char **value_out)
{
    char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return 0;
    p++;
    size_t nl = strlen(name);
    if (strncmp(p, name, nl) != 0) return 0;
    if (p[nl] != '"') return 0;
    p += nl + 1;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"') {
        p++;
        char *end = p + strlen(p);
        while (end > p && end[-1] != '"') end--;
        if (end <= p) return 0;
        end[-1] = 0;     /* strip closing quote */
        *value_out = p;
        return 1;
    }
    *value_out = p;       /* numeric / boolean value */
    return 1;
}

/* --- Test record --------------------------------------------------------- */

typedef struct {
    int        tcId;
    variant_t  variant;
    func_t     function;        /* F_NONE for keyGen */
    /* Inputs (from prompt.json) */
    uint8_t    d[32], z[32], m[32];
    uint8_t   *ek;  size_t ek_len;     /* heap; freed at end */
    uint8_t   *dk;  size_t dk_len;
    uint8_t   *c;   size_t c_len;
    int        have_d, have_z, have_m, have_ek, have_dk, have_c;
    /* Expected outputs (from expectedResults.json) */
    uint8_t   *want_ek; size_t want_ek_len;
    uint8_t   *want_dk; size_t want_dk_len;
    uint8_t   *want_c;  size_t want_c_len;
    uint8_t    want_k[32];
    int        have_want_ek, have_want_dk, have_want_c, have_want_k;
} test_t;

static void variant_sizes(variant_t v, size_t *pkn, size_t *skn, size_t *ctn)
{
    switch (v) {
        case V512:  *pkn = 800;  *skn = 1632; *ctn = 768;  return;
        case V768:  *pkn = 1184; *skn = 2400; *ctn = 1088; return;
        case V1024: *pkn = 1568; *skn = 3168; *ctn = 1568; return;
        default:    *pkn = 0;    *skn = 0;    *ctn = 0;    return;
    }
}

static int store_hex(const char *hex, uint8_t **out, size_t *out_len)
{
    size_t n = strlen(hex);
    if (n & 1) return -1;
    n /= 2;
    *out = (uint8_t *)malloc(n);
    if (!*out) return -1;
    *out_len = n;
    return hex_to_bytes(hex, *out, n);
}

/* --- Parser: load all records from one file into an array indexed by tcId --- */

#define MAX_TESTS 4096

typedef enum { PARSE_PROMPT, PARSE_EXPECTED } parse_mode_t;

static void parse_file(FILE *fp, test_t *tests, parse_mode_t mode)
{
    char line[16384];
    variant_t cur_variant = V_UNKNOWN;
    func_t    cur_function = F_NONE;
    int       cur_tcId = -1;
    char     *val;

    while (read_line(fp, line, sizeof(line))) {
        if (match_field(line, "parameterSet", &val)) { cur_variant = parse_variant(val); continue; }
        if (match_field(line, "function",     &val)) { cur_function = parse_function(val); continue; }
        if (match_field(line, "tcId",         &val)) {
            cur_tcId = atoi(val);
            if (cur_tcId > 0 && cur_tcId < MAX_TESTS) {
                tests[cur_tcId].tcId = cur_tcId;
                /* Only update variant/function if we have them — expectedResults.json
                 * lacks parameterSet/function at the group level, so don't clobber
                 * the values already captured from prompt.json. */
                if (cur_variant != V_UNKNOWN) tests[cur_tcId].variant  = cur_variant;
                if (cur_function != F_NONE)    tests[cur_tcId].function = cur_function;
            }
            continue;
        }
        if (cur_tcId <= 0 || cur_tcId >= MAX_TESTS) continue;
        test_t *t = &tests[cur_tcId];

        if (mode == PARSE_PROMPT) {
            if (match_field(line, "d", &val)) { hex_to_bytes(val, t->d, 32); t->have_d = 1; continue; }
            if (match_field(line, "z", &val)) { hex_to_bytes(val, t->z, 32); t->have_z = 1; continue; }
            if (match_field(line, "m", &val)) { hex_to_bytes(val, t->m, 32); t->have_m = 1; continue; }
            if (match_field(line, "ek", &val)) {
                store_hex(val, &t->ek, &t->ek_len); t->have_ek = 1; continue;
            }
            if (match_field(line, "dk", &val)) {
                store_hex(val, &t->dk, &t->dk_len); t->have_dk = 1; continue;
            }
            if (match_field(line, "c", &val)) {
                store_hex(val, &t->c, &t->c_len); t->have_c = 1; continue;
            }
        } else {
            /* expectedResults.json: ek/dk/c are expected outputs, k is expected SS. */
            if (match_field(line, "ek", &val)) {
                store_hex(val, &t->want_ek, &t->want_ek_len); t->have_want_ek = 1; continue;
            }
            if (match_field(line, "dk", &val)) {
                /* In some encapDecap groups, dk is a *group-level* field used as INPUT.
                 * In keyGen, dk in expected is an EXPECTED output. We disambiguate
                 * by which mode-spawn we're in.  Simple rule: if d/z were captured in
                 * prompt for this tcId, this is a keyGen test (expected dk). */
                if (t->have_d) { store_hex(val, &t->want_dk, &t->want_dk_len); t->have_want_dk = 1; }
                continue;
            }
            if (match_field(line, "c", &val)) {
                /* encapsulation tests: prompt has (ek, m); expected has c, k.
                 * decapsulation tests: prompt has (dk, c); expected has k.
                 * So in expected, "c" appears in encapsulation groups only.        */
                store_hex(val, &t->want_c, &t->want_c_len); t->have_want_c = 1;
                continue;
            }
            if (match_field(line, "k", &val)) { hex_to_bytes(val, t->want_k, 32); t->have_want_k = 1; continue; }
        }
    }
}

/* --- Test execution ----------------------------------------------------- */

static void run_kp(variant_t v, const uint8_t r_kg[64], uint8_t *pk, uint8_t *sk)
{
    switch (v) {
        case V512:  pqcmcu_mlkem512_keypair (pk, sk, r_kg); break;
        case V768:  pqcmcu_mlkem768_keypair (pk, sk, r_kg); break;
        case V1024: pqcmcu_mlkem1024_keypair(pk, sk, r_kg); break;
        default: break;
    }
}

static void run_enc(variant_t v, const uint8_t *pk, const uint8_t m[32],
                    uint8_t *ct, uint8_t ss[32])
{
    switch (v) {
        case V512:  pqcmcu_mlkem512_enc (ct, ss, pk, m); break;
        case V768:  pqcmcu_mlkem768_enc (ct, ss, pk, m); break;
        case V1024: pqcmcu_mlkem1024_enc(ct, ss, pk, m); break;
        default: break;
    }
}

static void run_dec(variant_t v, const uint8_t *sk, const uint8_t *ct, uint8_t ss[32])
{
    switch (v) {
        case V512:  pqcmcu_mlkem512_dec (ss, ct, sk); break;
        case V768:  pqcmcu_mlkem768_dec (ss, ct, sk); break;
        case V1024: pqcmcu_mlkem1024_dec(ss, ct, sk); break;
        default: break;
    }
}

static int run_tests(test_t *tests, const char *mode)
{
    int total = 0, pass = 0, skip = 0;
    static uint8_t pk[1568], sk[3168], ct[1568];
    uint8_t ss[32];

    for (int i = 0; i < MAX_TESTS; i++) {
        test_t *t = &tests[i];
        if (t->tcId == 0) continue;
        if (t->variant == V_UNKNOWN) continue;

        size_t pkn, skn, ctn;
        variant_sizes(t->variant, &pkn, &skn, &ctn);
        int ok = 1;
        const char *ckind = NULL;

        if (strcmp(mode, "keygen") == 0) {
            if (!t->have_d || !t->have_z || !t->have_want_ek || !t->have_want_dk) {
                skip++;
                continue;
            }
            ckind = "keyGen";
            uint8_t r_kg[64];
            memcpy(r_kg,      t->d, 32);
            memcpy(r_kg + 32, t->z, 32);
            run_kp(t->variant, r_kg, pk, sk);
            if (memcmp(pk, t->want_ek, pkn) != 0) {
                fprintf(stderr, "  [FAIL] tcId %d %s: ek mismatch\n", t->tcId, ckind);
                ok = 0;
            } else if (memcmp(sk, t->want_dk, skn) != 0) {
                fprintf(stderr, "  [FAIL] tcId %d %s: dk mismatch\n", t->tcId, ckind);
                ok = 0;
            }
        } else {
            /* encapdecap */
            if (t->function == F_ENCAP) {
                if (!t->have_ek || !t->have_m || !t->have_want_c || !t->have_want_k) {
                    skip++;
                    continue;
                }
                ckind = "encap";
                run_enc(t->variant, t->ek, t->m, ct, ss);
                if (memcmp(ct, t->want_c, ctn) != 0) {
                    fprintf(stderr, "  [FAIL] tcId %d %s: c mismatch\n", t->tcId, ckind);
                    ok = 0;
                } else if (memcmp(ss, t->want_k, 32) != 0) {
                    fprintf(stderr, "  [FAIL] tcId %d %s: k mismatch\n", t->tcId, ckind);
                    ok = 0;
                }
            } else if (t->function == F_DECAP) {
                if (!t->have_dk || !t->have_c || !t->have_want_k) {
                    skip++;
                    continue;
                }
                ckind = "decap";
                run_dec(t->variant, t->dk, t->c, ss);
                if (memcmp(ss, t->want_k, 32) != 0) {
                    fprintf(stderr, "  [FAIL] tcId %d %s: k mismatch\n", t->tcId, ckind);
                    ok = 0;
                }
            } else {
                skip++;   /* key-check groups out of scope */
                continue;
            }
        }
        total++;
        if (ok) pass++;
    }

    printf("%s : %d pass / %d total (%d records skipped — out of scope)\n",
           mode, pass, total, skip);
    return pass == total ? 0 : 1;
}

/* --- Cleanup ------------------------------------------------------------ */

static void free_tests(test_t *tests)
{
    for (int i = 0; i < MAX_TESTS; i++) {
        free(tests[i].ek);  free(tests[i].dk);  free(tests[i].c);
        free(tests[i].want_ek); free(tests[i].want_dk); free(tests[i].want_c);
    }
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s <keygen|encapdecap> <prompt.json> <expectedResults.json>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    FILE *fp_p = fopen(argv[2], "r");
    FILE *fp_e = fopen(argv[3], "r");
    if (!fp_p || !fp_e) { perror("fopen"); return 2; }

    test_t *tests = (test_t *)calloc(MAX_TESTS, sizeof(test_t));
    if (!tests) { fprintf(stderr, "calloc failed\n"); return 2; }

    parse_file(fp_p, tests, PARSE_PROMPT);
    parse_file(fp_e, tests, PARSE_EXPECTED);
    fclose(fp_p);
    fclose(fp_e);

    int rc = run_tests(tests, mode);
    free_tests(tests);
    free(tests);
    return rc;
}
