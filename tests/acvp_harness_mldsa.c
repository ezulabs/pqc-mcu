/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * NIST ACVP-Server JSON harness for ML-DSA (FIPS 204).
 *
 * Mirrors the ML-KEM ACVP harness (tests/acvp_harness.c).  Reads the
 * canonical ACVP test-vector files (prompt.json + expectedResults.json)
 * from `usnistgov/ACVP-Server/gen-val/json-files/ML-DSA-{keyGen,sigGen,
 * sigVer}-FIPS204/`.
 *
 * Coverage: every group in the keyGen, sigGen, and sigVer files.
 *   keyGen   : 25 tests × 3 variants = 75 tests
 *   sigGen   : pure and HashML-DSA (preHash), external and internal
 *              signature interface, external-mu, deterministic and
 *              randomized signing.  Dispatch is per group; see
 *              run_sign() below.
 *   sigVer   : the same group types as sigGen.
 *
 * Implementation note: same line-oriented parser as the ML-KEM harness;
 * works on ACVP-Server's pretty-printed JSON (one field per line).  No
 * full JSON library — the harness is test-only, never linked into the
 * shipping library.
 *
 * Usage:
 *   acvp_harness_mldsa keygen <prompt.json> <expectedResults.json>
 *   acvp_harness_mldsa siggen <prompt.json> <expectedResults.json>
 *   acvp_harness_mldsa sigver <prompt.json> <expectedResults.json>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "pqcmcu/mldsa44.h"
#include "pqcmcu/internal/fips202.h"
#include "sha2.h"
#include "pqcmcu/mldsa65.h"
#include "pqcmcu/mldsa87.h"

typedef enum { V44, V65, V87, V_UNKNOWN } variant_t;

static variant_t parse_variant(const char *s)
{
    if (strstr(s, "44")) return V44;
    if (strstr(s, "65")) return V65;
    if (strstr(s, "87")) return V87;
    return V_UNKNOWN;
}

static void variant_sizes(variant_t v, size_t *pkn, size_t *skn, size_t *sign)
{
    switch (v) {
        case V44: *pkn = 1312; *skn = 2560; *sign = 2420; return;
        case V65: *pkn = 1952; *skn = 4032; *sign = 3309; return;
        case V87: *pkn = 2592; *skn = 4896; *sign = 4627; return;
        default:  *pkn = 0;    *skn = 0;    *sign = 0;    return;
    }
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

static int read_line(FILE *fp, char *buf, size_t buflen)
{
    if (!fgets(buf, (int)buflen, fp)) return 0;
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' '  || buf[n - 1] == '\t' ||
                     buf[n - 1] == ',')) buf[--n] = 0;
    return 1;
}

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
        end[-1] = 0;
        *value_out = p;
        return 1;
    }
    *value_out = p;                /* numeric / boolean value */
    return 1;
}

/* Test record — covers fields for all three ML-DSA modes.  Group-level
 * filter fields (deterministic, preHash, sigIface, externalMu) are
 * recorded so we can skip out-of-scope groups at run time. */
/* Per-test record.  Group-level acceptance flags (preHash, signature
 * interface, externalMu, deterministic) are captured at the tcId boundary
 * so each test knows which Sign / Verify entry point to dispatch to. */
typedef struct {
    int        tcId;
    variant_t  variant;
    /* Group-level flags (captured from prompt.json). */
    int        in_scope;            /* 1 if our filter accepted this test's group */
    int        deterministic;       /* sigGen: true → use rnd = zeros */
    int        is_internal_iface;   /* 0 = external (default), 1 = internal */
    int        is_external_mu;      /* 0 = standard, 1 = mu supplied directly */
    int        is_prehash;          /* 0 = pure, 1 = HashML-DSA (preHash group) */
    /* Per-test inputs. */
    uint8_t    seed[32];   int have_seed;     /* keyGen */
    uint8_t   *sk;   size_t sk_len; int have_sk; /* sigGen */
    uint8_t   *pk;   size_t pk_len; int have_pk; /* sigVer */
    uint8_t   *msg;  size_t msg_len; int have_msg;
    uint8_t   *ctx;  size_t ctx_len; int have_ctx;
    uint8_t    mu[64];   int have_mu;         /* sigGen/sigVer externalMu=true */
    uint8_t    rnd[32];  int have_rnd;        /* sigGen randomized */
    uint8_t   *sig;  size_t sig_len; int have_sig; /* sigVer */
    char       hash_alg[24]; int have_hash_alg;  /* preHash tests: e.g. "SHA2-256" */
    /* Expected outputs. */
    uint8_t   *want_pk;  size_t want_pk_len;  int have_want_pk;
    uint8_t   *want_sk;  size_t want_sk_len;  int have_want_sk;
    uint8_t   *want_sig; size_t want_sig_len; int have_want_sig;
    int        want_pass; int have_want_pass; /* sigVer: testPassed */
} test_t;

/* OID table per FIPS 204 §5.4.1 Table 7.  Each entry is the BER-encoded
 * OID byte string: 06 09 60 86 48 01 65 03 04 02 NN where NN distinguishes
 * the algorithm. */
typedef struct {
    const char *name;
    uint8_t     oid[11];
    size_t      hash_outlen;     /* PH(M) length in bytes */
} hash_alg_info_t;

static const hash_alg_info_t HASH_ALGS[] = {
    /* SHA-2 family */
    { "SHA2-224",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x04}, 28 },
    { "SHA2-256",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01}, 32 },
    { "SHA2-384",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02}, 48 },
    { "SHA2-512",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03}, 64 },
    { "SHA2-512/224", {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x05}, 28 },
    { "SHA2-512/256", {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x06}, 32 },
    /* SHA-3 family */
    { "SHA3-224",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x07}, 28 },
    { "SHA3-256",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x08}, 32 },
    { "SHA3-384",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x09}, 48 },
    { "SHA3-512",     {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x0A}, 64 },
    /* SHAKE family — output length per FIPS 204 §5.4.1 Table 7. */
    { "SHAKE-128",    {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x0B}, 32 },
    { "SHAKE-256",    {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x0C}, 64 },
};
#define NUM_HASH_ALGS (sizeof(HASH_ALGS) / sizeof(HASH_ALGS[0]))

static const hash_alg_info_t *find_hash_alg(const char *name)
{
    for (size_t i = 0; i < NUM_HASH_ALGS; i++) {
        if (strcmp(HASH_ALGS[i].name, name) == 0) return &HASH_ALGS[i];
    }
    return NULL;
}

/* Dispatch hash by name.  Returns 0 on success, -1 if alg not recognised. */
static int compute_hash(const char *alg, uint8_t *out, size_t outlen,
                        const uint8_t *in, size_t inlen)
{
    if      (!strcmp(alg, "SHA2-224"))     test_sha224    (out, in, inlen);
    else if (!strcmp(alg, "SHA2-256"))     test_sha256    (out, in, inlen);
    else if (!strcmp(alg, "SHA2-384"))     test_sha384    (out, in, inlen);
    else if (!strcmp(alg, "SHA2-512"))     test_sha512    (out, in, inlen);
    else if (!strcmp(alg, "SHA2-512/224")) test_sha512_224(out, in, inlen);
    else if (!strcmp(alg, "SHA2-512/256")) test_sha512_256(out, in, inlen);
    else if (!strcmp(alg, "SHA3-224"))     pqcmcu_sha3_224 (out, in, inlen);
    else if (!strcmp(alg, "SHA3-256"))     pqcmcu_sha3_256 (out, in, inlen);
    else if (!strcmp(alg, "SHA3-384"))     pqcmcu_sha3_384 (out, in, inlen);
    else if (!strcmp(alg, "SHA3-512"))     pqcmcu_sha3_512 (out, in, inlen);
    else if (!strcmp(alg, "SHAKE-128"))    pqcmcu_shake128 (out, outlen, in, inlen);
    else if (!strcmp(alg, "SHAKE-256"))    pqcmcu_shake256 (out, outlen, in, inlen);
    else                                   return -1;
    return 0;
}

static int store_hex(const char *hex, uint8_t **out, size_t *out_len)
{
    size_t n = strlen(hex);
    if (n & 1) return -1;
    n /= 2;
    *out = (uint8_t *)malloc(n ? n : 1);   /* never returns NULL for n=0 */
    if (!*out) return -1;
    *out_len = n;
    if (n) return hex_to_bytes(hex, *out, n);
    return 0;
}

#define MAX_TESTS 8192

typedef enum { PARSE_PROMPT, PARSE_EXPECTED } parse_mode_t;

static void parse_file(FILE *fp, test_t *tests, parse_mode_t mode)
{
    char line[32768];   /* sk for ML-DSA-87 = 4896 B = 9792 hex chars; +slack */
    variant_t  cur_variant         = V_UNKNOWN;
    int        cur_in_scope        = 1;   /* assume in-scope until a filter trips */
    int        cur_deterministic   = 1;
    int        cur_internal_iface  = 0;   /* default = external */
    int        cur_external_mu     = 0;   /* default = standard mu computation */
    int        cur_prehash         = 0;   /* default = pure (not HashML-DSA) */
    int        cur_tcId            = -1;
    char      *val;

    while (read_line(fp, line, sizeof(line))) {
        /* Group-level fields (only present in prompt.json). */
        if (match_field(line, "parameterSet", &val)) {
            cur_variant = parse_variant(val);
            cur_in_scope        = (cur_variant != V_UNKNOWN);
            cur_deterministic   = 1;
            cur_internal_iface  = 0;
            cur_external_mu     = 0;
            cur_prehash         = 0;
            continue;
        }
        if (match_field(line, "preHash", &val)) {
            cur_prehash = (strcmp(val, "preHash") == 0);
            continue;
        }
        if (match_field(line, "signatureInterface", &val)) {
            cur_internal_iface = (strcmp(val, "internal") == 0);
            continue;
        }
        if (match_field(line, "externalMu", &val)) {
            cur_external_mu = (strcmp(val, "true") == 0);
            continue;
        }
        if (match_field(line, "deterministic", &val)) {
            cur_deterministic = (strcmp(val, "true") == 0);
            continue;
        }

        if (match_field(line, "tcId", &val)) {
            cur_tcId = atoi(val);
            if (cur_tcId > 0 && cur_tcId < MAX_TESTS) {
                tests[cur_tcId].tcId = cur_tcId;
                if (cur_variant != V_UNKNOWN) {
                    tests[cur_tcId].variant           = cur_variant;
                    tests[cur_tcId].in_scope          = cur_in_scope;
                    tests[cur_tcId].deterministic     = cur_deterministic;
                    tests[cur_tcId].is_internal_iface = cur_internal_iface;
                    tests[cur_tcId].is_external_mu    = cur_external_mu;
                    tests[cur_tcId].is_prehash        = cur_prehash;
                }
            }
            continue;
        }
        if (cur_tcId <= 0 || cur_tcId >= MAX_TESTS) continue;
        test_t *t = &tests[cur_tcId];

        if (mode == PARSE_PROMPT) {
            if (match_field(line, "seed",      &val)) { hex_to_bytes(val, t->seed, 32); t->have_seed = 1; continue; }
            if (match_field(line, "rnd",       &val)) { hex_to_bytes(val, t->rnd, 32);  t->have_rnd  = 1; continue; }
            if (match_field(line, "mu",        &val)) { hex_to_bytes(val, t->mu, 64);   t->have_mu   = 1; continue; }
            if (match_field(line, "hashAlg",   &val)) {
                size_t n = strlen(val);
                if (n >= sizeof(t->hash_alg)) n = sizeof(t->hash_alg) - 1;
                memcpy(t->hash_alg, val, n);
                t->hash_alg[n] = 0;
                t->have_hash_alg = 1;
                continue;
            }
            if (match_field(line, "sk",        &val)) { store_hex(val, &t->sk,  &t->sk_len);  t->have_sk  = 1; continue; }
            if (match_field(line, "pk",        &val)) { store_hex(val, &t->pk,  &t->pk_len);  t->have_pk  = 1; continue; }
            if (match_field(line, "message",   &val)) { store_hex(val, &t->msg, &t->msg_len); t->have_msg = 1; continue; }
            if (match_field(line, "context",   &val)) { store_hex(val, &t->ctx, &t->ctx_len); t->have_ctx = 1; continue; }
            if (match_field(line, "signature", &val)) { store_hex(val, &t->sig, &t->sig_len); t->have_sig = 1; continue; }
        } else {
            if (match_field(line, "pk",         &val)) { store_hex(val, &t->want_pk,  &t->want_pk_len);  t->have_want_pk  = 1; continue; }
            if (match_field(line, "sk",         &val)) { store_hex(val, &t->want_sk,  &t->want_sk_len);  t->have_want_sk  = 1; continue; }
            if (match_field(line, "signature",  &val)) { store_hex(val, &t->want_sig, &t->want_sig_len); t->have_want_sig = 1; continue; }
            if (match_field(line, "testPassed", &val)) {
                t->want_pass = (strcmp(val, "true") == 0);
                t->have_want_pass = 1; continue;
            }
        }
    }
}

/* ===== Dispatch to the right variant for each operation =================== */

static int run_keypair(variant_t v, const uint8_t seed[32], uint8_t *pk, uint8_t *sk)
{
    switch (v) {
        case V44: pqcmcu_mldsa44_keypair(pk, sk, seed); return 0;
        case V65: pqcmcu_mldsa65_keypair(pk, sk, seed); return 0;
        case V87: pqcmcu_mldsa87_keypair(pk, sk, seed); return 0;
        default:  return -1;
    }
}

/* Build the HashML-DSA M' = 0x01 || |ctx| || ctx || OID || PH(M) per
 * FIPS 204 §5.4.1.  Returns 0 on success, -1 if the hashAlg is unknown
 * or buffer-too-small.  m_prime[] must have room for 2 + ctxlen + 11 + 64
 * bytes (= max 332 bytes). */
static int build_hashmldsa_mprime(uint8_t *m_prime, size_t *m_prime_len,
                                  const uint8_t *ctx, size_t ctx_len,
                                  const char *hash_alg,
                                  const uint8_t *msg, size_t msg_len)
{
    const hash_alg_info_t *h = find_hash_alg(hash_alg);
    if (!h) return -1;
    if (ctx_len > 255) return -1;
    size_t pos = 0;
    m_prime[pos++] = 0x01;                    /* HashML-DSA domain separator */
    m_prime[pos++] = (uint8_t)ctx_len;
    memcpy(m_prime + pos, ctx, ctx_len);    pos += ctx_len;
    memcpy(m_prime + pos, h->oid, 11);      pos += 11;
    if (compute_hash(hash_alg, m_prime + pos, h->hash_outlen, msg, msg_len) != 0) return -1;
    pos += h->hash_outlen;
    *m_prime_len = pos;
    return 0;
}

/* Sign dispatcher.  Picks the right entry point based on the group's
 * (signatureInterface, externalMu, preHash) tuple. */
static int run_sign(const test_t *t,
                    uint8_t *sig, size_t *sig_len,
                    const uint8_t rnd[32])
{
    if (t->is_external_mu) {
        /* sigGen group: externalMu=true.  Test supplies mu directly. */
        switch (t->variant) {
            case V44: return pqcmcu_mldsa44_sign_with_external_mu(sig, sig_len, t->mu, rnd, t->sk);
            case V65: return pqcmcu_mldsa65_sign_with_external_mu(sig, sig_len, t->mu, rnd, t->sk);
            case V87: return pqcmcu_mldsa87_sign_with_external_mu(sig, sig_len, t->mu, rnd, t->sk);
            default:  return -1;
        }
    }
    if (t->is_internal_iface) {
        /* sigGen group: signatureInterface=internal, externalMu=false.
         * Test supplies M' (= pre || msg) directly; no ctx wrapping. */
        switch (t->variant) {
            case V44: return pqcmcu_mldsa44_sign_internal_raw(sig, sig_len, t->msg, t->msg_len, rnd, t->sk);
            case V65: return pqcmcu_mldsa65_sign_internal_raw(sig, sig_len, t->msg, t->msg_len, rnd, t->sk);
            case V87: return pqcmcu_mldsa87_sign_internal_raw(sig, sig_len, t->msg, t->msg_len, rnd, t->sk);
            default:  return -1;
        }
    }
    if (t->is_prehash) {
        /* HashML-DSA (FIPS 204 §5.4.1): hash msg, build M' = 0x01 || ctxlen
         * || ctx || OID || PH(msg), sign as raw. */
        if (!t->have_hash_alg) return -1;
        uint8_t m_prime[2 + 255 + 11 + 64];
        size_t  m_prime_len;
        const uint8_t *ctx = t->have_ctx ? t->ctx : NULL;
        size_t  ctx_len    = t->have_ctx ? t->ctx_len : 0;
        if (build_hashmldsa_mprime(m_prime, &m_prime_len, ctx, ctx_len,
                                   t->hash_alg, t->msg, t->msg_len) != 0) return -1;
        switch (t->variant) {
            case V44: return pqcmcu_mldsa44_sign_internal_raw(sig, sig_len, m_prime, m_prime_len, rnd, t->sk);
            case V65: return pqcmcu_mldsa65_sign_internal_raw(sig, sig_len, m_prime, m_prime_len, rnd, t->sk);
            case V87: return pqcmcu_mldsa87_sign_internal_raw(sig, sig_len, m_prime, m_prime_len, rnd, t->sk);
            default:  return -1;
        }
    }
    /* External / pure / no-extMu: standard sign_internal with ctx. */
    const uint8_t *ctx = t->have_ctx ? t->ctx : NULL;
    size_t ctx_len     = t->have_ctx ? t->ctx_len : 0;
    switch (t->variant) {
        case V44: return pqcmcu_mldsa44_sign_internal(sig, sig_len, t->msg, t->msg_len, ctx, ctx_len, rnd, t->sk);
        case V65: return pqcmcu_mldsa65_sign_internal(sig, sig_len, t->msg, t->msg_len, ctx, ctx_len, rnd, t->sk);
        case V87: return pqcmcu_mldsa87_sign_internal(sig, sig_len, t->msg, t->msg_len, ctx, ctx_len, rnd, t->sk);
        default:  return -1;
    }
}

/* Verify dispatcher — symmetric to run_sign. */
static int run_verify(const test_t *t)
{
    if (t->is_external_mu) {
        switch (t->variant) {
            case V44: return pqcmcu_mldsa44_verify_with_external_mu(t->sig, t->sig_len, t->mu, t->pk);
            case V65: return pqcmcu_mldsa65_verify_with_external_mu(t->sig, t->sig_len, t->mu, t->pk);
            case V87: return pqcmcu_mldsa87_verify_with_external_mu(t->sig, t->sig_len, t->mu, t->pk);
            default:  return 0;
        }
    }
    if (t->is_internal_iface) {
        switch (t->variant) {
            case V44: return pqcmcu_mldsa44_verify_internal_raw(t->sig, t->sig_len, t->msg, t->msg_len, t->pk);
            case V65: return pqcmcu_mldsa65_verify_internal_raw(t->sig, t->sig_len, t->msg, t->msg_len, t->pk);
            case V87: return pqcmcu_mldsa87_verify_internal_raw(t->sig, t->sig_len, t->msg, t->msg_len, t->pk);
            default:  return 0;
        }
    }
    if (t->is_prehash) {
        if (!t->have_hash_alg) return 0;
        uint8_t m_prime[2 + 255 + 11 + 64];
        size_t  m_prime_len;
        const uint8_t *ctx = t->have_ctx ? t->ctx : NULL;
        size_t  ctx_len    = t->have_ctx ? t->ctx_len : 0;
        if (build_hashmldsa_mprime(m_prime, &m_prime_len, ctx, ctx_len,
                                   t->hash_alg, t->msg, t->msg_len) != 0) return 0;
        switch (t->variant) {
            case V44: return pqcmcu_mldsa44_verify_internal_raw(t->sig, t->sig_len, m_prime, m_prime_len, t->pk);
            case V65: return pqcmcu_mldsa65_verify_internal_raw(t->sig, t->sig_len, m_prime, m_prime_len, t->pk);
            case V87: return pqcmcu_mldsa87_verify_internal_raw(t->sig, t->sig_len, m_prime, m_prime_len, t->pk);
            default:  return 0;
        }
    }
    const uint8_t *ctx = t->have_ctx ? t->ctx : NULL;
    size_t ctx_len     = t->have_ctx ? t->ctx_len : 0;
    switch (t->variant) {
        case V44: return pqcmcu_mldsa44_verify_with_ctx(t->sig, t->sig_len, t->msg, t->msg_len, ctx, ctx_len, t->pk);
        case V65: return pqcmcu_mldsa65_verify_with_ctx(t->sig, t->sig_len, t->msg, t->msg_len, ctx, ctx_len, t->pk);
        case V87: return pqcmcu_mldsa87_verify_with_ctx(t->sig, t->sig_len, t->msg, t->msg_len, ctx, ctx_len, t->pk);
        default:  return 0;
    }
}

static int run_tests(test_t *tests, const char *mode)
{
    int total = 0, pass = 0, skip = 0;
    static uint8_t pk[2592], sk[4896], sig[4627];
    size_t sig_len = 0;

    for (int i = 0; i < MAX_TESTS; i++) {
        test_t *t = &tests[i];
        if (t->tcId == 0) continue;
        if (t->variant == V_UNKNOWN) continue;
        if (!t->in_scope) { skip++; continue; }

        size_t pkn, skn, sign;
        variant_sizes(t->variant, &pkn, &skn, &sign);
        int ok = 1;

        if (strcmp(mode, "keygen") == 0) {
            if (!t->have_seed || !t->have_want_pk || !t->have_want_sk) {
                skip++; continue;
            }
            run_keypair(t->variant, t->seed, pk, sk);
            if (memcmp(pk, t->want_pk, pkn) != 0) {
                fprintf(stderr, "  [FAIL] tcId %d keyGen: pk mismatch\n", t->tcId);
                ok = 0;
            } else if (memcmp(sk, t->want_sk, skn) != 0) {
                fprintf(stderr, "  [FAIL] tcId %d keyGen: sk mismatch\n", t->tcId);
                ok = 0;
            }
        } else if (strcmp(mode, "siggen") == 0) {
            /* Input shape varies by group flavor:
             *   externalMu=true  → need (sk, mu, want_sig)
             *   internal/extMu=0 → need (sk, msg [= M'], want_sig)
             *   external/pure    → need (sk, msg, [ctx], want_sig) */
            int have_input = t->is_external_mu ? t->have_mu : t->have_msg;
            if (!t->have_sk || !have_input || !t->have_want_sig) {
                skip++; continue;
            }
            if (t->is_prehash && !t->have_hash_alg) { skip++; continue; }
            uint8_t rnd_bytes[32];
            if (t->deterministic) {
                memset(rnd_bytes, 0, 32);
            } else {
                if (!t->have_rnd) { skip++; continue; }
                memcpy(rnd_bytes, t->rnd, 32);
            }
            int rc = run_sign(t, sig, &sig_len, rnd_bytes);
            if (rc != 0) {
                fprintf(stderr, "  [FAIL] tcId %d sigGen: sign returned %d\n", t->tcId, rc);
                ok = 0;
            } else if (sig_len != sign || sig_len != t->want_sig_len) {
                fprintf(stderr, "  [FAIL] tcId %d sigGen: sig_len %zu (want %zu)\n",
                        t->tcId, sig_len, t->want_sig_len);
                ok = 0;
            } else if (memcmp(sig, t->want_sig, sig_len) != 0) {
                fprintf(stderr, "  [FAIL] tcId %d sigGen: sig mismatch\n", t->tcId);
                ok = 0;
            }
        } else if (strcmp(mode, "sigver") == 0) {
            int have_input = t->is_external_mu ? t->have_mu : t->have_msg;
            if (!t->have_pk || !have_input || !t->have_sig || !t->have_want_pass) {
                skip++; continue;
            }
            if (t->is_prehash && !t->have_hash_alg) { skip++; continue; }
            int got = run_verify(t);
            int got_pass = (got == 1);
            if (got_pass != t->want_pass) {
                fprintf(stderr, "  [FAIL] tcId %d sigVer: got %s want %s\n",
                        t->tcId, got_pass ? "PASS" : "FAIL",
                        t->want_pass ? "PASS" : "FAIL");
                ok = 0;
            }
        } else {
            fprintf(stderr, "unknown mode: %s\n", mode);
            return 2;
        }
        total++;
        if (ok) pass++;
    }
    printf("%-7s : %d pass / %d total  (%d records out-of-scope or incomplete)\n",
           mode, pass, total, skip);
    return pass == total ? 0 : 1;
}

static void free_tests(test_t *tests)
{
    for (int i = 0; i < MAX_TESTS; i++) {
        free(tests[i].sk);   free(tests[i].pk);   free(tests[i].msg);
        free(tests[i].ctx);  free(tests[i].sig);
        free(tests[i].want_pk);  free(tests[i].want_sk);  free(tests[i].want_sig);
    }
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s <keygen|siggen|sigver> <prompt.json> <expectedResults.json>\n", argv[0]);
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
