/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Side-channel timing validation via Welch's t-test.
 *
 * Implements a minimal dudect-style harness:
 *   - For each target function, generate N samples split between two
 *     input classes: FIX (a fixed pattern) and RND (random).
 *   - Measure CPU time per call, store all samples.
 *   - Sort each class, crop top 5% to filter scheduler/IRQ spikes.
 *   - Compute Welch's t-statistic on the trimmed distributions.
 *   - Pass if |t| < 10 (dudect paper threshold).
 *
 * Reference: Reparaz, Balasch & Verbauwhede, "Dude, is my code constant
 * time?" DATE 2017, https://eprint.iacr.org/2016/1123
 *
 * Five targets:
 *   1. pqcmcu_ct_memeq                — CT bytewise equality
 *   2. pqcmcu_ct_cmov                 — CT conditional move
 *   3. pqcmcu_mlkem512_dec            — full Decap (valid vs random ciphertext;
 *                                      exercises the FO-rejection branch which
 *                                      is the security-critical CT path)
 *   4. pqcmcu_mldsa_polyeta_unpack    — secret s1/s2 unpacker (eta = 2);
 *                                      called per-rejection-iteration on sk
 *                                      bytes in the new streamed sign_core
 *   5. pqcmcu_mldsa_polyt0_unpack     — secret t0 unpacker; same call-site
 *                                      as (4) but different bit layout
 *
 * Limitations of host validation:
 *   - x86/aarch64 host timing is not MCU timing.  A function CT on host
 *     might leak on a different ISA (compiler may emit branches that the
 *     host doesn't but the MCU compiler does).  Host dudect is the first
 *     line of defense, not the last.
 *   - We do not pin CPU affinity / disable turbo / raise priority.  Test
 *     runs may vary by a few units in |t|; we use the paper's threshold
 *     of 10 which leaves margin for this noise.
 *   - For full assurance, the next stretch is real-hardware dudect using
 *     DWT cycle counters on Cortex-M3/M4 (roadmap).
 */

#include "pqcmcu/internal/ct.h"
#include "pqcmcu/internal/mldsa/poly.h"
#include "pqcmcu/mlkem512.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ----- timing source ----------------------------------------------------- */
/*
 * Nanosecond monotonic clock.  CLOCK_MONOTONIC is universal across Linux
 * and macOS (Intel + Apple Silicon).  Resolution is hardware-dependent but
 * typically 10-100 ns — adequate for targets that take >1 µs (true for
 * ct_memeq on 128 bytes and everything larger).
 */
static int64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/* ----- dudect harness ---------------------------------------------------- */

typedef enum { CLASS_FIX = 0, CLASS_RND = 1 } class_t;

typedef void (*prep_fn)(void *user, class_t cls);
typedef void (*target_fn)(void *user);

typedef struct {
    const char *name;
    size_t      n_iter;          /* total target calls, split into n_iter/batch batches */
    size_t      batch;           /* target calls per timed batch (raises signal above
                                  * clock resolution; CLOCK_MONOTONIC is ~1 µs on
                                  * macOS so sub-µs targets need batches of ~1000) */
    double      threshold;       /* pass if |t| < threshold */
    prep_fn     prep;
    target_fn   target;
    void       *user;
} dudect_test_t;

typedef struct {
    double max_t;
    size_t n_fix;
    size_t n_rnd;
    int    passed;
} dudect_result_t;

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static double mean_of(const double *x, size_t n)
{
    double s = 0;
    for (size_t i = 0; i < n; i++) s += x[i];
    return s / (double)n;
}

static double variance_of(const double *x, size_t n, double mean)
{
    if (n < 2) return 0;
    double s = 0;
    for (size_t i = 0; i < n; i++) {
        double d = x[i] - mean;
        s += d * d;
    }
    return s / (double)(n - 1);
}

static dudect_result_t dudect_run(const dudect_test_t *t)
{
    dudect_result_t res = {0};
    double *fix_t = malloc(t->n_iter * sizeof(double));
    double *rnd_t = malloc(t->n_iter * sizeof(double));
    if (!fix_t || !rnd_t) {
        fprintf(stderr, "dudect: malloc failed (n=%zu)\n", t->n_iter);
        free(fix_t); free(rnd_t);
        return res;
    }

    size_t n_fix = 0, n_rnd = 0;

    size_t batch = t->batch ? t->batch : 1;
    size_t n_batches = t->n_iter / batch;

    /* Warm up: 100 batches of each class, untimed, to stabilize caches and
     * branch predictor.  Doesn't filter noise but makes the first measured
     * batch comparable to the later ones. */
    for (int i = 0; i < 100; i++) {
        t->prep(t->user, CLASS_FIX);
        for (size_t j = 0; j < batch; j++) t->target(t->user);
        t->prep(t->user, CLASS_RND);
        for (size_t j = 0; j < batch; j++) t->target(t->user);
    }

    /* Main measurement loop.  Each iteration: pick a class, prep input once,
     * time `batch` target calls as a single sample.  Per-sample time =
     * batch * per-call cost, which raises sub-µs targets well above the
     * CLOCK_MONOTONIC resolution. */
    for (size_t i = 0; i < n_batches; i++) {
        class_t cls = (rand() & 1) ? CLASS_FIX : CLASS_RND;
        t->prep(t->user, cls);

        int64_t s = now_ns();
        for (size_t j = 0; j < batch; j++) t->target(t->user);
        int64_t e = now_ns();
        double dt = (double)(e - s);

        if (dt <= 0) continue;

        if (cls == CLASS_FIX) fix_t[n_fix++] = dt;
        else                  rnd_t[n_rnd++] = dt;
    }

    /* Sort and crop top 5% to filter scheduler / IRQ spikes. */
    qsort(fix_t, n_fix, sizeof(double), cmp_double);
    qsort(rnd_t, n_rnd, sizeof(double), cmp_double);
    size_t crop_fix = (size_t)((double)n_fix * 0.95);
    size_t crop_rnd = (size_t)((double)n_rnd * 0.95);
    if (crop_fix < 2 || crop_rnd < 2) {
        fprintf(stderr, "dudect: too few samples after crop\n");
        free(fix_t); free(rnd_t);
        return res;
    }

    /* Welch's t-statistic. */
    double mf = mean_of(fix_t, crop_fix);
    double mr = mean_of(rnd_t, crop_rnd);
    double vf = variance_of(fix_t, crop_fix, mf);
    double vr = variance_of(rnd_t, crop_rnd, mr);
    double denom = sqrt(vf / (double)crop_fix + vr / (double)crop_rnd);
    double tstat = (denom > 0) ? (mf - mr) / denom : 0.0;

    res.max_t = tstat;
    res.n_fix = crop_fix;
    res.n_rnd = crop_rnd;
    res.passed = (fabs(tstat) < t->threshold);

    /* Diagnostic: mean times per class (helpful when t is large). */
    printf("  %-22s |t|=%6.2f  fix=%6zu (mean=%8.0f ns)  rnd=%6zu (mean=%8.0f ns)  %s\n",
           t->name, fabs(tstat),
           crop_fix, mf,
           crop_rnd, mr,
           res.passed ? "PASS" : "FAIL");

    free(fix_t); free(rnd_t);
    return res;
}

/* ====================================================================== */
/* Target 1: pqcmcu_ct_memeq                                                */
/*   FIX class — equal arrays (the function's "1" output)                  */
/*   RND class — random arrays (overwhelmingly "0" output)                 */
/* If memeq is CT, |t| should be small regardless of output value.         */
/* ====================================================================== */

#define MEMEQ_LEN 128   /* representative of a polyvec_compressed block */

typedef struct {
    uint8_t a[MEMEQ_LEN];
    uint8_t b[MEMEQ_LEN];
    volatile uint8_t sink;
} memeq_ctx_t;

static void memeq_prep(void *user, class_t cls)
{
    memeq_ctx_t *c = (memeq_ctx_t *)user;
    for (size_t i = 0; i < MEMEQ_LEN; i++) c->a[i] = (uint8_t)rand();
    if (cls == CLASS_FIX) {
        memcpy(c->b, c->a, MEMEQ_LEN);                 /* equal */
    } else {
        for (size_t i = 0; i < MEMEQ_LEN; i++) c->b[i] = (uint8_t)rand();
    }
}

static void memeq_target(void *user)
{
    memeq_ctx_t *c = (memeq_ctx_t *)user;
    c->sink = pqcmcu_ct_memeq(c->a, c->b, MEMEQ_LEN);
}

/* ====================================================================== */
/* Target 2: pqcmcu_ct_cmov                                                 */
/*   FIX class — selector b = 0  (don't copy)                              */
/*   RND class — selector b = 1  (copy)                                    */
/* The mask-XOR loop should execute identically in both classes.           */
/* ====================================================================== */

#define CMOV_LEN 32

typedef struct {
    uint8_t dst[CMOV_LEN];
    uint8_t src[CMOV_LEN];
    uint8_t b;
} cmov_ctx_t;

static void cmov_prep(void *user, class_t cls)
{
    cmov_ctx_t *c = (cmov_ctx_t *)user;
    for (size_t i = 0; i < CMOV_LEN; i++) c->dst[i] = (uint8_t)rand();
    for (size_t i = 0; i < CMOV_LEN; i++) c->src[i] = (uint8_t)rand();
    c->b = (cls == CLASS_FIX) ? 0 : 1;
}

static void cmov_target(void *user)
{
    cmov_ctx_t *c = (cmov_ctx_t *)user;
    pqcmcu_ct_cmov(c->dst, c->src, CMOV_LEN, c->b);
}

/* ====================================================================== */
/* Target 3: pqcmcu_mlkem512_dec — end-to-end FO-rejection CT test          */
/*   FIX class — replay a known-valid ciphertext (legitimate decap path)   */
/*   RND class — randomly-fuzzed ciphertext (implicit-rejection path)      */
/*                                                                         */
/* This is the security-critical test.  If the FO rejection branch leaks   */
/* via timing (memeq short-circuit, cmov branch, sentinel comparison),     */
/* |t| will spike here even though it's quiet on the unit-level targets.   */
/* ====================================================================== */

typedef struct {
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct_valid[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss[PQCMCU_MLKEM512_SSBYTES];
} decap_ctx_t;

static decap_ctx_t g_decap_ctx;   /* big — keep off the stack */

static void decap_setup(void)
{
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    for (size_t i = 0; i < sizeof(r_kg); i++)  r_kg[i]  = (uint8_t)(0x42 + i * 31);
    for (size_t i = 0; i < sizeof(r_enc); i++) r_enc[i] = (uint8_t)(0x99 + i * 31);

    pqcmcu_mlkem512_keypair(g_decap_ctx.pk, g_decap_ctx.sk, r_kg);
    pqcmcu_mlkem512_enc(g_decap_ctx.ct_valid, g_decap_ctx.ss,
                       g_decap_ctx.pk, r_enc);
}

static void decap_prep(void *user, class_t cls)
{
    decap_ctx_t *c = (decap_ctx_t *)user;
    if (cls == CLASS_FIX) {
        memcpy(c->ct, c->ct_valid, sizeof(c->ct));
    } else {
        for (size_t i = 0; i < sizeof(c->ct); i++) c->ct[i] = (uint8_t)rand();
    }
}

static void decap_target(void *user)
{
    decap_ctx_t *c = (decap_ctx_t *)user;
    pqcmcu_mlkem512_dec(c->ss, c->ct, c->sk);
}

/* ====================================================================== */
/* Target 4: pqcmcu_mldsa_polyeta_unpack  (eta = 2, the ML-DSA-44 case)     */
/*   FIX class — all-zero packed bytes                                     */
/*   RND class — uniformly random packed bytes                             */
/*                                                                         */
/* This is the per-iteration sk-byte unpacker introduced into sign_core's  */
/* hot path by the sk-streaming refactor.  ML-DSA-44 calls it L+K=8 times  */
/* per rejection iteration (once for each s1[i] and s2[i]).  If its        */
/* timing varies with input bytes, sk leaks via timing.                    */
/*                                                                         */
/* Structurally CT by source inspection (pure shifts/masks/subtractions,   */
/* no branches or table lookups), but verifying empirically catches        */
/* compiler regressions and any future ASM port.                           */
/* ====================================================================== */

#define POLYETA_PACKED_LEN_ETA2 96   /* eta=2: 3 bits × 256 / 8 = 96 bytes */

typedef struct {
    uint8_t a[POLYETA_PACKED_LEN_ETA2];
    pqcmcu_mldsa_poly r;
} polyeta_ctx_t;

static polyeta_ctx_t g_polyeta_ctx;

static void polyeta_prep(void *user, class_t cls)
{
    polyeta_ctx_t *c = (polyeta_ctx_t *)user;
    if (cls == CLASS_FIX) {
        memset(c->a, 0, sizeof(c->a));
    } else {
        for (size_t i = 0; i < sizeof(c->a); i++) c->a[i] = (uint8_t)rand();
    }
}

static void polyeta_target(void *user)
{
    polyeta_ctx_t *c = (polyeta_ctx_t *)user;
    pqcmcu_mldsa_polyeta_unpack(&c->r, c->a, 2);
}

/* ====================================================================== */
/* Target 5: pqcmcu_mldsa_polyt0_unpack                                     */
/*   FIX class — all-zero packed bytes                                     */
/*   RND class — uniformly random packed bytes                             */
/*                                                                         */
/* Same call-site as Target 4 but for the t0 stripe (13-bit-per-coeff      */
/* layout, 416 bytes per poly).  Called K times per rejection iteration.   */
/* ====================================================================== */

#define POLYT0_PACKED_LEN 416   /* 13 bits × 256 / 8 = 416 bytes */

typedef struct {
    uint8_t a[POLYT0_PACKED_LEN];
    pqcmcu_mldsa_poly r;
} polyt0_ctx_t;

static polyt0_ctx_t g_polyt0_ctx;

static void polyt0_prep(void *user, class_t cls)
{
    polyt0_ctx_t *c = (polyt0_ctx_t *)user;
    if (cls == CLASS_FIX) {
        memset(c->a, 0, sizeof(c->a));
    } else {
        for (size_t i = 0; i < sizeof(c->a); i++) c->a[i] = (uint8_t)rand();
    }
}

static void polyt0_target(void *user)
{
    polyt0_ctx_t *c = (polyt0_ctx_t *)user;
    pqcmcu_mldsa_polyt0_unpack(&c->r, c->a);
}

/* ====================================================================== */

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    srand((unsigned)time(NULL));

    printf("=== dudect: timing side-channel validation (Welch's t-test) ===\n");
    printf("Pass threshold: |t| < 10 (Reparaz et al., DATE 2017).\n");
    printf("Host timing only — see header comment in tests/dudect.c\n");
    printf("for limitations vs real-hardware DWT-counter validation.\n\n");

    memeq_ctx_t memeq_ctx;
    cmov_ctx_t  cmov_ctx;
    decap_setup();

    dudect_test_t tests[] = {
        /*  name                          n_iter  batch  threshold  prep             target           user             */
        {  "ct_memeq (128 B)",          2000000, 2000,  10.0,      memeq_prep,     memeq_target,    &memeq_ctx       },
        {  "ct_cmov  (32 B, b=0/1)",    2000000, 2000,  10.0,      cmov_prep,      cmov_target,     &cmov_ctx        },
        {  "mlkem512_dec (valid/rnd)",    20000,    1,  10.0,      decap_prep,     decap_target,    &g_decap_ctx     },
        {  "mldsa_polyeta_unpack (eta=2)", 200000, 200, 10.0,      polyeta_prep,   polyeta_target,  &g_polyeta_ctx   },
        {  "mldsa_polyt0_unpack (13 bpc)", 200000, 200, 10.0,      polyt0_prep,    polyt0_target,   &g_polyt0_ctx    },
    };
    const size_t n_tests = sizeof(tests) / sizeof(tests[0]);

    int passes = 0, fails = 0;
    for (size_t i = 0; i < n_tests; i++) {
        dudect_result_t r = dudect_run(&tests[i]);
        if (r.passed) passes++; else fails++;
    }

    printf("\nResult: %d pass, %d fail\n", passes, fails);
    return fails ? 1 : 0;
}
