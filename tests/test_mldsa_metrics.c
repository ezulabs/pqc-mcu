/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-DSA sign metrics — exercises the opt-in *_sign_internal_metrics
 * entry points that surface the rejection-loop iteration count.  Useful
 * for side-channel analysis hooks (correlating sample windows to loop
 * iterations) and for sanity checks that a given (sk, msg, rnd) tuple
 * is not pathologically rejecting.
 *
 * The metrics API is a thin instrumentation wrapper: the underlying
 * sign output is bit-identical to the non-instrumented sign_internal,
 * and we verify that here.  This is the contract: callers who don't
 * pass a metrics pointer get exactly the same behavior as before.
 */

#include "test_runner.h"
#include "pqcmcu/mldsa44.h"
#include "pqcmcu/mldsa65.h"
#include "pqcmcu/mldsa87.h"

static void fill_seed(uint8_t *seed, size_t n, uint8_t pattern)
{
    for (size_t i = 0; i < n; i++) {
        seed[i] = (uint8_t)(pattern + (uint8_t)(i * 31));
    }
}

TEST(mldsa44_metrics_reports_iters_within_bounds) {
    static uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES];
    uint8_t rnd[PQCMCU_MLDSA_RNDBYTES] = {0};
    size_t sig_len = 0;

    fill_seed(seed, sizeof(seed), 0xA1);
    pqcmcu_mldsa44_keypair(pk, sk, seed);

    const char *msg = "metrics test";
    unsigned int iters = 0xFFFFFFFFu;   /* poisoned sentinel */

    int rc = pqcmcu_mldsa44_sign_internal_metrics(
        sig, &sig_len,
        (const uint8_t *)msg, strlen(msg),
        NULL, 0,
        rnd, sk, &iters);

    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_INT((int)PQCMCU_MLDSA44_SIGNATUREBYTES, (int)sig_len);
    /* At least one iteration always runs; sane upper bound for D44 is
     * around 5 expected, 30 is well beyond worst-case in practice. */
    ASSERT_TRUE(iters >= 1);
    ASSERT_TRUE(iters <= 100);
}

TEST(mldsa44_metrics_null_ptr_matches_plain_sign_internal) {
    static uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t sig_plain[PQCMCU_MLDSA44_SIGNATUREBYTES];
    static uint8_t sig_metr[PQCMCU_MLDSA44_SIGNATUREBYTES];
    uint8_t rnd[PQCMCU_MLDSA_RNDBYTES] = {0};
    size_t l1 = 0, l2 = 0;

    fill_seed(seed, sizeof(seed), 0xB2);
    pqcmcu_mldsa44_keypair(pk, sk, seed);

    const char *msg = "null-metrics equality";

    pqcmcu_mldsa44_sign_internal(sig_plain, &l1,
                                (const uint8_t *)msg, strlen(msg),
                                NULL, 0, rnd, sk);

    /* Same call shape, NULL metrics pointer — must produce bit-identical sig. */
    pqcmcu_mldsa44_sign_internal_metrics(sig_metr, &l2,
                                        (const uint8_t *)msg, strlen(msg),
                                        NULL, 0, rnd, sk, NULL);

    ASSERT_EQ_INT((int)l1, (int)l2);
    ASSERT_EQ_BYTES(sig_plain, sig_metr, l1);
}

TEST(mldsa44_metrics_iters_stable_for_fixed_input) {
    static uint8_t seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA44_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA44_SIGNATUREBYTES];
    uint8_t rnd[PQCMCU_MLDSA_RNDBYTES] = {0};
    size_t sig_len = 0;

    fill_seed(seed, sizeof(seed), 0xC3);
    pqcmcu_mldsa44_keypair(pk, sk, seed);

    const char *msg = "iter-stability";

    unsigned int iters_a = 0, iters_b = 0;
    pqcmcu_mldsa44_sign_internal_metrics(sig, &sig_len,
                                        (const uint8_t *)msg, strlen(msg),
                                        NULL, 0, rnd, sk, &iters_a);
    pqcmcu_mldsa44_sign_internal_metrics(sig, &sig_len,
                                        (const uint8_t *)msg, strlen(msg),
                                        NULL, 0, rnd, sk, &iters_b);
    ASSERT_EQ_INT((int)iters_a, (int)iters_b);
}

TEST(mldsa65_metrics_reports_iters_within_bounds) {
    static uint8_t seed[PQCMCU_MLDSA65_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA65_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA65_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA65_SIGNATUREBYTES];
    uint8_t rnd[PQCMCU_MLDSA_RNDBYTES] = {0};
    size_t sig_len = 0;

    fill_seed(seed, sizeof(seed), 0xD4);
    pqcmcu_mldsa65_keypair(pk, sk, seed);

    const char *msg = "metrics test 65";
    unsigned int iters = 0xFFFFFFFFu;

    int rc = pqcmcu_mldsa65_sign_internal_metrics(
        sig, &sig_len,
        (const uint8_t *)msg, strlen(msg),
        NULL, 0,
        rnd, sk, &iters);

    ASSERT_EQ_INT(0, rc);
    ASSERT_TRUE(iters >= 1);
    ASSERT_TRUE(iters <= 100);
}

TEST(mldsa87_metrics_reports_iters_within_bounds) {
    static uint8_t seed[PQCMCU_MLDSA87_KEYGEN_RANDBYTES];
    static uint8_t pk[PQCMCU_MLDSA87_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLDSA87_SECRETKEYBYTES];
    static uint8_t sig[PQCMCU_MLDSA87_SIGNATUREBYTES];
    uint8_t rnd[PQCMCU_MLDSA_RNDBYTES] = {0};
    size_t sig_len = 0;

    fill_seed(seed, sizeof(seed), 0xE5);
    pqcmcu_mldsa87_keypair(pk, sk, seed);

    const char *msg = "metrics test 87";
    unsigned int iters = 0xFFFFFFFFu;

    int rc = pqcmcu_mldsa87_sign_internal_metrics(
        sig, &sig_len,
        (const uint8_t *)msg, strlen(msg),
        NULL, 0,
        rnd, sk, &iters);

    ASSERT_EQ_INT(0, rc);
    ASSERT_TRUE(iters >= 1);
    ASSERT_TRUE(iters <= 100);
}

int main(void) {
    RUN_TEST(mldsa44_metrics_reports_iters_within_bounds);
    RUN_TEST(mldsa44_metrics_null_ptr_matches_plain_sign_internal);
    RUN_TEST(mldsa44_metrics_iters_stable_for_fixed_input);
    RUN_TEST(mldsa65_metrics_reports_iters_within_bounds);
    RUN_TEST(mldsa87_metrics_reports_iters_within_bounds);
    TEST_SUMMARY();
}
