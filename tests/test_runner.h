/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Minimal test harness for pqc-mcu.
 * Each test file defines TEST(name) functions and a main() that calls RUN_TEST.
 * Zero deps; portable; no malloc.
 */
#ifndef PQCMCU_TEST_RUNNER_H
#define PQCMCU_TEST_RUNNER_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int pqcmcu_tests_run = 0;
static int pqcmcu_tests_failed = 0;

#define TEST(name) static void test_##name(void)

#define RUN_TEST(name) do {                                           \
    pqcmcu_tests_run++;                                                \
    int _failed_before = pqcmcu_tests_failed;                          \
    test_##name();                                                    \
    if (pqcmcu_tests_failed == _failed_before) {                       \
        fprintf(stderr, "  [PASS] %s\n", #name);                      \
    }                                                                 \
} while (0)

#define ASSERT_EQ_INT(expected, actual) do {                          \
    long _e = (long)(expected), _a = (long)(actual);                  \
    if (_e != _a) {                                                   \
        fprintf(stderr, "  [FAIL] %s:%d  ASSERT_EQ_INT(%s, %s) "      \
                        "expected=%ld actual=%ld\n",                  \
                __FILE__, __LINE__, #expected, #actual, _e, _a);      \
        pqcmcu_tests_failed++;                                         \
        return;                                                       \
    }                                                                 \
} while (0)

#define ASSERT_TRUE(cond) do {                                        \
    if (!(cond)) {                                                    \
        fprintf(stderr, "  [FAIL] %s:%d  ASSERT_TRUE(%s)\n",          \
                __FILE__, __LINE__, #cond);                           \
        pqcmcu_tests_failed++;                                         \
        return;                                                       \
    }                                                                 \
} while (0)

#define ASSERT_EQ_BYTES(expected, actual, len) do {                   \
    if (memcmp((expected), (actual), (len)) != 0) {                   \
        fprintf(stderr, "  [FAIL] %s:%d  ASSERT_EQ_BYTES(len=%zu)\n", \
                __FILE__, __LINE__, (size_t)(len));                   \
        pqcmcu_tests_failed++;                                         \
        return;                                                       \
    }                                                                 \
} while (0)

#define TEST_SUMMARY() do {                                           \
    fprintf(stderr, "\n%d run, %d failed\n",                          \
            pqcmcu_tests_run, pqcmcu_tests_failed);                     \
    return pqcmcu_tests_failed ? 1 : 0;                                \
} while (0)

#endif /* PQCMCU_TEST_RUNNER_H */
