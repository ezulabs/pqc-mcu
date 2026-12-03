/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * pqc-mcu benchmark harness.
 *
 * Host build: uses CLOCK_MONOTONIC, reports ns/op.
 * ARM (M0+) build: would use DWT->CYCCNT (not in this harness; needs board init).
 *
 * Iterations are chosen so each op runs for at least ~100 ms of wall clock.
 */

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/mlkem768.h"
#include "pqcmcu/mlkem1024.h"

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void fill_seed(uint8_t *b, size_t n, uint8_t base)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(base + (uint8_t)(i * 31));
}

#define BENCH(name, iters, body) do {                                         \
    uint64_t _t0 = now_ns();                                                  \
    for (int _i = 0; _i < (iters); _i++) { body; }                            \
    uint64_t _t1 = now_ns();                                                  \
    double _us = (double)(_t1 - _t0) / 1000.0 / (double)(iters);              \
    printf("  %-32s  %8.2f us/op  (%d iters)\n", name, _us, iters);           \
} while (0)

int main(void)
{
    uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss[PQCMCU_MLKEM512_SSBYTES];

    fill_seed(r_kg, sizeof(r_kg), 0x42);
    fill_seed(r_enc, sizeof(r_enc), 0x99);

    /* Warm up. */
    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss, pk, r_enc);

    printf("pqc-mcu ML-KEM-512 host benchmarks\n");
    printf("=================================\n\n");
    printf("Sizes (bytes):\n");
    printf("  pk = %u   sk = %u   ct = %u   ss = %u\n\n",
           PQCMCU_MLKEM512_PUBLICKEYBYTES,
           PQCMCU_MLKEM512_SECRETKEYBYTES,
           PQCMCU_MLKEM512_CIPHERTEXTBYTES,
           PQCMCU_MLKEM512_SSBYTES);

    printf("ML-KEM-512 operations:\n");
    BENCH("KeyGen-512", 5000, pqcmcu_mlkem512_keypair(pk, sk, r_kg));
    BENCH("Encap-512",  5000, pqcmcu_mlkem512_enc(ct, ss, pk, r_enc));
    BENCH("Decap-512",  5000, pqcmcu_mlkem512_dec(ss, ct, sk));

    /* Verify 512 roundtrip. */
    pqcmcu_mlkem512_enc(ct, ss, pk, r_enc);
    uint8_t ss2[32];
    pqcmcu_mlkem512_dec(ss2, ct, sk);
    if (memcmp(ss, ss2, 32) != 0) {
        fprintf(stderr, "ML-KEM-512 ROUNDTRIP MISMATCH\n");
        return 1;
    }

    /* ML-KEM-768 bench. */
    uint8_t pk768[PQCMCU_MLKEM768_PUBLICKEYBYTES];
    uint8_t sk768[PQCMCU_MLKEM768_SECRETKEYBYTES];
    uint8_t ct768[PQCMCU_MLKEM768_CIPHERTEXTBYTES];
    uint8_t ss768[PQCMCU_MLKEM768_SSBYTES];
    pqcmcu_mlkem768_keypair(pk768, sk768, r_kg);
    pqcmcu_mlkem768_enc(ct768, ss768, pk768, r_enc);

    printf("\nML-KEM-768 sizes:\n");
    printf("  pk = %u   sk = %u   ct = %u   ss = %u\n",
           PQCMCU_MLKEM768_PUBLICKEYBYTES,
           PQCMCU_MLKEM768_SECRETKEYBYTES,
           PQCMCU_MLKEM768_CIPHERTEXTBYTES,
           PQCMCU_MLKEM768_SSBYTES);
    printf("\nML-KEM-768 operations:\n");
    BENCH("KeyGen-768", 3000, pqcmcu_mlkem768_keypair(pk768, sk768, r_kg));
    BENCH("Encap-768",  3000, pqcmcu_mlkem768_enc(ct768, ss768, pk768, r_enc));
    BENCH("Decap-768",  3000, pqcmcu_mlkem768_dec(ss768, ct768, sk768));

    uint8_t ss768_v[32];
    pqcmcu_mlkem768_enc(ct768, ss768, pk768, r_enc);
    pqcmcu_mlkem768_dec(ss768_v, ct768, sk768);
    if (memcmp(ss768, ss768_v, 32) != 0) {
        fprintf(stderr, "ML-KEM-768 ROUNDTRIP MISMATCH\n");
        return 1;
    }

    /* ML-KEM-1024 bench. */
    uint8_t pk1024[PQCMCU_MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk1024[PQCMCU_MLKEM1024_SECRETKEYBYTES];
    uint8_t ct1024[PQCMCU_MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss1024[PQCMCU_MLKEM1024_SSBYTES];
    pqcmcu_mlkem1024_keypair(pk1024, sk1024, r_kg);
    pqcmcu_mlkem1024_enc(ct1024, ss1024, pk1024, r_enc);

    printf("\nML-KEM-1024 sizes:\n");
    printf("  pk = %u   sk = %u   ct = %u   ss = %u\n",
           PQCMCU_MLKEM1024_PUBLICKEYBYTES,
           PQCMCU_MLKEM1024_SECRETKEYBYTES,
           PQCMCU_MLKEM1024_CIPHERTEXTBYTES,
           PQCMCU_MLKEM1024_SSBYTES);
    printf("\nML-KEM-1024 operations:\n");
    BENCH("KeyGen-1024", 1500, pqcmcu_mlkem1024_keypair(pk1024, sk1024, r_kg));
    BENCH("Encap-1024",  1500, pqcmcu_mlkem1024_enc(ct1024, ss1024, pk1024, r_enc));
    BENCH("Decap-1024",  1500, pqcmcu_mlkem1024_dec(ss1024, ct1024, sk1024));

    uint8_t ss1024_v[32];
    pqcmcu_mlkem1024_enc(ct1024, ss1024, pk1024, r_enc);
    pqcmcu_mlkem1024_dec(ss1024_v, ct1024, sk1024);
    if (memcmp(ss1024, ss1024_v, 32) != 0) {
        fprintf(stderr, "ML-KEM-1024 ROUNDTRIP MISMATCH\n");
        return 1;
    }

    printf("\nAll roundtrips verified.\n");
    return 0;
}
