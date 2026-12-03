/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * QEMU Cortex-M0 (microbit/nRF51) comprehensive test harness.
 *
 * Exercises the assembly-replaceable primitives (barrett_reduce,
 * montgomery_reduce, fqmul) plus the higher-level NTT and ML-KEM-512
 * roundtrip.  Each test is an invariant check that requires no host
 * reference, so the same harness validates both the C and the ASM
 * builds in QEMU.
 *
 * Build flags:
 *   default: pure C
 *   ASM=1  : enables Thumb-1 assembly for reduce/montgomery/fqmul.
 *
 * Output: semihosted pass/fail per test, then exit code 0 if all pass,
 * 1 if any test fails.  microbit machine (nRF51) gives us 16 KB SRAM,
 * which fits ML-KEM-512 (peak stack ~10 KB) but not 768/1024.
 */

#include <stdint.h>
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/internal/reduce.h"
#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/fips202.h"
#ifdef PQCMCU_QEMU_MLDSA
#include "pqcmcu/internal/mldsa/reduce.h"
#endif

/* --- ARM semihosting ---------------------------------------------------- */

#define SYS_WRITE0          0x04
#define SYS_EXIT_EXTENDED   0x20
#define ADP_STOPPED_APPL_EXIT 0x20026

static int semihost_call(int reason, const void *arg)
{
    register int r0 __asm__("r0") = reason;
    register const void *r1 __asm__("r1") = arg;
    __asm__ volatile ("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

static void sh_print(const char *s) { (void)semihost_call(SYS_WRITE0, s); }

__attribute__((noreturn))
static void sh_exit(int status)
{
    unsigned long args[2] = { ADP_STOPPED_APPL_EXIT, (unsigned long)status };
    (void)semihost_call(SYS_EXIT_EXTENDED, args);
    while (1) { }
}

/* Minimal itoa for diagnostic strings. */
static char *u32_dec(uint32_t v, char *p)
{
    char buf[12];
    int n = 0;
    if (v == 0) { buf[n++] = '0'; }
    else { while (v) { buf[n++] = (char)('0' + (v % 10)); v /= 10; } }
    while (n > 0) *p++ = buf[--n];
    return p;
}

static void sh_status(const char *label, int ok)
{
    char buf[64];
    char *p = buf;
    const char *src;
    src = "  ";        while (*src) *p++ = *src++;
    src = ok ? "[PASS] " : "[FAIL] "; while (*src) *p++ = *src++;
    src = label;       while (*src) *p++ = *src++;
    *p++ = '\r'; *p++ = '\n'; *p++ = 0;
    sh_print(buf);
}

/* --- Tests -------------------------------------------------------------- */

/* Barrett reduction must produce r ≡ a (mod q), |r| < q for every int16.
 * Full int16 sweep = 65,536 inputs — runnable in a few seconds on QEMU. */
static int test_barrett_sweep(void)
{
    for (int32_t a = -32768; a <= 32767; a++) {
        int16_t r = pqcmcu_barrett_reduce((int16_t)a);
        int32_t diff = (int32_t)r - a;
        if ((diff % PQCMCU_Q) != 0) return 0;
        if (r <= -PQCMCU_Q || r >= PQCMCU_Q) return 0;
    }
    return 1;
}

/* Montgomery: mont(MONT * x) ≡ x mod q for x in [0, q). */
static int test_montgomery_recovers_x(void)
{
    for (int16_t x = 0; x < PQCMCU_Q; x++) {
        int32_t prod = (int32_t)x * PQCMCU_MONT;
        int16_t r = pqcmcu_montgomery_reduce(prod);
        /* r ≡ x mod q.  Normalize r into [0, q). */
        int16_t r_canon = (int16_t)(r % PQCMCU_Q);
        if (r_canon < 0) r_canon = (int16_t)(r_canon + PQCMCU_Q);
        if (r_canon != x) return 0;
        if (r <= -PQCMCU_Q || r >= PQCMCU_Q) return 0;
    }
    return 1;
}

/* fqmul(a, b) ≡ a·b·R^-1 (mod q).  Equivalently, fqmul(a, b) · R ≡ a·b (mod q). */
static int test_fqmul_algebra(void)
{
    for (int16_t a = -PQCMCU_Q + 1; a < PQCMCU_Q; a += 23) {
        for (int16_t b = -PQCMCU_Q + 1; b < PQCMCU_Q; b += 29) {
            int16_t r = pqcmcu_fqmul(a, b);
            int32_t lhs = (int32_t)r * PQCMCU_MONT;
            int32_t rhs = (int32_t)a * b;
            int32_t diff = (lhs - rhs) % PQCMCU_Q;
            if (diff != 0) return 0;
            if (r <= -PQCMCU_Q || r >= PQCMCU_Q) return 0;
        }
    }
    return 1;
}

/* NTT roundtrip: ntt then invntt_tomont should recover input * R mod q. */
static int test_ntt_roundtrip(void)
{
    static pqcmcu_poly orig, work;
    for (int i = 0; i < 256; i++) {
        orig.coeffs[i] = (int16_t)((i * 73 + 11) % PQCMCU_Q);
        work.coeffs[i] = orig.coeffs[i];
    }
    pqcmcu_poly_ntt(&work);
    pqcmcu_poly_invntt_tomont(&work);
    for (int i = 0; i < 256; i++) {
        int16_t rec = pqcmcu_montgomery_reduce(work.coeffs[i]);
        int16_t a = (int16_t)(rec % PQCMCU_Q);
        if (a < 0) a = (int16_t)(a + PQCMCU_Q);
        int16_t b = orig.coeffs[i] % (int16_t)PQCMCU_Q;
        if (b < 0) b = (int16_t)(b + PQCMCU_Q);
        if (a != b) return 0;
    }
    return 1;
}

/* Full ML-KEM-512: KeyGen → Encap → Decap, shared secrets must agree. */
static int test_mlkem512_roundtrip(void)
{
    static uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    static uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    static uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    static uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    static uint8_t ss_a[32], ss_b[32];

    for (unsigned int i = 0; i < sizeof(r_kg); i++)  r_kg[i]  = (uint8_t)(0x42 + (uint8_t)(i * 31));
    for (unsigned int i = 0; i < sizeof(r_enc); i++) r_enc[i] = (uint8_t)(0x99 + (uint8_t)(i * 31));

    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss_a, pk, r_enc);
    pqcmcu_mlkem512_dec(ss_b, ct, sk);
    for (int i = 0; i < 32; i++) if (ss_a[i] != ss_b[i]) return 0;
    return 1;
}

/* Direct SHA3-256 KAT — pins the Keccak permutation against published NIST
 * vectors so that a Keccak regression fails attributably (rather than only
 * surfacing as a far-downstream KEM mismatch).  Two vectors: empty string
 * (single-block padded path) and 200 bytes of 0xa3 (multi-block absorb,
 * exactly fills the SHA3-256 rate of 136 once with a 64-byte tail). */
static int test_sha3_256_kat(void)
{
    static const uint8_t want_empty[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56,
        0xa0, 0x61, 0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a,
    };
    static const uint8_t want_200_a3[32] = {
        0x79, 0xf3, 0x8a, 0xde, 0xc5, 0xc2, 0x03, 0x07, 0xa9, 0x8e, 0xf7, 0x6e,
        0x83, 0x24, 0xaf, 0xbf, 0xd4, 0x6c, 0xfd, 0x81, 0xb2, 0x2e, 0x39, 0x73,
        0xc6, 0x5f, 0xa1, 0xbd, 0x9d, 0xe3, 0x17, 0x87,
    };
    uint8_t got[32];

    pqcmcu_sha3_256(got, (const uint8_t *)"", 0);
    for (int i = 0; i < 32; i++) if (got[i] != want_empty[i]) return 0;

    static uint8_t in[200];
    for (int i = 0; i < 200; i++) in[i] = 0xa3;
    pqcmcu_sha3_256(got, in, 200);
    for (int i = 0; i < 32; i++) if (got[i] != want_200_a3[i]) return 0;

    return 1;
}

#ifdef PQCMCU_QEMU_MLDSA
/* ML-DSA reduce primitives (M3/M4 builds only) against an inline copy of
 * the FIPS 204 reference arithmetic.  With ASM=1 these primitives come
 * from src/asm/mldsa_reduce_m3m4.S, so this is the on-target check that
 * the assembly matches the reference bit for bit. */
static uint32_t mldsa_rng = 0x2545F491u;
static uint32_t mldsa_next(void)
{
    mldsa_rng ^= mldsa_rng << 13;
    mldsa_rng ^= mldsa_rng >> 17;
    mldsa_rng ^= mldsa_rng << 5;
    return mldsa_rng;
}

static int32_t mldsa_coeff(void)
{
    /* Uniform-ish value in (-q, q). */
    return (int32_t)(mldsa_next() % (2u * (uint32_t)PQCMCU_MLDSA_Q - 1u))
           - (int32_t)(PQCMCU_MLDSA_Q - 1);
}

static int test_mldsa_reduce_vs_reference(void)
{
    for (int i = 0; i < 20000; i++) {
        int64_t a = (int64_t)mldsa_coeff() * (int64_t)mldsa_coeff();
        int32_t u = (int32_t)((uint32_t)a * (uint32_t)PQCMCU_MLDSA_QINV);
        int32_t want = (int32_t)((a - (int64_t)u * PQCMCU_MLDSA_Q) >> 32);
        if (pqcmcu_mldsa_montgomery_reduce(a) != want) return 0;

        int32_t b = (int32_t)(mldsa_next() >> 1) - (int32_t)0x40000000;
        int32_t t = (b + (1 << 22)) >> 23;
        if (pqcmcu_mldsa_reduce32(b) != b - t * (int32_t)PQCMCU_MLDSA_Q) return 0;
        if (pqcmcu_mldsa_caddq(b) != b + ((b >> 31) & (int32_t)PQCMCU_MLDSA_Q)) return 0;
    }
    return 1;
}
#endif

/* --- Main driver -------------------------------------------------------- */

int main(void)
{
#ifdef PQCMCU_USE_ASM
    sh_print("pqc-mcu QEMU Cortex-M0 tests [ASM build]\r\n");
#else
    sh_print("pqc-mcu QEMU Cortex-M0 tests [C build]\r\n");
#endif

    int pass = 0, fail = 0;

#define RUN(name) do { \
    int ok = name(); \
    sh_status(#name, ok); \
    if (ok) pass++; else fail++; \
} while (0)

    RUN(test_barrett_sweep);
    RUN(test_montgomery_recovers_x);
    RUN(test_fqmul_algebra);
    RUN(test_sha3_256_kat);
    RUN(test_ntt_roundtrip);
    RUN(test_mlkem512_roundtrip);
#ifdef PQCMCU_QEMU_MLDSA
    RUN(test_mldsa_reduce_vs_reference);
#endif

#undef RUN

    char buf[64];
    char *p = buf;
    const char *src;
    src = "\r\nResult: "; while (*src) *p++ = *src++;
    p = u32_dec((uint32_t)pass, p);
    src = " pass, "; while (*src) *p++ = *src++;
    p = u32_dec((uint32_t)fail, p);
    src = " fail\r\n"; while (*src) *p++ = *src++;
    *p = 0;
    sh_print(buf);

    sh_exit(fail == 0 ? 0 : 1);
}
