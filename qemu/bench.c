/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * QEMU Cortex-M0 cycle benchmark (SysTick-based).
 *
 * Measures the assembly-replaceable primitives plus higher-level ops:
 *   - barrett_reduce / montgomery_reduce / fqmul   (10,000 iterations each)
 *   - poly_ntt                                     (100 iterations)
 *   - mlkem512 KeyGen / Encap / Decap              (1 iteration)
 *
 * Same binary serves the C and ASM builds (selected at compile time by
 * -DPQCMCU_USE_ASM).  Run twice and compare; the ratio gives the speedup.
 *
 * About QEMU and cycle accuracy:
 *   QEMU is not a cycle-accurate simulator.  SysTick under microbit is
 *   driven by virtual time which scales with host work, so the absolute
 *   numbers are "QEMU virtual cycles", not real Cortex-M0+ cycles.  The
 *   RATIO between C and ASM is the meaningful figure; real-hardware
 *   speedup will track the same direction but the magnitude differs.
 */

#include <stdint.h>
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/internal/reduce.h"
#include "pqcmcu/internal/poly.h"
#include "pqcmcu/internal/fips202.h"

/* --- Semihosting -------------------------------------------------------- */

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

static char *u32_dec(uint32_t v, char *p)
{
    char buf[12]; int n = 0;
    if (v == 0) { buf[n++] = '0'; }
    else { while (v) { buf[n++] = (char)('0' + (v % 10)); v /= 10; } }
    while (n > 0) *p++ = buf[--n];
    return p;
}

/* --- SysTick cycle counter --------------------------------------------- */
/*
 * ARMv6-M / Cortex-M0+ core SysTick at 0xE000E010.  We configure it to
 * count down from 0x00FFFFFF (24-bit max) using the processor clock,
 * with no exception (TICKINT=0).  Each "tick" corresponds to one core
 * clock cycle under QEMU's virtual time.
 */

#define SYST_CSR  (*(volatile uint32_t *)0xE000E010UL)
#define SYST_RVR  (*(volatile uint32_t *)0xE000E014UL)
#define SYST_CVR  (*(volatile uint32_t *)0xE000E018UL)
#define SYST_MAX  0x00FFFFFFUL

static void cycles_init(void)
{
    SYST_RVR = SYST_MAX;
    SYST_CVR = 0;          /* any write clears the counter */
    SYST_CSR = 0x05;       /* ENABLE=1, TICKINT=0, CLKSOURCE=processor */
}

static uint32_t cycles_now(void)
{
    return SYST_CVR & SYST_MAX;
}

/* Cycles elapsed between two snapshots (counter decrements). */
static uint32_t cycles_delta(uint32_t start, uint32_t end)
{
    return (start - end) & SYST_MAX;
}

static void report(const char *label, uint32_t iters, uint32_t cycles)
{
    char buf[96]; char *p = buf;
    const char *s;
    s = "  "; while (*s) *p++ = *s++;
    s = label; while (*s) *p++ = *s++;
    s = "  total = ";  while (*s) *p++ = *s++;
    p = u32_dec(cycles, p);
    if (iters > 1) {
        s = "  per-op = ";  while (*s) *p++ = *s++;
        p = u32_dec(cycles / iters, p);
    }
    *p++ = '\r'; *p++ = '\n'; *p = 0;
    sh_print(buf);
}

/* --- Benchmarks --------------------------------------------------------- */
/*
 * The volatile sink prevents the compiler from optimizing away the
 * primitive calls (whose results would otherwise be unused).
 */
static volatile int32_t sink;

static uint32_t bench_barrett(void)
{
    const uint32_t N = 10000;
    cycles_init();
    uint32_t s = cycles_now();
    int16_t acc = 0;
    for (uint32_t i = 0; i < N; i++) {
        acc = pqcmcu_barrett_reduce((int16_t)(acc + (int16_t)i * 31));
    }
    uint32_t e = cycles_now();
    sink = acc;
    return cycles_delta(s, e);
}

static uint32_t bench_montgomery(void)
{
    const uint32_t N = 10000;
    cycles_init();
    uint32_t s = cycles_now();
    int16_t acc = 0;
    for (uint32_t i = 0; i < N; i++) {
        int32_t x = (int32_t)acc * 2285 + (int32_t)i;
        acc = pqcmcu_montgomery_reduce(x);
    }
    uint32_t e = cycles_now();
    sink = acc;
    return cycles_delta(s, e);
}

static uint32_t bench_fqmul(void)
{
    const uint32_t N = 10000;
    cycles_init();
    uint32_t s = cycles_now();
    int16_t a = 7, b = 11;
    for (uint32_t i = 0; i < N; i++) {
        a = pqcmcu_fqmul(a, b);
        b = (int16_t)(b + 1);
    }
    uint32_t e = cycles_now();
    sink = a;
    return cycles_delta(s, e);
}

/* Single Keccak-f[1600] permutation — isolates the asm Keccak's cost.
 * The N=1000 inner loop dominates SysTick measurement noise. */
static uint32_t bench_keccak_f1600(void)
{
    const uint32_t N = 1000;
    static uint64_t state[25];
    for (int i = 0; i < 25; i++) state[i] = 0xa5a5a5a5a5a5a5a5ULL + (uint64_t)i;

    cycles_init();
    uint32_t s = cycles_now();
    for (uint32_t i = 0; i < N; i++) pqcmcu_keccak_f1600(state);
    uint32_t e = cycles_now();
    sink = (int32_t)state[0];
    return cycles_delta(s, e);
}

/* SHAKE128 squeezing 168 bytes (one block) — the dominant Keccak workload
 * inside ML-KEM matrix expansion (k² blocks per matrix, ~5/8 per public key).
 * Counts absorb + permutation + squeeze for one 32-byte seed → 168-byte block. */
static uint32_t bench_shake128_oneblock(void)
{
    const uint32_t N = 1000;
    static uint8_t seed[32], out[168];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(0x11 + i);

    cycles_init();
    uint32_t s = cycles_now();
    for (uint32_t i = 0; i < N; i++) pqcmcu_shake128(out, 168, seed, 32);
    uint32_t e = cycles_now();
    sink = out[0];
    return cycles_delta(s, e);
}

/* Isolated forward NTT — diagnoses where the cost actually sits. */
static uint32_t bench_ntt_only(void)
{
    const uint32_t N = 100;
    static pqcmcu_poly p;
    for (int i = 0; i < 256; i++) p.coeffs[i] = (int16_t)((i * 73 + 11) % PQCMCU_Q);

    cycles_init();
    uint32_t s = cycles_now();
    for (uint32_t i = 0; i < N; i++) pqcmcu_poly_ntt(&p);
    uint32_t e = cycles_now();
    sink = p.coeffs[0];
    return cycles_delta(s, e);
}

/* Isolated inverse NTT. */
static uint32_t bench_invntt_only(void)
{
    const uint32_t N = 100;
    static pqcmcu_poly p;
    for (int i = 0; i < 256; i++) p.coeffs[i] = (int16_t)((i * 73 + 11) % PQCMCU_Q);
    /* Run a forward NTT first so invntt operates on plausibly-NTT-domain data. */
    pqcmcu_poly_ntt(&p);

    cycles_init();
    uint32_t s = cycles_now();
    for (uint32_t i = 0; i < N; i++) pqcmcu_poly_invntt_tomont(&p);
    uint32_t e = cycles_now();
    sink = p.coeffs[0];
    return cycles_delta(s, e);
}

static uint32_t bench_ntt(void)
{
    const uint32_t N = 100;
    static pqcmcu_poly p;
    for (int i = 0; i < 256; i++) p.coeffs[i] = (int16_t)((i * 73 + 11) % PQCMCU_Q);

    cycles_init();
    uint32_t s = cycles_now();
    for (uint32_t i = 0; i < N; i++) {
        pqcmcu_poly_ntt(&p);
        pqcmcu_poly_invntt_tomont(&p);   /* keep state bounded for next iter */
    }
    uint32_t e = cycles_now();
    sink = p.coeffs[0];
    return cycles_delta(s, e);
}

static uint32_t bench_kem(int op)
{
    static uint8_t r_kg[PQCMCU_MLKEM512_KEYGEN_RANDBYTES];
    static uint8_t r_enc[PQCMCU_MLKEM512_ENC_RANDBYTES];
    static uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES];
    static uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES];
    static uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    static uint8_t ss[32];

    for (unsigned int i = 0; i < sizeof(r_kg);  i++) r_kg[i]  = (uint8_t)(0x42 + (uint8_t)(i * 31));
    for (unsigned int i = 0; i < sizeof(r_enc); i++) r_enc[i] = (uint8_t)(0x99 + (uint8_t)(i * 31));

    /* Warm-up: do keygen once before any timed measurement so subsequent
     * Encap/Decap have a valid (pk, sk) and identical setup time. */
    pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    pqcmcu_mlkem512_enc(ct, ss, pk, r_enc);

    cycles_init();
    uint32_t s = cycles_now();
    if (op == 0) {
        pqcmcu_mlkem512_keypair(pk, sk, r_kg);
    } else if (op == 1) {
        pqcmcu_mlkem512_enc(ct, ss, pk, r_enc);
    } else {
        pqcmcu_mlkem512_dec(ss, ct, sk);
    }
    uint32_t e = cycles_now();
    sink = ss[0];
    return cycles_delta(s, e);
}

int main(void)
{
#ifdef PQCMCU_USE_ASM
    sh_print("pqc-mcu QEMU cycle benchmark [ASM build]\r\n");
#else
    sh_print("pqc-mcu QEMU cycle benchmark [C build]\r\n");
#endif
    sh_print("(QEMU virtual cycles, not real M0+; ratios are the comparable number)\r\n\r\n");

    report("barrett_reduce      [10K iters]", 10000, bench_barrett());
    report("montgomery_reduce   [10K iters]", 10000, bench_montgomery());
    report("fqmul               [10K iters]", 10000, bench_fqmul());
    report("keccak_f1600        [1K iters]",   1000, bench_keccak_f1600());
    report("shake128 1-block    [1K iters]",   1000, bench_shake128_oneblock());
    report("poly_ntt+invntt     [100 iters]",   100, bench_ntt());
    report("poly_ntt only       [100 iters]",   100, bench_ntt_only());
    report("poly_invntt only    [100 iters]",   100, bench_invntt_only());
    report("mlkem512 KeyGen     [1 op]",          1, bench_kem(0));
    report("mlkem512 Encap      [1 op]",          1, bench_kem(1));
    report("mlkem512 Decap      [1 op]",          1, bench_kem(2));

    sh_print("\r\nDone.\r\n");
    sh_exit(0);
}
