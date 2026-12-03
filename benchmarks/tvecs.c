/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Reproduces pq-crystals/kyber's `test_vectors.c` output exactly.
 *
 * Their reference uses a deterministic SHAKE128-based RNG: a Keccak
 * state initialized to the post-absorb state of the empty string
 * (`SHAKE128("")`), then streamed via successive squeezes.
 *
 * For each of NTESTS iterations:
 *     coins = randombytes(64)
 *     (pk, sk) = keypair(coins)
 *     coins = randombytes(32)
 *     (ct, key_b) = enc(pk, coins)
 *     key_a = dec(ct, sk)
 *     assert key_a == key_b
 *     rand_ct = randombytes(CIPHERTEXTBYTES)
 *     key_pseudo = dec(rand_ct, sk)
 *
 * Output (stdout, exactly):
 *     Public Key: <hex>
 *     Secret Key: <hex>
 *     Ciphertext: <hex>
 *     Shared Secret B: <hex>
 *     Shared Secret A: <hex>
 *     Pseudorandom shared Secret A: <hex>
 *
 * Pipe this through sha256sum and compare against pq-crystals'
 * upstream SHA256SUMS file.
 *
 * Usage:  tvecs <512|768|1024>
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "pqcmcu/mlkem512.h"
#include "pqcmcu/mlkem768.h"
#include "pqcmcu/mlkem1024.h"
#include "pqcmcu/mldsa44.h"
#include "pqcmcu/mldsa65.h"
#include "pqcmcu/mldsa87.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/mldsa/poly.h"
#include "pqcmcu/internal/mldsa/polyvec.h"
#include "pqcmcu/internal/mldsa/reduce.h"

#define NTESTS 10000

/* Streaming SHAKE128 RNG: absorb-once on empty string, then buffered squeeze. */
typedef struct {
    pqcmcu_shake128_ctx ctx;
    uint8_t  buf[PQCMCU_SHAKE128_RATE];
    size_t   pos;
} shake_rng_t;

static void rng_init(shake_rng_t *r)
{
    pqcmcu_shake128_absorb_once(&r->ctx, (const uint8_t *)"", 0);
    r->pos = PQCMCU_SHAKE128_RATE;   /* buffer empty; next call triggers squeeze */
}

static void rng_bytes(shake_rng_t *r, uint8_t *out, size_t n)
{
    while (n > 0) {
        if (r->pos >= PQCMCU_SHAKE128_RATE) {
            pqcmcu_shake128_squeezeblocks(r->buf, 1, &r->ctx);
            r->pos = 0;
        }
        size_t k = PQCMCU_SHAKE128_RATE - r->pos;
        if (k > n) k = n;
        memcpy(out, r->buf + r->pos, k);
        r->pos += k;
        out    += k;
        n      -= k;
    }
}

static void print_hex(const char *label, const uint8_t *b, size_t n)
{
    printf("%s: ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

typedef void (*kp_fn)(uint8_t *, uint8_t *, const uint8_t *);
typedef void (*enc_fn)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
typedef void (*dec_fn)(uint8_t *, const uint8_t *, const uint8_t *);

static int run_variant(kp_fn kp, enc_fn enc, dec_fn dec,
                       size_t pkn, size_t skn, size_t ctn)
{
    static uint8_t pk[1568], sk[3168], ct[1568];
    static uint8_t key_a[32], key_b[32];

    shake_rng_t rng;
    rng_init(&rng);

    for (int i = 0; i < NTESTS; i++) {
        uint8_t coins_kg[64], coins_enc[32];
        rng_bytes(&rng, coins_kg, 64);

        kp(pk, sk, coins_kg);
        print_hex("Public Key", pk, pkn);
        print_hex("Secret Key", sk, skn);

        rng_bytes(&rng, coins_enc, 32);
        enc(ct, key_b, pk, coins_enc);
        print_hex("Ciphertext", ct, ctn);
        print_hex("Shared Secret B", key_b, 32);

        dec(key_a, ct, sk);
        print_hex("Shared Secret A", key_a, 32);
        if (memcmp(key_a, key_b, 32) != 0) {
            fprintf(stderr, "ERROR at iteration %d: enc/dec disagree\n", i);
            return 1;
        }

        rng_bytes(&rng, ct, ctn);
        dec(key_a, ct, sk);
        print_hex("Pseudorandom shared Secret A", key_a, 32);
    }
    return 0;
}

/* ========================================================================
 * ML-DSA mode: bit-for-bit reproduces pq-crystals/dilithium's
 * ref/test/test_vectors.c output for NVECTORS=10000 iterations.
 *
 * Output stream per iteration (every space, every comma, every newline is
 * part of the hash):
 *
 *   count = <i>
 *   m   = <SHA256(...) of the 32-byte deterministic message — wait, no:
 *           dilithium prints m as raw hex of the 32 random bytes>
 *   m  = <32 hex>
 *   pk = <SHA256(pk) hex>
 *   sk = <SHA256(sk) hex>
 *   sig = <SHA256(sig) hex>
 *   seed = <CRHBYTES hex, UPPERCASE per dilithium's %02X>
 *   A = (matrix expansion of seed; K×L polys; %8d per coeff)
 *   s = (polyvecl_uniform_eta of seed, nonce 0; L polys; %3d per coeff)
 *   y = (polyvecl_uniform_gamma1 of seed, nonce 0; L polys; %8d)
 *   w1 = decompose-high(A · NTT(y) → invntt → caddq); %2d
 *   w0 = decompose-low; %8d
 *   t1 = power2round-high(w); %3d
 *   t0 = power2round-low; %5d
 *   c = poly_challenge(seed); N coeffs; %2d
 *   <blank line>
 *
 * The matrix-expand / sample / decompose / power2round / challenge dance
 * exercises every internal primitive that doesn't show up in plain
 * KeyGen-Sign-Verify, so a bit-exact match against upstream SHA256SUMS
 * validates the full ML-DSA implementation surface — not just the public
 * KeyGen/Sign/Verify contracts.
 * ====================================================================== */

#define MLDSA_NVECTORS 10000
#define MLDSA_MLEN     32
#define MLDSA_CTXLEN   13

typedef void (*mldsa_kp_fn)(uint8_t *, uint8_t *, const uint8_t *);
/* Signature matches pqcmcu_mldsa*_sign_internal — explicit ctx + rnd, to
 * match the pq-crystals/dilithium randomized signing path that
 * test_vectors.c exercises by default (DILITHIUM_RANDOMIZED_SIGNING is
 * enabled in upstream's config.h). */
typedef int  (*mldsa_sign_fn)(uint8_t *, size_t *,
                              const uint8_t *, size_t,
                              const uint8_t *, size_t,
                              const uint8_t *,        /* rnd[32] */
                              const uint8_t *);

static void shake256_hex32(const uint8_t *in, size_t inlen, char prefix_letters[4])
{
    uint8_t buf[32];
    pqcmcu_shake256(buf, 32, in, inlen);
    printf("%s = ", prefix_letters);
    for (size_t i = 0; i < 32; i++) printf("%02x", buf[i]);
    printf("\n");
}

/* Print polyvec rows in dilithium's bracketed format.
 *   open_label:  e.g. "A = ([" or "s = ([" or "w1 = (["
 *   row_open:    string printed between rows (e.g., "],\n     [" or "],\n      [")
 *   matrix_sep:  string printed between rows of an OUTER matrix dimension
 *                ("];\n     [" for A; same as row_open for vectors)
 *   close:       "])\n"
 *   width:       printf %dd width
 */
static void print_polyvec(const char *open_label,
                          const pqcmcu_mldsa_poly *v, unsigned int rows,
                          const char *row_open, const char *close, int width)
{
    printf("%s", open_label);
    for (unsigned int j = 0; j < rows; j++) {
        for (unsigned int k = 0; k < PQCMCU_MLDSA_N; k++) {
            printf("%*d", width, v[j].coeffs[k]);
            if (k < PQCMCU_MLDSA_N - 1)        printf(", ");
            else if (j < rows - 1)            printf("%s", row_open);
            else                              printf("%s", close);
        }
    }
}

/* Special case for the A matrix: K outer × L inner.  The dilithium
 * format uses "], [" between L polys within a row and "];\n     ["
 * between K rows. */
static void print_matrix_A(const pqcmcu_mldsa_poly *mat,
                           unsigned int K, unsigned int L)
{
    printf("A = ([");
    for (unsigned int j = 0; j < K; j++) {
        for (unsigned int k = 0; k < L; k++) {
            for (unsigned int l = 0; l < PQCMCU_MLDSA_N; l++) {
                printf("%8d", mat[j * L + k].coeffs[l]);
                if (l < PQCMCU_MLDSA_N - 1)         printf(", ");
                else if (k < L - 1)                printf("], [");
                else if (j < K - 1)                printf("];\n     [");
                else                                printf("])\n");
            }
        }
    }
}

static int run_mldsa_tvecs(int level,
                           mldsa_kp_fn   keypair,
                           mldsa_sign_fn sign_fn,
                           size_t pkn, size_t skn, size_t sign_n,
                           int K, int L,
                           int32_t ETA, int32_t GAMMA1, int32_t GAMMA2)
{
    (void)level;
    /* Big static buffers — sized for the largest variant (ML-DSA-87). */
    static uint8_t pk[2592], sk[4896], sig[4627];
    static uint8_t m[MLDSA_MLEN];
    static uint8_t ctx[MLDSA_CTXLEN] = {0};
    static uint8_t seed_kg[32];
    static uint8_t rnd_sign[PQCMCU_MLDSA_RNDBYTES];
    static uint8_t seed[PQCMCU_MLDSA_CRHBYTES];
    static pqcmcu_mldsa_poly mat[8 * 7];         /* worst case K*L = 56 */
    static pqcmcu_mldsa_poly s_polys[7];          /* L polys */
    static pqcmcu_mldsa_poly y_polys[7];          /* L polys */
    static pqcmcu_mldsa_poly y_ntt[7];
    static pqcmcu_mldsa_poly w[8], w1[8], w0[8];  /* K polys */
    static pqcmcu_mldsa_poly t1[8], t0[8];
    static pqcmcu_mldsa_poly c_poly;
    size_t siglen = 0;

    /* ctx = "test_vectors\0" — 12 chars + null = 13 bytes (matches snprintf). */
    snprintf((char *)ctx, MLDSA_CTXLEN, "test_vectors");

    shake_rng_t rng;
    rng_init(&rng);

    for (int i = 0; i < MLDSA_NVECTORS; i++) {
        printf("count = %u\n", (unsigned)i);

        rng_bytes(&rng, m, MLDSA_MLEN);
        printf("m = ");
        for (int j = 0; j < MLDSA_MLEN; j++) printf("%02x", m[j]);
        printf("\n");

        rng_bytes(&rng, seed_kg, 32);
        keypair(pk, sk, seed_kg);
        shake256_hex32(pk, pkn, "pk");
        shake256_hex32(sk, skn, "sk");

        /* dilithium's crypto_sign_signature with DILITHIUM_RANDOMIZED_SIGNING
         * (upstream default) reads 32 bytes from the RNG into rnd, then
         * calls _internal.  We replicate by reading rnd here and passing
         * it to sign_internal. */
        rng_bytes(&rng, rnd_sign, PQCMCU_MLDSA_RNDBYTES);
        sign_fn(sig, &siglen, m, MLDSA_MLEN, ctx, MLDSA_CTXLEN, rnd_sign, sk);
        shake256_hex32(sig, sign_n, "sig");

        /* The remaining lines exercise the internal primitives against a
         * fresh seed pulled from the RNG.  Dilithium prints "seed = " in
         * UPPERCASE hex (%02X). */
        rng_bytes(&rng, seed, PQCMCU_MLDSA_CRHBYTES);
        printf("seed = ");
        for (int j = 0; j < PQCMCU_MLDSA_CRHBYTES; j++) printf("%02X", seed[j]);
        printf("\n");

        /* A from seed — but matrix_expand uses only first SEEDBYTES (32). */
        pqcmcu_mldsa_polyvec_matrix_expand(mat, seed,
                                          (unsigned int)K, (unsigned int)L);
        print_matrix_A(mat, (unsigned int)K, (unsigned int)L);

        /* s: polyvecl_uniform_eta(s, seed, 0) — per-poly nonce = L*0 + i. */
        for (int j = 0; j < L; j++) {
            pqcmcu_mldsa_poly_uniform_eta(&s_polys[j], seed,
                                         (uint16_t)j, ETA);
        }
        print_polyvec("s = ([", s_polys, (unsigned int)L,
                      "],\n     [", "])\n", 3);

        /* y: polyvecl_uniform_gamma1(y, seed, 0) — per-poly nonce = L*0 + i. */
        for (int j = 0; j < L; j++) {
            pqcmcu_mldsa_poly_uniform_gamma1(&y_polys[j], seed,
                                            (uint16_t)j, GAMMA1);
        }
        print_polyvec("y = ([", y_polys, (unsigned int)L,
                      "],\n     [", "])\n", 8);

        /* w = invNTT(A · NTT(y)); decompose into (w1, w0). */
        for (int j = 0; j < L; j++) y_ntt[j] = y_polys[j];
        pqcmcu_mldsa_polyvec_ntt(y_ntt, (unsigned int)L);
        pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery(
            w, mat, y_ntt, (unsigned int)K, (unsigned int)L);
        pqcmcu_mldsa_polyvec_reduce(w, (unsigned int)K);
        pqcmcu_mldsa_polyvec_invntt_tomont(w, (unsigned int)K);
        pqcmcu_mldsa_polyvec_caddq(w, (unsigned int)K);
        pqcmcu_mldsa_polyvec_decompose(w1, w0, w, (unsigned int)K, GAMMA2);
        print_polyvec("w1 = ([", w1, (unsigned int)K,
                      "],\n      [", "])\n", 2);
        print_polyvec("w0 = ([", w0, (unsigned int)K,
                      "],\n      [", "])\n", 8);

        /* t1, t0 = power2round(w). */
        pqcmcu_mldsa_polyvec_power2round(t1, t0, w, (unsigned int)K);
        print_polyvec("t1 = ([", t1, (unsigned int)K,
                      "],\n      [", "])\n", 3);
        print_polyvec("t0 = ([", t0, (unsigned int)K,
                      "],\n      [", "])\n", 5);

        /* c = poly_challenge(seed) — uses first CTILDEBYTES of seed.  In
         * dilithium ref, poly_challenge takes seed (without explicit
         * length); it absorbs CTILDEBYTES.  Since seed is CRHBYTES=64
         * here and CTILDEBYTES depends on variant, we pass an explicit
         * length matching the variant's c_tilde size. */
        unsigned int tau = (level == 2) ? 39u : (level == 3) ? 49u : 60u;
        size_t ctilde   = (level == 2) ? 32u : (level == 3) ? 48u : 64u;
        pqcmcu_mldsa_poly_challenge(&c_poly, seed, ctilde, tau);
        printf("c = [");
        for (int j = 0; j < (int)PQCMCU_MLDSA_N; j++) {
            printf("%2d", c_poly.coeffs[j]);
            if (j < (int)PQCMCU_MLDSA_N - 1) printf(", ");
            else                            printf("]\n");
        }

        printf("\n");
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s <512|768|1024|2|3|5>\n", argv[0]); return 2; }
    /* ML-KEM variants. */
    if (strcmp(argv[1], "512")  == 0) return run_variant(pqcmcu_mlkem512_keypair, pqcmcu_mlkem512_enc, pqcmcu_mlkem512_dec,  800, 1632, 768);
    if (strcmp(argv[1], "768")  == 0) return run_variant(pqcmcu_mlkem768_keypair, pqcmcu_mlkem768_enc, pqcmcu_mlkem768_dec, 1184, 2400, 1088);
    if (strcmp(argv[1], "1024") == 0) return run_variant(pqcmcu_mlkem1024_keypair, pqcmcu_mlkem1024_enc, pqcmcu_mlkem1024_dec, 1568, 3168, 1568);
    /* ML-DSA variants — argument naming follows pq-crystals/dilithium
     * (mode 2/3/5 ↔ ML-DSA-44/65/87). */
    if (strcmp(argv[1], "2") == 0)
        return run_mldsa_tvecs(2, pqcmcu_mldsa44_keypair, pqcmcu_mldsa44_sign_internal,
                               1312, 2560, 2420, 4, 4, 2, (1L << 17), (PQCMCU_MLDSA_Q - 1) / 88);
    if (strcmp(argv[1], "3") == 0)
        return run_mldsa_tvecs(3, pqcmcu_mldsa65_keypair, pqcmcu_mldsa65_sign_internal,
                               1952, 4032, 3309, 6, 5, 4, (1L << 19), (PQCMCU_MLDSA_Q - 1) / 32);
    if (strcmp(argv[1], "5") == 0)
        return run_mldsa_tvecs(5, pqcmcu_mldsa87_keypair, pqcmcu_mldsa87_sign_internal,
                               2592, 4896, 4627, 8, 7, 2, (1L << 19), (PQCMCU_MLDSA_Q - 1) / 32);
    fprintf(stderr, "unknown variant '%s'\n", argv[1]);
    return 2;
}
