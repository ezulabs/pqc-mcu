/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Shared body for the three ML-DSA variants (FIPS 204).
 *
 * Included exactly once by each of src/mldsa{44,65,87}/mldsa*.c.  Before
 * including, the .c file must define:
 *
 *   K, L, TAU, ETA, BETA, OMEGA, GAMMA1, GAMMA2, CTILDE        (params)
 *   POLYETA_PACKEDBYTES, POLYZ_PACKEDBYTES, POLYW1_PACKEDBYTES  (sizes)
 *   PK_BYTES, SK_BYTES, SIG_BYTES                               (sizes)
 *   SEEDBYTES, CRHBYTES, TRBYTES                                (sizes)
 *   PQCMCU_VARIANT_PREFIX  (e.g., pqcmcu_mldsa44)
 *
 * The PQCMCU_VARIANT(name) macro then expands to
 *   PQCMCU_VARIANT_PREFIX ## _ ## name
 * which is used to declare the three public symbols (keypair / sign /
 * verify) with variant-specific names.
 *
 * Static helpers (pack_pk, pack_sig, …) keep their plain
 * names since they're file-local to each variant's compilation unit.
 *
 * This is a deliberately preprocessor-heavy approach.  The justification
 * is that the three variants differ only in their parameter values and
 * public function names — the algorithm body is bit-identical.  Keeping
 * one source of truth eliminates the drift hazard of three nearly-
 * identical 310-line copies, especially across future bug fixes.
 */

/* Two-step token paste so PQCMCU_VARIANT_PREFIX gets expanded first. */
#define _PQCMCU_VARIANT_CAT2(a, b) a##_##b
#define _PQCMCU_VARIANT_CAT(a, b)  _PQCMCU_VARIANT_CAT2(a, b)
#define PQCMCU_VARIANT(name)       _PQCMCU_VARIANT_CAT(PQCMCU_VARIANT_PREFIX, name)

#ifndef PQCMCU_VARIANT_PREFIX
#  error "_variant_impl.h: PQCMCU_VARIANT_PREFIX must be defined by includer"
#endif

/* --- pack / unpack pk ---------------------------------------------------- *
 * Layout: rho[32] || t1[K * POLYT1_PACKEDBYTES] */
static void pack_pk(uint8_t pk[PK_BYTES],
                    const uint8_t rho[SEEDBYTES],
                    const pqcmcu_mldsa_poly t1[K])
{
    pqcmcu_memcpy(pk, rho, SEEDBYTES);
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_polyt1_pack(pk + SEEDBYTES + i * PQCMCU_MLDSA_POLYT1_PACKEDBYTES,
                                &t1[i]);
    }
}

static void unpack_pk(uint8_t rho[SEEDBYTES],
                      pqcmcu_mldsa_poly t1[K],
                      const uint8_t pk[PK_BYTES])
{
    pqcmcu_memcpy(rho, pk, SEEDBYTES);
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_polyt1_unpack(&t1[i],
                                  pk + SEEDBYTES + i * PQCMCU_MLDSA_POLYT1_PACKEDBYTES);
    }
}

/* --- pack / unpack sk ---------------------------------------------------- *
 * Layout: rho[32] || K_seed[32] || tr[64] || s1[L*POLYETA] || s2[K*POLYETA]
 *         || t0[K*POLYT0] */
static void pack_sk(uint8_t sk[SK_BYTES],
                    const uint8_t rho[SEEDBYTES],
                    const uint8_t K_seed[SEEDBYTES],
                    const uint8_t tr[TRBYTES],
                    const pqcmcu_mldsa_poly s1[L],
                    const pqcmcu_mldsa_poly s2[K],
                    const pqcmcu_mldsa_poly t0[K])
{
    uint8_t *p = sk;
    pqcmcu_memcpy(p, rho, SEEDBYTES);      p += SEEDBYTES;
    pqcmcu_memcpy(p, K_seed, SEEDBYTES);   p += SEEDBYTES;
    pqcmcu_memcpy(p, tr, TRBYTES);         p += TRBYTES;
    for (unsigned int i = 0; i < L; i++) {
        pqcmcu_mldsa_polyeta_pack(p, &s1[i], ETA);
        p += POLYETA_PACKEDBYTES;
    }
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_polyeta_pack(p, &s2[i], ETA);
        p += POLYETA_PACKEDBYTES;
    }
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_polyt0_pack(p, &t0[i]);
        p += PQCMCU_MLDSA_POLYT0_PACKEDBYTES;
    }
}

/* --- pack / unpack sig --------------------------------------------------- */
static void pack_sig(uint8_t sig[SIG_BYTES],
                     const uint8_t c_tilde[CTILDE],
                     const pqcmcu_mldsa_poly z[L],
                     const pqcmcu_mldsa_poly h[K])
{
    uint8_t *p = sig;
    pqcmcu_memcpy(p, c_tilde, CTILDE);     p += CTILDE;
    for (unsigned int i = 0; i < L; i++) {
        pqcmcu_mldsa_polyz_pack(p, &z[i], GAMMA1);
        p += POLYZ_PACKEDBYTES;
    }
    for (unsigned int j = 0; j < OMEGA + K; j++) p[j] = 0;
    unsigned int pos = 0;
    for (unsigned int i = 0; i < K; i++) {
        for (unsigned int j = 0; j < PQCMCU_MLDSA_N; j++) {
            if (h[i].coeffs[j] != 0) {
                p[pos++] = (uint8_t)j;
            }
        }
        p[OMEGA + i] = (uint8_t)pos;
    }
}

static int unpack_sig(uint8_t c_tilde[CTILDE],
                      pqcmcu_mldsa_poly z[L],
                      pqcmcu_mldsa_poly h[K],
                      const uint8_t sig[SIG_BYTES])
{
    const uint8_t *p = sig;
    pqcmcu_memcpy(c_tilde, p, CTILDE);     p += CTILDE;
    for (unsigned int i = 0; i < L; i++) {
        pqcmcu_mldsa_polyz_unpack(&z[i], p, GAMMA1);
        p += POLYZ_PACKEDBYTES;
    }
    for (unsigned int i = 0; i < K; i++) {
        for (unsigned int j = 0; j < PQCMCU_MLDSA_N; j++) h[i].coeffs[j] = 0;
    }
    unsigned int pos = 0;
    for (unsigned int i = 0; i < K; i++) {
        unsigned int new_pos = p[OMEGA + i];
        if (new_pos < pos || new_pos > OMEGA) return -1;
        for (unsigned int j = pos; j < new_pos; j++) {
            if (j > pos && p[j] <= p[j - 1]) return -1;
            h[i].coeffs[p[j]] = 1;
        }
        pos = new_pos;
    }
    for (unsigned int j = pos; j < OMEGA; j++) {
        if (p[j] != 0) return -1;
    }
    return 0;
}

/* --- KeyGen -------------------------------------------------------------- */
void PQCMCU_VARIANT(keypair)(uint8_t pk[PK_BYTES],
                            uint8_t sk[SK_BYTES],
                            const uint8_t seed[SEEDBYTES])
{
    uint8_t seedbuf[2 * SEEDBYTES + CRHBYTES];
    uint8_t input[SEEDBYTES + 2];
    pqcmcu_memcpy(input, seed, SEEDBYTES);
    input[SEEDBYTES + 0] = (uint8_t)K;
    input[SEEDBYTES + 1] = (uint8_t)L;
    pqcmcu_shake256(seedbuf, sizeof(seedbuf), input, sizeof(input));

    const uint8_t *rho      = seedbuf;
    const uint8_t *rhoprime = seedbuf + SEEDBYTES;
    const uint8_t *K_seed   = seedbuf + SEEDBYTES + CRHBYTES;

    static pqcmcu_mldsa_poly s1[L];
    static pqcmcu_mldsa_poly s2[K];
    for (unsigned int i = 0; i < L; i++) {
        pqcmcu_mldsa_poly_uniform_eta(&s1[i], rhoprime, (uint16_t)i, ETA);
    }
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_poly_uniform_eta(&s2[i], rhoprime, (uint16_t)(L + i), ETA);
    }

    static pqcmcu_mldsa_poly s1_hat[L];
    for (unsigned int i = 0; i < L; i++) s1_hat[i] = s1[i];
    pqcmcu_mldsa_polyvec_ntt(s1_hat, L);

    /* t = A · s1_hat, with A streamed row-by-row from rho.  This drops
     * the K·L poly matrix that the non-streamed variant would need —
     * 16 KB for ML-DSA-44, 57 KB for ML-DSA-87. */
    static pqcmcu_mldsa_poly t[K];
    pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery_streamed(t, rho, s1_hat, K, L);
    pqcmcu_mldsa_polyvec_reduce(t, K);
    pqcmcu_mldsa_polyvec_invntt_tomont(t, K);
    pqcmcu_mldsa_polyvec_add(t, t, s2, K);
    pqcmcu_mldsa_polyvec_caddq(t, K);

    static pqcmcu_mldsa_poly t1[K];
    static pqcmcu_mldsa_poly t0[K];
    pqcmcu_mldsa_polyvec_power2round(t1, t0, t, K);

    pack_pk(pk, rho, t1);

    uint8_t tr[TRBYTES];
    pqcmcu_shake256(tr, TRBYTES, pk, PK_BYTES);
    pack_sk(sk, rho, K_seed, tr, s1, s2, t0);

    /* Wipe the BSS-resident secret material on return.  Same rationale
     * as sign_core: the static poly arrays would otherwise persist
     * between calls and leak (s1, s2, t0 are the signing key; s1_hat
     * is its NTT form; t exposes both).  t1 is public (in pk), rho /
     * K_seed / tr are public-or-public-derived (and seedbuf which
     * holds them is wiped below). */
    pqcmcu_explicit_bzero(s1,      sizeof(s1));
    pqcmcu_explicit_bzero(s2,      sizeof(s2));
    pqcmcu_explicit_bzero(s1_hat,  sizeof(s1_hat));
    pqcmcu_explicit_bzero(t,       sizeof(t));
    pqcmcu_explicit_bzero(t0,      sizeof(t0));
    pqcmcu_explicit_bzero(seedbuf, sizeof(seedbuf));
    pqcmcu_explicit_bzero(input,   sizeof(input));
}

/* --- Sign (lowest-level: explicit ctx + rnd) --------------------------- *
 * FIPS 204 §5.4 internal Sign:
 *   pre = 0x00 || len(ctx) || ctx          — domain separation
 *   mu  = SHAKE256(tr || pre || msg)
 *   rhoprime = SHAKE256(K_seed || rnd || mu)
 *
 * For deterministic signing, pass rnd = {0}.  For randomized signing
 * (recommended against side-channel attacks per dilithium README),
 * pass 32 fresh bytes from a CSPRNG. */
/* Core Sign loop, starting from a fully-formed mu.  Shared between the
 * three Sign entry points: sign_internal (computes mu from ctx + msg),
 * sign_internal_raw (computes mu from a pre-prefixed M'), and
 * sign_with_external_mu (mu given by the caller).
 *
 * iters_out (optional, may be NULL): on success, receives the count of
 * rejection-loop iterations actually performed (>= 1).  Surfaced for
 * SCA/timing analysis hooks that want to correlate sample windows with
 * loop iterations.  When NULL, the counter is not written. */
static int PQCMCU_VARIANT(sign_core)(uint8_t sig[SIG_BYTES],
                                    size_t *sig_len,
                                    const uint8_t mu[CRHBYTES],
                                    const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                    const uint8_t sk[SK_BYTES],
                                    unsigned int *iters_out)
{
    /* sk layout (see pack_sk):
     *   [0]                            rho[SEEDBYTES]            (public)
     *   [SEEDBYTES]                    K_seed[SEEDBYTES]         (secret)
     *   [2*SEEDBYTES]                  tr[TRBYTES]               (public)
     *   [2*SEEDBYTES + TRBYTES]        s1[L * POLYETA_PACKEDBYTES]
     *   [+ L*POLYETA_PACKEDBYTES]      s2[K * POLYETA_PACKEDBYTES]
     *   [+ K*POLYETA_PACKEDBYTES]      t0[K * POLYT0_PACKEDBYTES]
     *
     * We point directly into sk for rho / K_seed / the packed s1/s2/t0
     * blocks rather than copying them into BSS — saves K (+L+K) polys of
     * sk-derived state (12 KB ML-DSA-44, 17 KB ML-DSA-65, 23 KB ML-DSA-87)
     * versus the non-streamed structure that unpacked s1/s2/t0 up front.
     * The trade-off is per-iteration re-unpack + re-NTT inside the
     * rejection loop; expected loop count ~4 for D44, so this is a
     * 4× re-cost for the unpack helpers, which are negligible against
     * the dominant NTT + matrix-stream work each iteration already does. */
    const uint8_t *rho     = sk;
    const uint8_t *K_seed  = sk + SEEDBYTES;
    const uint8_t *s1_pack = sk + 2 * SEEDBYTES + TRBYTES;
    const uint8_t *s2_pack = s1_pack + L * POLYETA_PACKEDBYTES;
    const uint8_t *t0_pack = s2_pack + K * POLYETA_PACKEDBYTES;

    /* rhoprime = SHAKE256(K_seed || rnd || mu).  rnd is supplied by the
     * caller — all-zero for deterministic mode (FIPS 204 §5.4 default in
     * the simple-API wrappers), or 32 random bytes for the randomized
     * mode. */
    static uint8_t rhoprime[CRHBYTES];
    {
        uint8_t buf[SEEDBYTES + PQCMCU_MLDSA_RNDBYTES + CRHBYTES];
        pqcmcu_memcpy(buf, K_seed, SEEDBYTES);
        pqcmcu_memcpy(buf + SEEDBYTES, rnd, PQCMCU_MLDSA_RNDBYTES);
        pqcmcu_memcpy(buf + SEEDBYTES + PQCMCU_MLDSA_RNDBYTES, mu, CRHBYTES);
        pqcmcu_shake256(rhoprime, CRHBYTES, buf, sizeof(buf));
        pqcmcu_explicit_bzero(buf, sizeof(buf));
    }

    static pqcmcu_mldsa_poly y[L];
    static pqcmcu_mldsa_poly z[L];
    static pqcmcu_mldsa_poly w[K];
    static pqcmcu_mldsa_poly w1[K], w0[K];
    static pqcmcu_mldsa_poly h_poly[K];
    static pqcmcu_mldsa_poly cp;
    /* `tmp` is the per-iteration scratch poly used by the streamed
     * s1/s2/t0 unpack loops below.  Reused three times per iteration. */
    static pqcmcu_mldsa_poly tmp;
    static uint8_t c_tilde[CTILDE];

    uint16_t kappa = 0;

rej:
    for (unsigned int i = 0; i < L; i++) {
        pqcmcu_mldsa_poly_uniform_gamma1(&y[i], rhoprime,
                                        (uint16_t)(kappa + i), GAMMA1);
    }
    kappa += L;

    for (unsigned int i = 0; i < L; i++) z[i] = y[i];
    pqcmcu_mldsa_polyvec_ntt(z, L);
    pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery_streamed(w, rho, z, K, L);
    pqcmcu_mldsa_polyvec_reduce(w, K);
    pqcmcu_mldsa_polyvec_invntt_tomont(w, K);

    pqcmcu_mldsa_polyvec_caddq(w, K);
    pqcmcu_mldsa_polyvec_decompose(w1, w0, w, K, GAMMA2);
    {
        uint8_t w1_packed[K * POLYW1_PACKEDBYTES];
        for (unsigned int i = 0; i < K; i++) {
            pqcmcu_mldsa_polyw1_pack(w1_packed + i * POLYW1_PACKEDBYTES,
                                    &w1[i], GAMMA2);
        }
        uint8_t buf[CRHBYTES + K * POLYW1_PACKEDBYTES];
        pqcmcu_memcpy(buf, mu, CRHBYTES);
        pqcmcu_memcpy(buf + CRHBYTES, w1_packed, K * POLYW1_PACKEDBYTES);
        pqcmcu_shake256(c_tilde, CTILDE, buf, sizeof(buf));
        pqcmcu_explicit_bzero(buf, sizeof(buf));
    }

    pqcmcu_mldsa_poly_challenge(&cp, c_tilde, CTILDE, TAU);
    pqcmcu_mldsa_poly_ntt(&cp);

    /* z = c * s1 + y, with s1 streamed one poly at a time from sk. */
    for (unsigned int i = 0; i < L; i++) {
        pqcmcu_mldsa_polyeta_unpack(&tmp,
                                   s1_pack + i * POLYETA_PACKEDBYTES, ETA);
        pqcmcu_mldsa_poly_ntt(&tmp);
        pqcmcu_mldsa_poly_pointwise_montgomery(&z[i], &cp, &tmp);
    }
    pqcmcu_mldsa_polyvec_invntt_tomont(z, L);
    pqcmcu_mldsa_polyvec_add(z, z, y, L);
    pqcmcu_mldsa_polyvec_reduce(z, L);
    if (pqcmcu_mldsa_polyvec_chknorm(z, L, GAMMA1 - BETA)) goto rej;

    /* h_poly = c * s2; w0 -= h_poly.  s2 streamed from sk. */
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_polyeta_unpack(&tmp,
                                   s2_pack + i * POLYETA_PACKEDBYTES, ETA);
        pqcmcu_mldsa_poly_ntt(&tmp);
        pqcmcu_mldsa_poly_pointwise_montgomery(&h_poly[i], &cp, &tmp);
    }
    pqcmcu_mldsa_polyvec_invntt_tomont(h_poly, K);
    pqcmcu_mldsa_polyvec_sub(w0, w0, h_poly, K);
    pqcmcu_mldsa_polyvec_reduce(w0, K);
    if (pqcmcu_mldsa_polyvec_chknorm(w0, K, GAMMA2 - BETA)) goto rej;

    /* h_poly = c * t0; norm check.  t0 streamed from sk. */
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_polyt0_unpack(&tmp,
                                  t0_pack + i * PQCMCU_MLDSA_POLYT0_PACKEDBYTES);
        pqcmcu_mldsa_poly_ntt(&tmp);
        pqcmcu_mldsa_poly_pointwise_montgomery(&h_poly[i], &cp, &tmp);
    }
    pqcmcu_mldsa_polyvec_invntt_tomont(h_poly, K);
    pqcmcu_mldsa_polyvec_reduce(h_poly, K);
    if (pqcmcu_mldsa_polyvec_chknorm(h_poly, K, GAMMA2)) goto rej;

    pqcmcu_mldsa_polyvec_add(w0, w0, h_poly, K);
    unsigned int hint_weight =
        pqcmcu_mldsa_polyvec_make_hint(h_poly, w0, w1, K, GAMMA2);
    if (hint_weight > OMEGA) goto rej;

    pack_sig(sig, c_tilde, z, h_poly);
    *sig_len = SIG_BYTES;
    /* kappa was incremented by L at the start of each iteration, so on
     * acceptance kappa / L == count of iterations actually performed. */
    if (iters_out) *iters_out = (unsigned int)(kappa / L);

    /* Wipe BSS-resident secret material on return.  s1/s2/t0 no longer
     * have BSS arrays (we stream them from sk directly), but their last
     * use leaves residue in `tmp`; rhoprime, y, w0, h_poly stay sensitive.
     * rho / tr are public; z and c_tilde are in the returned sig; cp is
     * derived from c_tilde — none need wiping. */
    pqcmcu_explicit_bzero(&tmp,     sizeof(tmp));
    pqcmcu_explicit_bzero(rhoprime, sizeof(rhoprime));
    pqcmcu_explicit_bzero(y,        sizeof(y));
    pqcmcu_explicit_bzero(w0,       sizeof(w0));
    pqcmcu_explicit_bzero(h_poly,   sizeof(h_poly));
    return 0;
}

/* --- Public Sign entry points (compute mu via different paths, call core) -- */

/* sign_internal: FIPS 204 §5.4 with explicit ctx + rnd.
 * Builds pre = 0x00 || |ctx| || ctx, computes mu = SHAKE256(tr || pre || msg),
 * then runs the core loop. */
int PQCMCU_VARIANT(sign_internal)(uint8_t sig[SIG_BYTES],
                                 size_t *sig_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *ctx, size_t ctx_len,
                                 const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                 const uint8_t sk[SK_BYTES])
{
    if (ctx_len > 255) return -1;

    uint8_t pre[2 + 255];
    pre[0] = 0;
    pre[1] = (uint8_t)ctx_len;
    for (size_t i = 0; i < ctx_len; i++) pre[2 + i] = ctx[i];
    size_t pre_len = 2 + ctx_len;

    /* tr lives at offset 2*SEEDBYTES in the packed sk (see pack_sk). */
    const uint8_t *tr = sk + 2 * SEEDBYTES;

    uint8_t mu[CRHBYTES];
    {
        pqcmcu_shake256_ctx state;
        pqcmcu_shake256_init(&state);
        pqcmcu_shake256_absorb(&state, tr,  TRBYTES);
        pqcmcu_shake256_absorb(&state, pre, pre_len);
        pqcmcu_shake256_absorb(&state, msg, msg_len);
        pqcmcu_shake256_finalize(&state);
        uint8_t blk[PQCMCU_SHAKE256_RATE];
        pqcmcu_shake256_squeezeblocks(blk, 1, &state);
        pqcmcu_memcpy(mu, blk, CRHBYTES);
        pqcmcu_explicit_bzero(blk, sizeof(blk));
    }

    int rc = PQCMCU_VARIANT(sign_core)(sig, sig_len, mu, rnd, sk, NULL);
    pqcmcu_explicit_bzero(mu, sizeof(mu));
    return rc;
}

/* sign_internal_metrics: same as sign_internal but writes the rejection-
 * loop iteration count to *iters_out on success.  iters_out may be NULL
 * (in which case behavior is identical to sign_internal). */
int PQCMCU_VARIANT(sign_internal_metrics)(uint8_t sig[SIG_BYTES],
                                         size_t *sig_len,
                                         const uint8_t *msg, size_t msg_len,
                                         const uint8_t *ctx, size_t ctx_len,
                                         const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                         const uint8_t sk[SK_BYTES],
                                         unsigned int *iters_out)
{
    if (ctx_len > 255) return -1;

    uint8_t pre[2 + 255];
    pre[0] = 0;
    pre[1] = (uint8_t)ctx_len;
    for (size_t i = 0; i < ctx_len; i++) pre[2 + i] = ctx[i];
    size_t pre_len = 2 + ctx_len;

    const uint8_t *tr = sk + 2 * SEEDBYTES;

    uint8_t mu[CRHBYTES];
    {
        pqcmcu_shake256_ctx state;
        pqcmcu_shake256_init(&state);
        pqcmcu_shake256_absorb(&state, tr,  TRBYTES);
        pqcmcu_shake256_absorb(&state, pre, pre_len);
        pqcmcu_shake256_absorb(&state, msg, msg_len);
        pqcmcu_shake256_finalize(&state);
        uint8_t blk[PQCMCU_SHAKE256_RATE];
        pqcmcu_shake256_squeezeblocks(blk, 1, &state);
        pqcmcu_memcpy(mu, blk, CRHBYTES);
        pqcmcu_explicit_bzero(blk, sizeof(blk));
    }

    int rc = PQCMCU_VARIANT(sign_core)(sig, sig_len, mu, rnd, sk, iters_out);
    pqcmcu_explicit_bzero(mu, sizeof(mu));
    return rc;
}

/* sign_internal_raw: caller has already built M' = pre || M (used by the
 * ACVP "internal" signature-interface tests where the test vector supplies
 * the pre-prefixed message directly).  mu = SHAKE256(tr || M'). */
int PQCMCU_VARIANT(sign_internal_raw)(uint8_t sig[SIG_BYTES],
                                     size_t *sig_len,
                                     const uint8_t *msg, size_t msg_len,
                                     const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                     const uint8_t sk[SK_BYTES])
{
    const uint8_t *tr = sk + 2 * SEEDBYTES;

    uint8_t mu[CRHBYTES];
    {
        pqcmcu_shake256_ctx state;
        pqcmcu_shake256_init(&state);
        pqcmcu_shake256_absorb(&state, tr,  TRBYTES);
        pqcmcu_shake256_absorb(&state, msg, msg_len);
        pqcmcu_shake256_finalize(&state);
        uint8_t blk[PQCMCU_SHAKE256_RATE];
        pqcmcu_shake256_squeezeblocks(blk, 1, &state);
        pqcmcu_memcpy(mu, blk, CRHBYTES);
        pqcmcu_explicit_bzero(blk, sizeof(blk));
    }

    int rc = PQCMCU_VARIANT(sign_core)(sig, sig_len, mu, rnd, sk, NULL);
    pqcmcu_explicit_bzero(mu, sizeof(mu));
    return rc;
}

/* sign_with_external_mu: caller supplies the precomputed mu (64 bytes).
 * Skips the SHAKE256(tr || M') step entirely.  Used by streaming signers
 * that already absorbed the message bytes, and exercised by the ACVP
 * externalMu groups. */
int PQCMCU_VARIANT(sign_with_external_mu)(uint8_t sig[SIG_BYTES],
                                         size_t *sig_len,
                                         const uint8_t mu[CRHBYTES],
                                         const uint8_t rnd[PQCMCU_MLDSA_RNDBYTES],
                                         const uint8_t sk[SK_BYTES])
{
    return PQCMCU_VARIANT(sign_core)(sig, sig_len, mu, rnd, sk, NULL);
}

/* Deterministic Sign with ctx — calls sign_internal with rnd = zeros. */
int PQCMCU_VARIANT(sign_with_ctx)(uint8_t sig[SIG_BYTES],
                                 size_t *sig_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *ctx, size_t ctx_len,
                                 const uint8_t sk[SK_BYTES])
{
    uint8_t rnd[PQCMCU_MLDSA_RNDBYTES] = {0};
    return PQCMCU_VARIANT(sign_internal)(sig, sig_len, msg, msg_len,
                                        ctx, ctx_len, rnd, sk);
}

/* Simple wrapper: deterministic Sign with empty ctx. */
int PQCMCU_VARIANT(sign)(uint8_t sig[SIG_BYTES],
                        size_t *sig_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t sk[SK_BYTES])
{
    return PQCMCU_VARIANT(sign_with_ctx)(sig, sig_len, msg, msg_len, NULL, 0, sk);
}

/* --- Verify (with FIPS 204 §5.4 context-string support) ----------------- */

/* Forward declaration: verify_with_ctx and verify_internal_raw both call
 * verify_with_external_mu after computing mu. */
int PQCMCU_VARIANT(verify_with_external_mu)(const uint8_t *sig, size_t sig_len,
                                           const uint8_t mu[CRHBYTES],
                                           const uint8_t pk[PK_BYTES]);

int PQCMCU_VARIANT(verify_with_ctx)(const uint8_t *sig, size_t sig_len,
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *ctx, size_t ctx_len,
                                   const uint8_t pk[PK_BYTES])
{
    if (sig_len != SIG_BYTES) return 0;
    if (ctx_len > 255) return 0;

    /* pre = 0x00 || len(ctx) || ctx — same construction as in sign. */
    uint8_t pre[2 + 255];
    pre[0] = 0;
    pre[1] = (uint8_t)ctx_len;
    for (size_t i = 0; i < ctx_len; i++) pre[2 + i] = ctx[i];
    size_t pre_len = 2 + ctx_len;

    uint8_t tr[TRBYTES];
    pqcmcu_shake256(tr, TRBYTES, pk, PK_BYTES);

    uint8_t mu[CRHBYTES];
    {
        pqcmcu_shake256_ctx state;
        pqcmcu_shake256_init(&state);
        pqcmcu_shake256_absorb(&state, tr,  TRBYTES);
        pqcmcu_shake256_absorb(&state, pre, pre_len);
        pqcmcu_shake256_absorb(&state, msg, msg_len);
        pqcmcu_shake256_finalize(&state);
        uint8_t blk[PQCMCU_SHAKE256_RATE];
        pqcmcu_shake256_squeezeblocks(blk, 1, &state);
        pqcmcu_memcpy(mu, blk, CRHBYTES);
    }

    return PQCMCU_VARIANT(verify_with_external_mu)(sig, sig_len, mu, pk);
}

/* Verify with a pre-prefixed M' (ACVP internal-interface, externalMu=false). */
int PQCMCU_VARIANT(verify_internal_raw)(const uint8_t *sig, size_t sig_len,
                                       const uint8_t *msg, size_t msg_len,
                                       const uint8_t pk[PK_BYTES])
{
    if (sig_len != SIG_BYTES) return 0;

    uint8_t tr[TRBYTES];
    pqcmcu_shake256(tr, TRBYTES, pk, PK_BYTES);

    uint8_t mu[CRHBYTES];
    {
        pqcmcu_shake256_ctx state;
        pqcmcu_shake256_init(&state);
        pqcmcu_shake256_absorb(&state, tr,  TRBYTES);
        pqcmcu_shake256_absorb(&state, msg, msg_len);
        pqcmcu_shake256_finalize(&state);
        uint8_t blk[PQCMCU_SHAKE256_RATE];
        pqcmcu_shake256_squeezeblocks(blk, 1, &state);
        pqcmcu_memcpy(mu, blk, CRHBYTES);
    }

    return PQCMCU_VARIANT(verify_with_external_mu)(sig, sig_len, mu, pk);
}

/* Verify with caller-supplied mu (ACVP externalMu=true). */
int PQCMCU_VARIANT(verify_with_external_mu)(const uint8_t *sig, size_t sig_len,
                                           const uint8_t mu[CRHBYTES],
                                           const uint8_t pk[PK_BYTES])
{
    if (sig_len != SIG_BYTES) return 0;

    static uint8_t rho[SEEDBYTES];
    static pqcmcu_mldsa_poly t1[K];
    unpack_pk(rho, t1, pk);

    static uint8_t c_tilde[CTILDE];
    static pqcmcu_mldsa_poly z[L], h_poly[K];
    if (unpack_sig(c_tilde, z, h_poly, sig) < 0) return 0;
    if (pqcmcu_mldsa_polyvec_chknorm(z, L, GAMMA1 - BETA)) return 0;

    static pqcmcu_mldsa_poly cp;
    pqcmcu_mldsa_poly_challenge(&cp, c_tilde, CTILDE, TAU);

    /* A streamed row-by-row from rho — same memory saving as in sign_core. */
    pqcmcu_mldsa_polyvec_ntt(z, L);
    static pqcmcu_mldsa_poly w1[K];
    pqcmcu_mldsa_polyvec_matrix_pointwise_montgomery_streamed(w1, rho, z, K, L);

    pqcmcu_mldsa_poly_ntt(&cp);
    pqcmcu_mldsa_polyvec_shiftl(t1, K);
    pqcmcu_mldsa_polyvec_ntt(t1, K);

    static pqcmcu_mldsa_poly ct1[K];
    pqcmcu_mldsa_polyvec_pointwise_poly_montgomery(ct1, &cp, t1, K);

    pqcmcu_mldsa_polyvec_sub(w1, w1, ct1, K);
    pqcmcu_mldsa_polyvec_reduce(w1, K);
    pqcmcu_mldsa_polyvec_invntt_tomont(w1, K);

    pqcmcu_mldsa_polyvec_caddq(w1, K);
    pqcmcu_mldsa_polyvec_use_hint(w1, w1, h_poly, K, GAMMA2);

    uint8_t w1_packed[K * POLYW1_PACKEDBYTES];
    for (unsigned int i = 0; i < K; i++) {
        pqcmcu_mldsa_polyw1_pack(w1_packed + i * POLYW1_PACKEDBYTES,
                                &w1[i], GAMMA2);
    }
    uint8_t c_tilde_prime[CTILDE];
    {
        uint8_t buf[CRHBYTES + K * POLYW1_PACKEDBYTES];
        pqcmcu_memcpy(buf, mu, CRHBYTES);
        pqcmcu_memcpy(buf + CRHBYTES, w1_packed, K * POLYW1_PACKEDBYTES);
        pqcmcu_shake256(c_tilde_prime, CTILDE, buf, sizeof(buf));
    }

    return pqcmcu_ct_memeq(c_tilde, c_tilde_prime, CTILDE);
}

/* Simple wrapper: Verify with empty ctx. */
int PQCMCU_VARIANT(verify)(const uint8_t *sig, size_t sig_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t pk[PK_BYTES])
{
    return PQCMCU_VARIANT(verify_with_ctx)(sig, sig_len, msg, msg_len,
                                          NULL, 0, pk);
}
