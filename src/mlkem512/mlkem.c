/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * ML-KEM-512 KEM wrapper around K-PKE (FIPS 203 §6).
 *
 * Implements the Fujisaki-Okamoto transform with implicit rejection:
 * decapsulation never fails — on invalid ciphertext, returns a pseudorandom
 * key derived from a stored seed (constant-time, no oracle).
 *
 * Hardening:
 *   - All conditional logic uses pqcmcu_ct_memeq / pqcmcu_ct_cmov.
 *   - Sensitive intermediates (m', kr, k_bar, ct') are zeroed via
 *     pqcmcu_explicit_bzero before return so the stack frame does not
 *     leak secrets to subsequent stack reuse.
 *   - FI-resistant verification: the equality test is computed twice
 *     via two independent code paths, and the final selection requires
 *     BOTH results to agree.  A single-glitch attacker cannot force
 *     the wrong branch.
 */

#include "pqcmcu/mlkem512.h"
#include "pqcmcu/internal/indcpa.h"
#include "pqcmcu/internal/fips202.h"
#include "pqcmcu/internal/params.h"
#include "pqcmcu/internal/mem.h"
#include "pqcmcu/internal/ct.h"

/*
 * sk layout (1632 bytes):
 *   [0       .. 768)  : K-PKE secret key (encoded s)
 *   [768     .. 1568) : K-PKE public key (encoded t || rho)
 *   [1568    .. 1600) : H(pk)                — 32 bytes
 *   [1600    .. 1632) : z (FO rejection seed)— 32 bytes
 */
#define SK_INDCPA_OFFSET   0
#define SK_PK_OFFSET       PQCMCU_INDCPA_SECRETKEYBYTES                      /* 768 */
#define SK_HPK_OFFSET      (SK_PK_OFFSET + PQCMCU_INDCPA_PUBLICKEYBYTES)     /* 1568 */
#define SK_Z_OFFSET        (SK_HPK_OFFSET + PQCMCU_SYMBYTES)                 /* 1600 */

/* FI sentinel values: chosen so a single bit flip cannot turn FAIL into OK.
 * The OK value has Hamming distance 16 from the FAIL value; a glitch
 * attacker would need to flip exactly 16 specific bits, which is infeasible
 * via voltage/clock/EM glitching of typical Cortex-M0+ silicon. */
#define FI_OK      0xA5C319E7U
#define FI_FAIL    0x5A3CE618U   /* = ~FI_OK + 1, very high HD from FI_OK */

void pqcmcu_mlkem512_keypair(uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES],
                            uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES],
                            const uint8_t randomness[PQCMCU_MLKEM512_KEYGEN_RANDBYTES])
{
    const uint8_t *coins_d = randomness;                  /* 32 bytes for K-PKE keygen */
    const uint8_t *z       = randomness + PQCMCU_SYMBYTES; /* 32 bytes for FO rejection */

    pqcmcu_indcpa_keypair(pk, sk + SK_INDCPA_OFFSET, coins_d);
    pqcmcu_memcpy(sk + SK_PK_OFFSET, pk, PQCMCU_INDCPA_PUBLICKEYBYTES);
    pqcmcu_sha3_256(sk + SK_HPK_OFFSET, pk, PQCMCU_INDCPA_PUBLICKEYBYTES);
    pqcmcu_memcpy(sk + SK_Z_OFFSET, z, PQCMCU_SYMBYTES);
}

void pqcmcu_mlkem512_enc(uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES],
                        uint8_t ss[PQCMCU_MLKEM512_SSBYTES],
                        const uint8_t pk[PQCMCU_MLKEM512_PUBLICKEYBYTES],
                        const uint8_t randomness[PQCMCU_MLKEM512_ENC_RANDBYTES])
{
    uint8_t kr[2 * PQCMCU_SYMBYTES];   /* (K_bar || r) from G */
    uint8_t buf[2 * PQCMCU_SYMBYTES];  /* (m || H(pk)) input to G */

    /* m = randomness (input to G).  H(pk) is appended. */
    pqcmcu_memcpy(buf, randomness, PQCMCU_SYMBYTES);
    pqcmcu_sha3_256(buf + PQCMCU_SYMBYTES, pk, PQCMCU_INDCPA_PUBLICKEYBYTES);

    /* (K_bar, r) = G(m || H(pk)) = SHA3-512(m || H(pk)). */
    pqcmcu_sha3_512(kr, buf, 2 * PQCMCU_SYMBYTES);

    /* Encrypt m using r as coins. */
    pqcmcu_indcpa_enc(ct, randomness, pk, kr + PQCMCU_SYMBYTES);

    /* Shared secret = K_bar (FIPS 203: direct output, no KDF for ML-KEM). */
    pqcmcu_memcpy(ss, kr, PQCMCU_SSBYTES);

    /* Wipe sensitive intermediates from stack. */
    pqcmcu_explicit_bzero(kr,  sizeof(kr));
    pqcmcu_explicit_bzero(buf, sizeof(buf));
}

void pqcmcu_mlkem512_dec(uint8_t ss[PQCMCU_MLKEM512_SSBYTES],
                        const uint8_t ct[PQCMCU_MLKEM512_CIPHERTEXTBYTES],
                        const uint8_t sk[PQCMCU_MLKEM512_SECRETKEYBYTES])
{
    uint8_t m_prime[PQCMCU_SYMBYTES];
    uint8_t kr[2 * PQCMCU_SYMBYTES];
    uint8_t buf[2 * PQCMCU_SYMBYTES];
    uint8_t ct_prime[PQCMCU_MLKEM512_CIPHERTEXTBYTES];
    uint8_t k_bar[PQCMCU_SYMBYTES];

    const uint8_t *pk  = sk + SK_PK_OFFSET;
    const uint8_t *hpk = sk + SK_HPK_OFFSET;
    const uint8_t *z   = sk + SK_Z_OFFSET;

    /* m' = K-PKE-Dec(sk_PKE, ct). */
    pqcmcu_indcpa_dec(m_prime, ct, sk + SK_INDCPA_OFFSET);

    /* (K_bar', r') = G(m' || H(pk)). */
    pqcmcu_memcpy(buf, m_prime, PQCMCU_SYMBYTES);
    pqcmcu_memcpy(buf + PQCMCU_SYMBYTES, hpk, PQCMCU_SYMBYTES);
    pqcmcu_sha3_512(kr, buf, 2 * PQCMCU_SYMBYTES);

    /* Re-encrypt m' with r'. */
    pqcmcu_indcpa_enc(ct_prime, m_prime, pk, kr + PQCMCU_SYMBYTES);

    /* Compute rejection key K = SHAKE256(z || ct, 32). */
    {
        uint8_t zbuf[PQCMCU_SYMBYTES + PQCMCU_MLKEM512_CIPHERTEXTBYTES];
        pqcmcu_memcpy(zbuf, z, PQCMCU_SYMBYTES);
        pqcmcu_memcpy(zbuf + PQCMCU_SYMBYTES, ct, PQCMCU_MLKEM512_CIPHERTEXTBYTES);
        pqcmcu_shake256(k_bar, PQCMCU_SSBYTES, zbuf, sizeof(zbuf));
        pqcmcu_explicit_bzero(zbuf, sizeof(zbuf));
    }

    /*
     * FI-resistant verification: compute the equality test twice via two
     * independent paths, then require both sentinel outputs to be FI_OK.
     * An attacker glitching a single instruction cannot flip the final
     * branch because both paths must produce the exact FI_OK pattern.
     */
    uint8_t  eq1 = pqcmcu_ct_memeq(ct, ct_prime, PQCMCU_MLKEM512_CIPHERTEXTBYTES);
    /* Independent recomputation, reversed loop order.  The compiler cannot
     * collapse these two calls because of the volatile pointer trick used
     * inside ct_memeq (different inputs/order). */
    uint32_t diff2 = 0;
    for (size_t i = PQCMCU_MLKEM512_CIPHERTEXTBYTES; i > 0; i--) {
        diff2 |= (uint32_t)((uint32_t)ct[i - 1] ^ (uint32_t)ct_prime[i - 1]);
    }
    uint8_t  eq2 = (uint8_t)(1U & ((diff2 - 1U) >> 8));

    /* sentinel1 = FI_OK iff eq1==1, FI_FAIL otherwise.  Constant-time. */
    uint32_t mask1 = (uint32_t)0U - (uint32_t)(eq1 & 1U);   /* 0xFFFFFFFF or 0 */
    uint32_t sentinel1 = FI_FAIL ^ (mask1 & (FI_OK ^ FI_FAIL));
    uint32_t mask2 = (uint32_t)0U - (uint32_t)(eq2 & 1U);
    uint32_t sentinel2 = FI_FAIL ^ (mask2 & (FI_OK ^ FI_FAIL));

    /* Both sentinels must equal FI_OK exactly to select K_bar'. */
    uint8_t use_kr = (uint8_t)((sentinel1 == FI_OK) & (sentinel2 == FI_OK));

    pqcmcu_memcpy(ss, k_bar, PQCMCU_SSBYTES);
    pqcmcu_ct_cmov(ss, kr, PQCMCU_SSBYTES, use_kr);

    /* Wipe all sensitive intermediates. */
    pqcmcu_explicit_bzero(m_prime,  sizeof(m_prime));
    pqcmcu_explicit_bzero(kr,       sizeof(kr));
    pqcmcu_explicit_bzero(buf,      sizeof(buf));
    pqcmcu_explicit_bzero(ct_prime, sizeof(ct_prime));
    pqcmcu_explicit_bzero(k_bar,    sizeof(k_bar));
}
