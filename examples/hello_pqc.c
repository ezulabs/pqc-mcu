/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * pqc-mcu quick-start example.
 *
 * Walks through both flows the library provides:
 *
 *   1. ML-KEM-768 — Alice and Bob agree on a 32-byte shared secret.
 *      They can use that secret as an AES key for the rest of their
 *      conversation.  (Replaces ECDH / RSA key transport.)
 *
 *   2. ML-DSA-44 — Alice signs a firmware image; anyone with her
 *      public key can verify the firmware came from her and hasn't
 *      been tampered with.  (Replaces ECDSA / RSA-PSS signatures.)
 *
 * IMPORTANT — trust establishment is not part of this example.
 *
 *   This program pretends Bob magically knows Alice's real ML-KEM
 *   public key, and the verifier magically knows Alice's real ML-DSA
 *   public key.  In a real deployment one of these is true:
 *
 *     - The public keys arrive inside X.509 certificates signed by a
 *       Certificate Authority that the verifier already trusts
 *       (TLS-style PKI).
 *     - The public keys were burned into firmware at the factory
 *       (typical for IoT secure-boot — the boot ROM contains the
 *       update-server's public key from day one).
 *     - The keys were exchanged in person and their fingerprints
 *       compared (Signal Safety Numbers, PGP key signing).
 *
 *   pqc-mcu does the cryptography after you have the right public key.
 *   It does not, and cannot, tell you whether a given public key is
 *   actually the one you should be using — that's the same hard
 *   problem RSA, ECDH, and ECDSA all have, solved outside the library.
 *
 *   In this example file the "out-of-band step" is just two memcpy()s.
 *
 * IMPORTANT — randomness must come from a real entropy source.
 *
 *   We read /dev/urandom on a host build for demonstration.  On a
 *   microcontroller you would use the hardware RNG peripheral
 *   (Nordic NRF_RNG, STM32 RNG, RP2350 ROSC entropy, etc.) or a
 *   properly seeded DRBG.  Reusing entropy or using a weak source
 *   defeats the entire scheme — the math doesn't help if the seed
 *   is predictable.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqcmcu/mlkem768.h"
#include "pqcmcu/mldsa44.h"

/* ---------------------------------------------------------------- */
/* Caller-supplied randomness — see note above.                     */
/* ---------------------------------------------------------------- */
static int fill_random(uint8_t *buf, size_t len)
{
    FILE *src = fopen("/dev/urandom", "rb");
    if (!src) return -1;
    int ok = (fread(buf, 1, len, src) == len);
    fclose(src);
    return ok ? 0 : -1;
}

static void print_hex(const char *label, const uint8_t *bytes, size_t len)
{
    printf("  %-22s ", label);
    for (size_t i = 0; i < len && i < 16; i++) printf("%02x", bytes[i]);
    if (len > 16) printf("...");
    printf("  (%zu bytes)\n", len);
}

/* ================================================================ */
/* PART 1 — ML-KEM-768 key exchange                                 */
/* ================================================================ */

static int demo_key_exchange(void)
{
    printf("\n=== Part 1: ML-KEM-768 (replaces ECDH / RSA key transport)\n\n");

    /* Alice's long-term keypair.  In real life this might be a TLS
     * server cert, an SSH host key, or a device's identity baked in
     * at manufacturing time. */
    uint8_t alice_public_key[PQCMCU_MLKEM768_PUBLICKEYBYTES];
    uint8_t alice_secret_key[PQCMCU_MLKEM768_SECRETKEYBYTES];

    /* KeyGen needs 64 random bytes from a CSPRNG. */
    uint8_t alice_keygen_randomness[PQCMCU_MLKEM768_KEYGEN_RANDBYTES];
    if (fill_random(alice_keygen_randomness, sizeof(alice_keygen_randomness))) {
        fprintf(stderr, "could not read /dev/urandom\n");
        return 1;
    }

    pqcmcu_mlkem768_keypair(alice_public_key,
                           alice_secret_key,
                           alice_keygen_randomness);

    print_hex("Alice public key",  alice_public_key, sizeof(alice_public_key));

    /* OUT-OF-BAND STEP — see file comment.  Bob needs Alice's public
     * key to encapsulate against.  In a real protocol Bob would get
     * it from a signed certificate, a TOFU cache, or pre-provisioned
     * storage.  Here we just hand it over: */
    uint8_t bobs_copy_of_alice_pk[PQCMCU_MLKEM768_PUBLICKEYBYTES];
    memcpy(bobs_copy_of_alice_pk, alice_public_key, sizeof(alice_public_key));

    /* Bob encapsulates a fresh shared secret with Alice's public key.
     * Encap produces two outputs:
     *   - a ciphertext to send to Alice
     *   - the shared secret to keep for himself */
    uint8_t bob_ciphertext[PQCMCU_MLKEM768_CIPHERTEXTBYTES];
    uint8_t bob_shared_secret[PQCMCU_MLKEM768_SSBYTES];

    uint8_t bob_encap_randomness[PQCMCU_MLKEM768_ENC_RANDBYTES];
    if (fill_random(bob_encap_randomness, sizeof(bob_encap_randomness))) {
        fprintf(stderr, "could not read /dev/urandom\n");
        return 1;
    }

    pqcmcu_mlkem768_enc(bob_ciphertext,
                       bob_shared_secret,
                       bobs_copy_of_alice_pk,
                       bob_encap_randomness);

    print_hex("Bob ciphertext",    bob_ciphertext,    sizeof(bob_ciphertext));
    print_hex("Bob shared secret", bob_shared_secret, sizeof(bob_shared_secret));

    /* Bob sends bob_ciphertext to Alice over the public channel.
     * The shared secret stays on Bob's side. */

    /* Alice receives the ciphertext and decapsulates it with her
     * secret key to recover the same shared secret. */
    uint8_t alice_shared_secret[PQCMCU_MLKEM768_SSBYTES];

    pqcmcu_mlkem768_dec(alice_shared_secret,
                       bob_ciphertext,
                       alice_secret_key);

    print_hex("Alice shared secret", alice_shared_secret,
              sizeof(alice_shared_secret));

    if (memcmp(alice_shared_secret, bob_shared_secret,
               PQCMCU_MLKEM768_SSBYTES) != 0) {
        fprintf(stderr, "FAIL: shared secrets disagree (library bug)\n");
        return 1;
    }
    printf("\n  -> Alice and Bob agree on the shared secret. They can\n"
           "     now use it as an AES-256 key for the actual conversation.\n");
    return 0;
}

/* ================================================================ */
/* PART 2 — ML-DSA-44 firmware signing                              */
/* ================================================================ */

static int demo_signature(void)
{
    printf("\n=== Part 2: ML-DSA-44 (replaces ECDSA / RSA-PSS)\n\n");

    /* Alice's signing keypair.  In a real system this is the firmware
     * vendor's signing key — the private side lives in an HSM, the
     * public side is burned into device boot ROMs at manufacturing. */
    uint8_t signer_public_key[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    uint8_t signer_secret_key[PQCMCU_MLDSA44_SECRETKEYBYTES];

    uint8_t signer_keygen_seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    if (fill_random(signer_keygen_seed, sizeof(signer_keygen_seed))) {
        fprintf(stderr, "could not read /dev/urandom\n");
        return 1;
    }

    /*
     * What pqcmcu_mldsa44_keypair does, in plain English.
     *
     * Think of it as setting up a math puzzle that's easy to make but
     * essentially impossible to solve backwards.
     *
     *   1. Take the 32 random bytes you gave us.
     *   2. Stretch them with SHAKE256 into a big pile of random-looking
     *      bytes (this is deterministic — same seed → same keypair).
     *   3. Use part of that pile to make two SECRET things, s1 and s2,
     *      that are just lists of small numbers (each one between -2
     *      and +2).  These are the heart of the private key.
     *   4. Use another part of the pile to make a big PUBLIC grid of
     *      random-looking numbers, called A.
     *   5. Compute t = A·s1 + s2.  Easy to do forward.  Going backward —
     *      figuring out s1, s2 from A and t — is the hard problem that
     *      keeps the key safe.  No known computer, classical or quantum,
     *      can do it in any reasonable time.
     *   6. Pack (A's seed, most of t) into pk = 1312 bytes.
     *      Pack (A's seed, s1, s2, the leftover bits of t, and a per-
     *      signature key) into sk = 2560 bytes.
     *
     * The only entropy in the whole keypair is those 32 input bytes.
     * If they're predictable, the key is useless.  See fill_random().
     */
    pqcmcu_mldsa44_keypair(signer_public_key,
                          signer_secret_key,
                          signer_keygen_seed);

    print_hex("Signer public key", signer_public_key, sizeof(signer_public_key));

    /* The firmware image Alice wants to sign.  In real life this is
     * hundreds of kilobytes — here it's a short string for the demo. */
    const uint8_t firmware_image[] = "FIRMWARE v1.2.3 \xde\xad\xbe\xef";
    const size_t  firmware_size    = sizeof(firmware_image) - 1;

    /* Sign the firmware. */
    uint8_t signature[PQCMCU_MLDSA44_SIGNATUREBYTES];
    size_t  signature_len = 0;

    int sign_rc = pqcmcu_mldsa44_sign(signature,
                                     &signature_len,
                                     firmware_image,
                                     firmware_size,
                                     signer_secret_key);
    if (sign_rc != 0) {
        fprintf(stderr, "FAIL: sign returned %d\n", sign_rc);
        return 1;
    }

    print_hex("Signature", signature, signature_len);

    /* OUT-OF-BAND STEP — the verifier (a device booting up) trusts
     * signer_public_key because it was burned into its boot ROM by
     * the factory.  Here we just copy it: */
    uint8_t verifier_copy_of_signer_pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    memcpy(verifier_copy_of_signer_pk, signer_public_key,
           sizeof(signer_public_key));

    /* Verify a good signature: should return 1. */
    int ok = pqcmcu_mldsa44_verify(signature,
                                  signature_len,
                                  firmware_image,
                                  firmware_size,
                                  verifier_copy_of_signer_pk);
    printf("\n  Good signature verifies?      %s\n",
           ok == 1 ? "YES (firmware is authentic)" : "NO (BUG)");
    if (ok != 1) return 1;

    /* Demonstrate that a tampered firmware fails verification. */
    uint8_t tampered_firmware[sizeof(firmware_image)];
    memcpy(tampered_firmware, firmware_image, sizeof(firmware_image));
    tampered_firmware[0] ^= 0x01;   /* flip one bit */

    ok = pqcmcu_mldsa44_verify(signature,
                              signature_len,
                              tampered_firmware,
                              firmware_size,
                              verifier_copy_of_signer_pk);
    printf("  Tampered firmware verifies?   %s\n",
           ok == 0 ? "NO (correctly rejected)" : "YES (BUG)");
    if (ok != 0) return 1;

    /* And that a signature from a different signer fails. */
    uint8_t impostor_pk[PQCMCU_MLDSA44_PUBLICKEYBYTES];
    uint8_t impostor_sk[PQCMCU_MLDSA44_SECRETKEYBYTES];
    uint8_t impostor_seed[PQCMCU_MLDSA44_KEYGEN_RANDBYTES];
    if (fill_random(impostor_seed, sizeof(impostor_seed))) {
        fprintf(stderr, "could not read /dev/urandom\n");
        return 1;
    }
    pqcmcu_mldsa44_keypair(impostor_pk, impostor_sk, impostor_seed);

    ok = pqcmcu_mldsa44_verify(signature,
                              signature_len,
                              firmware_image,
                              firmware_size,
                              impostor_pk);   /* wrong public key */
    printf("  Wrong public key verifies?    %s\n",
           ok == 0 ? "NO (correctly rejected)" : "YES (BUG)");
    if (ok != 0) return 1;

    return 0;
}

/* ================================================================ */

int main(void)
{
    printf("pqc-mcu quick-start: key exchange + digital signatures\n");
    printf("=====================================================\n");

    if (demo_key_exchange() != 0) return 1;
    if (demo_signature()    != 0) return 1;

    printf("\nAll demos succeeded.\n");
    return 0;
}
