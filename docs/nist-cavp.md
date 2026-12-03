# pqc-mcu — NIST CAVP integration

`pqc-mcu` includes a complete pipeline for generating and verifying
NIST CAVP-style Known Answer Test (`.rsp`) files. Format and seeding
conventions match pq-crystals/Kyber's `PQCgenKAT_kem.c` exactly, so
any `.rsp` file produced by an official NIST PQC reference build can
be dropped into our verifier unchanged.

## Components

| File | Purpose |
|---|---|
| `tests/aes_drbg.{h,c}` | AES-256-ECB + AES-256-CTR-DRBG (no df), test-only — not linked into the shipping library |
| `tests/kat_rsp.{h,c}` | `.rsp` file reader / writer |
| `tests/test_aes.c` | AES-256 vs FIPS 197 Appendix C + NIST CAVP vectors |
| `tests/test_drbg.c` | DRBG determinism + 1024-byte canonical fingerprint pin |
| `tests/test_nist_kat.c` | End-to-end pipeline test (5 records × 3 variants × roundtrip + fingerprint) |
| `benchmarks/gen_kat.c` | CLI tool: write 100-record `.rsp` files for all variants |
| `benchmarks/verify_kat.c` | CLI tool: validate any `.rsp` file byte-for-byte against our implementation |

## Workflow

### Generate canonical KAT files

```sh
$ make gen-kat
  ML-KEM-512    100/100 records roundtripped  ->  build/kat/PQCkemKAT_1632.rsp
  ML-KEM-768    100/100 records roundtripped  ->  build/kat/PQCkemKAT_2400.rsp
  ML-KEM-1024   100/100 records roundtripped  ->  build/kat/PQCkemKAT_3168.rsp
```

Output filenames use the pq-crystals convention (`PQCkemKAT_<sk_size>.rsp`).
File sizes: ~660 KB / ~955 KB / ~1.3 MB respectively.

### Verify self-generated files

```sh
$ make verify-kat
=== Verifying self-generated KAT files ===
build/kat/PQCkemKAT_1632.rsp    100 pass, 0 fail
build/kat/PQCkemKAT_2400.rsp    100 pass, 0 fail
build/kat/PQCkemKAT_3168.rsp    100 pass, 0 fail
```

### Drop in a real NIST PQC reference file

Once you have a `.rsp` from an official source (NIST CAVP, pq-crystals
reference build, etc.):

```sh
$ ./build/verify_kat 512  /path/to/their/PQCkemKAT_1632.rsp
$ ./build/verify_kat 768  /path/to/their/PQCkemKAT_2400.rsp
$ ./build/verify_kat 1024 /path/to/their/PQCkemKAT_3168.rsp
```

Exit code 0 iff every record's (pk, sk, ct, ss) matches our output
byte-for-byte AND decapsulation reproduces the shared secret.

## Pipeline details (matches NIST PQC submission convention)

1. **Master DRBG** is AES-256-CTR-DRBG seeded with the canonical entropy
   input `{0, 1, ..., 47}`.
2. For each test count `c = 0..N-1`:
   - The master DRBG produces 48 bytes — this is the per-record `seed`.
   - A fresh AES-256-CTR-DRBG is initialized with that seed.
   - From it: 64 bytes for `randombytes(64)` (keypair coins).
   - Then: 32 bytes for `randombytes(32)` (encapsulation coins).
3. Run `keypair(coins_kg) → (pk, sk)`, `enc(pk, coins_enc) → (ct, ss)`,
   `dec(sk, ct) → ss_dec`.
4. Verify `ss == ss_dec` (sanity).
5. Record `count`, `seed`, `pk`, `sk`, `ct`, `ss` in hex.

## `.rsp` file format (pq-crystals/Kyber convention)

```
# Header comment

count = 0
seed = 061550234D158C5EC9...EFA1   (96 hex chars = 48 bytes)
pk = 400865ED10B619AA...           (variable hex; pk_size bytes)
sk = ...                            (sk_size bytes)
ct = ...                            (ct_size bytes)
ss = ...                            (32 bytes)

count = 1
seed = ...
...
```

Blank lines and `#` comments are skipped by the parser.

## What is NOT in scope (yet)

- **Official NIST ACVP JSON format.** FIPS 203 ML-KEM is validated by
  NIST via ACVP (JSON over HTTPS), not the legacy `.rsp` files. Our
  parser handles the `.rsp` convention used by pq-crystals and the
  Round 3 PQC submissions. Real ACVP JSON support is a separate harness.
- **AES with side-channel countermeasures.** The AES used here is
  test-only — not linked into the shipping library. It is correctness-only,
  not constant-time against cache-timing attacks.
- **AES-CTR-DRBG with derivation function (df).** Our DRBG matches the
  "no-df" variant used by pq-crystals/Kyber. NIST's reference
  `randombytes` in their submission package also uses no-df.

## Caveat on cross-validation

The fingerprints in `test_nist_kat.c` were captured from our own
implementation after AES-256-ECB was cross-validated against FIPS 197
(Appendix C, where the official ciphertext for plaintext
`00112233...eeff` with key `0001...1e1f` is
`8ea2b7ca516745bfeafc49904b496089`). Until the project is cross-checked
against an actual NIST CAVP submission file, the KAT pin is a regression
lock against our implementation only — not a positive cross-validation
against NIST reference output.

That cross-check is straightforward and on the roadmap: download an
official `PQCkemKAT_*.rsp` from a NIST submission package, run
`./build/verify_kat`, expect 100/100 pass.
