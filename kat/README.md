# Known Answer Tests (KAT)

This directory is intentionally a navigation aid — no test data is
checked into git here. KAT material in the project lives in three
places, each kept where it belongs.

## 1. In-test pinned vectors  ([tests/](../tests/))

Two byte-exact KAT vectors per parameter set, hashed into the test
sources as regression locks:

| File | What it pins |
|---|---|
| [`tests/test_kat.c`](../tests/test_kat.c) | ML-KEM-512 — vectors A & B (SHA3-256 fingerprints of pk/sk/ct + raw ss) |
| [`tests/test_mlkem768.c`](../tests/test_mlkem768.c) | ML-KEM-768 — vectors A & B |
| [`tests/test_mlkem1024.c`](../tests/test_mlkem1024.c) | ML-KEM-1024 — vectors A & B |

Run with `make test`. A single bit-flip in any output breaks the
matching test.

## 2. Generated `.rsp` files  (`build/kat/`)

100-record NIST CAVP-style files in the pq-crystals/Kyber
`PQCgenKAT_kem.c` format. **Regenerated deterministically** from the
canonical AES-256-CTR-DRBG seed `{0, 1, …, 47}`, so they're not
committed.

```sh
make gen-kat        # writes build/kat/PQCkemKAT_1632.rsp  (~660 KB)
                    #        build/kat/PQCkemKAT_2400.rsp  (~955 KB)
                    #        build/kat/PQCkemKAT_3168.rsp  (~1.3 MB)
make verify-kat     # re-runs every record through the impl, byte-for-byte
```

Generator: [`benchmarks/gen_kat.c`](../benchmarks/gen_kat.c).
Verifier: [`benchmarks/verify_kat.c`](../benchmarks/verify_kat.c).
DRBG + .rsp parser: [`tests/aes_drbg.{h,c}`](../tests/) and
[`tests/kat_rsp.{h,c}`](../tests/).

To validate against a real upstream `.rsp` from any source (NIST
submission package, etc.), pass it directly:

```sh
./build/verify_kat 512  /path/to/their/PQCkemKAT_1632.rsp
./build/verify_kat 768  /path/to/their/PQCkemKAT_2400.rsp
./build/verify_kat 1024 /path/to/their/PQCkemKAT_3168.rsp
```

## 3. NIST ACVP-Server JSON  (fetched on demand)

The current FIPS 203 validation suite from NIST is JSON, not `.rsp`.
We don't redistribute these files; the test fetches them on demand:

```sh
make verify-acvp
```

The harness pulls `prompt.json` + `expectedResults.json` for both
[ML-KEM-keyGen-FIPS203](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-keyGen-FIPS203)
and [ML-KEM-encapDecap-FIPS203](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203),
runs every test case through the implementation, and reports
pass/fail.

## 4. pq-crystals upstream cross-check  (network, deterministic)

The strongest end-to-end correctness check: produce 10,000 iterations
of (pk, sk, ct, ss, ss_dec, pseudorandom_ss) using pq-crystals'
SHAKE128-streamed `randombytes`, hash the whole output with SHA-256,
compare against the hash pinned in
[pq-crystals/kyber/SHA256SUMS](https://github.com/pq-crystals/kyber/blob/main/SHA256SUMS).

```sh
make verify-pq-crystals
```

Match across all three variants is the
[FIPS 203 bit-exact compliance proof](../README.md#bit-exact-fips-203-compliance-verified).

## Why nothing is committed here

- Generated files (~3 MB total) bloat the repo and require regen-on-edit
  any time the algorithm or DRBG changes.
- NIST and pq-crystals files have their own licenses and authoritative
  upstream locations.
- All three kinds of KAT are reproducible in seconds from the seeds
  pinned in source.

If you want a local snapshot, run `make gen-kat` once and the files
appear under `build/kat/`. They're gitignored on purpose.
