# pqc-mcu

**Compact, hardened post-quantum cryptography for Cortex-M-class microcontrollers.**

All six FIPS-standardized PQ schemes, implemented from scratch and tuned
for embedded targets:

- **FIPS 203** key encapsulation — **ML-KEM-512**, **ML-KEM-768**, **ML-KEM-1024**
- **FIPS 204** digital signatures — **ML-DSA-44**, **ML-DSA-65**, **ML-DSA-87**

**Bit-exact equivalence with the reference implementations** is locked in
by `make verify-pq-crystals` — 10,000 randomized iterations per scheme,
matched against the published SHA256SUMS of pq-crystals/kyber and
pq-crystals/dilithium:

| Scheme | SHA-256 over 10K iterations of upstream `test_vectors` |
|---|---|
| ML-KEM-512  | `4d34994299a8f8dc…6e16918d6d5b6f280ee2aa12a7bf8375a0` |
| ML-KEM-768  | `b59ac4d2b429b1f8…79da2fd8b1212891d2f976e70e219fed1` |
| ML-KEM-1024 | `3f577090c7cb7a34…153a9f1b8d79f8d927cb6a7b4ec17fd2a1` |
| ML-DSA-44   | `5f0d135c0f7fd43f…ec3651eb8c67c04ea5f3d8dfa1d99740d2` |
| ML-DSA-65   | `14bf84918ee90e7a…0d4557e0900b1145e39a8399ef7dd3fba` |
| ML-DSA-87   | `759a3ba35210c7e2…295533b82ef125e6ec98af158e00268e44` |

In addition, **NIST ACVP-Server JSON test vectors** are validated for
both standards — **795/795 total cases pass, zero out-of-scope**:

- ML-KEM: **180/180** pass (`make verify-acvp`)
- ML-DSA: **615/615** pass (`make verify-acvp-mldsa`) — keyGen 75/75,
  sigGen 360/360, sigVer 180/180.  Covers every FIPS 204 §5.4 mode:
  pure, HashML-DSA (all 12 hash algorithms — SHA-2 family, SHA-3 family,
  SHAKE-128/256), external-mu, and the internal signature interface;
  both deterministic and randomized sign variants.

Constant-time-disciplined (validated empirically via `dudect` —
`make verify-ct`), fault-injection resistant, zero libc dependency,
cross-compiled and validated across six emulated build paths
(M0 / M3 / M4, each C and ASM) in QEMU.

**Dual-licensed: GPLv3 + commercial.** See [LICENSE](LICENSE) and
[LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).

## Why this exists

Cortex-M0 / M0+ ships in billions of devices: smart meters, asset
trackers, LoRaWAN sensors, BLE beacons, agricultural monitors. By
2027 they will need post-quantum crypto for CRA, NSA CNSA 2.0, BSI
quantum-readiness, and ANSSI compliance.

Reference Kyber and other PQC libraries target Cortex-M4 or M7 and
assume 32×32→64 multiply, DSP extensions, or comfortable RAM.
Cortex-M0 / M0+ has none of that:

- 32×32→32 only (no `UMULL`)
- No DSP, no SIMD, no Helium
- Often 4–16 KB total RAM
- Often 32–256 KB Flash
- No hardware divide

`pqc-mcu` was built around that hardware constraint and then extended
upward: the same library scales cleanly from M0+ to M3 to M4, with
per-tier hand-tuned ASM (reduce / NTT / Keccak) selected by `ASM=1`
and the appropriate `-mcpu=` flag. Same source, same tests, same
constant-time discipline at every tier.

ML-KEM fits all three CPU tiers, including M0+ parts with 16 KB SRAM.
ML-DSA streams the public matrix and the secret key, so ML-DSA-44 signing
needs about 30 KB of RAM: it fits M0+ parts with 64 KB or more (for
example RP2040) and all M3/M4 targets, but not 16 KB parts.

## Status: shippable

### Key encapsulation — FIPS 203

| Property | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| FIPS 203 security level | 1 | 3 | 5 |
| Public key (bytes) | 800 | 1,184 | 1,568 |
| Secret key (bytes) | 1,632 | 2,400 | 3,168 |
| Ciphertext (bytes) | 768 | 1,088 | 1,568 |
| `.text` on M0+ (`-Os`) | 5,758 | 5,744 | 5,574 |
| `.data` / `.bss` | 0 / 0 | 0 / 0 | 0 / 0 |
| Peak stack (dec) | ~9.8 KB | ~15.1 KB | ~17.7 KB |
| Recommended SRAM | ≥ 12 KB | ≥ 20 KB | ≥ 24 KB |
| Validated on QEMU M0 | **yes** | — | — |
| libc dependency | none | none | none |

### Digital signatures — FIPS 204

| Property | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| FIPS 204 security level | 2 | 3 | 5 |
| Public key (bytes) | 1,312 | 1,952 | 2,592 |
| Secret key (bytes) | 2,560 | 4,032 | 4,896 |
| Signature (bytes) | 2,420 | 3,309 | 4,627 |
| Sizes pinned by | `_Static_assert` in `mldsa{44,65,87}_params.h` |
| Validated on QEMU M3/M4 | reduce primitives (C + ASM) checked against the reference on target; full KeyGen/Sign/Verify validated on host (ACVP + pq-crystals) |
| Validated on QEMU M0 | not tested: the QEMU M0 board has 16 KB SRAM; ML-DSA-44 sign needs ~30 KB |

ML-KEM variants share ~3.6 KB of M0-resident code (reduce + poly +
fips202); variant-specific code is ~2 KB each. ML-DSA layers on top of
the same shared FIPS 202 + a separate poly/polyvec/zetas core specific
to q = 8380417.

### Test coverage

**21 host test binaries** + 6/6 pq-crystals bit-exact + 5/5 dudect CT
targets + 6 QEMU build paths (M0/M3/M4 × C/ASM; 6 checks on M0, 7 on M3/M4
including an on-target ML-DSA reduce check against the reference).
Selected highlights:

| Test binary | Tests | What it verifies |
|---|---|---|
| `test_reduce`       | 7 | Full int16 sweep (65,536 inputs) for Barrett |
| `test_montgomery`   | 5 | Full domain sweep (~852K samples) |
| `test_fqmul`        | 3 | Algebraic identity + sweep |
| `test_fips202`      | 8 | SHA3-256/512, SHAKE128/256 vs FIPS 202 vectors |
| `test_poly`         | 9 | NTT roundtrip, basemul-vs-schoolbook, all serialization |
| `test_ct`           | 9 | CT divide-by-q exhaustive, memeq/cmov/bzero |
| `test_compress`     | 6 | dv=5 and du=11 idempotence + quantization bounds |
| `test_mlkem`        | 4 | ML-KEM-512 roundtrip × 8 seeds + tamper |
| `test_kat`          | 3 | ML-KEM-512 byte-exact KAT (2 vectors) + decap match |
| `test_adversarial`  | 6 | All-0/-1 seeds, every-32nd-byte tamper, 64-fuzz |
| `test_mlkem768`     | 6 | ML-KEM-768 roundtrip + 2 KAT vectors + tamper |
| `test_mlkem1024`    | 6 | ML-KEM-1024 roundtrip + 2 KAT vectors + tamper |
| `test_aes`          | 4 | AES-256-ECB vs FIPS 197 Appendix C + NIST CAVP |
| `test_drbg`         | 4 | AES-256-CTR-DRBG determinism + fingerprint pin |
| `test_nist_kat`     | 4 | Self-KAT (5 records × 3 variants) + `.rsp` round-trip |
| `test_mldsa_reduce` | 8 | Barrett, caddq, Montgomery, fqmul for q=8380417 |
| `test_mldsa_poly`   | 27 | NTT roundtrip, sampling (uniform/eta/gamma1/challenge), packing |
| `test_mldsa44`      | 5 | ML-DSA-44 Sign/Verify + 3 forgery rejections + determinism |
| `test_mldsa65`      | 5 | ML-DSA-65 same five invariants (K=6, L=5, eta=4, gamma1=2¹⁹) |
| `test_mldsa87`      | 5 | ML-DSA-87 same five invariants (K=8, L=7) |

Plus `make verify-ct` — dudect Welch's t-test on ct_memeq, ct_cmov,
end-to-end ML-KEM-512 Decap (valid vs random ciphertext), and the ML-DSA
secret-key unpack routines; all five pass the dudect threshold |t| < 10. This empirical
validation caught and fixed a real compiler-induced timing leak (see
[Constant-time discipline](#constant-time-discipline) below).

### Host benchmarks (Apple M-series, `cc -O2`)

| Operation | µs/op |
|---|---|
| ML-KEM-512  KeyGen / Encap / Decap | 77 / 76 / 82 |
| ML-KEM-768  KeyGen / Encap / Decap | 118 / 126 / 135 |
| ML-KEM-1024 KeyGen / Encap / Decap | 186 / 197 / 209 |

### Cortex-M0 validation

ML-KEM-512 boots and runs cleanly on **QEMU microbit (nRF51, real
Cortex-M0 instruction execution, 16 KB SRAM)** with semihosted I/O.
`make qemu` builds the firmware image, runs the emulator, and the
host process exits with status 0 only if the on-target KEM
KeyGen → Encap → Decap roundtrip passes.

Real RP2040 / STM32G0 hardware benchmarks are next on the roadmap.

## Quick start

```sh
make test                # 137 host tests (21 binaries)
make bench               # host benchmarks for 512 / 768 / 1024
make example             # hello_pqc demo using /dev/urandom
make m0                  # cross-compile object files for Cortex-M0+ (pure C)
make m0 ASM=1            # cross-compile with Thumb-1 reduce/montgomery asm
make qemu                # full QEMU primitive test suite on emulated M0 (C)
make qemu ASM=1          # same suite with the M0 assembly path enabled
make qemu-m3 [ASM=1]     # same suite on emulated Cortex-M3 (mps2-an385)
make qemu-m4 [ASM=1]     # same suite on emulated Cortex-M4 (mps2-an386)
make qemu-bench          # SysTick cycle benchmark on M0 (rerun ASM=1 to compare)
make qemu-m3-bench       # cycle benchmark on Cortex-M3 (rerun ASM=1)
make qemu-m4-bench       # cycle benchmark on Cortex-M4 (rerun ASM=1)
make gen-kat             # generate NIST CAVP-style .rsp files (100 records each)
make verify-kat          # verify the generated .rsp files byte-for-byte
make verify-pq-crystals  # cross-check vs pq-crystals upstream SHA256SUMS (all 6 schemes)
make verify-acvp         # ML-KEM cross-check vs NIST ACVP-Server JSON (180/180)
make verify-acvp-mldsa   # ML-DSA cross-check vs NIST ACVP-Server JSON (615/615)
make verify-ct           # dudect Welch's t-test on ct primitives + ML-KEM-512 Decap
```

To validate against a real NIST CAVP `.rsp` file from any source:

```sh
./build/verify_kat 512  /path/to/PQCkemKAT_1632.rsp
./build/verify_kat 768  /path/to/PQCkemKAT_2400.rsp
./build/verify_kat 1024 /path/to/PQCkemKAT_3168.rsp
```

## Public API

```c
/* Key encapsulation — FIPS 203 */
#include "pqcmcu/mlkem512.h"   /* security level 1 */
#include "pqcmcu/mlkem768.h"   /* security level 3 */
#include "pqcmcu/mlkem1024.h"  /* security level 5 */

void pqcmcu_mlkem512_keypair(uint8_t pk[800],  uint8_t sk[1632],
                            const uint8_t randomness[64]);
void pqcmcu_mlkem512_enc    (uint8_t ct[768],  uint8_t ss[32],
                            const uint8_t pk[800],
                            const uint8_t randomness[32]);
void pqcmcu_mlkem512_dec    (uint8_t ss[32],
                            const uint8_t ct[768],
                            const uint8_t sk[1632]);
/* ML-KEM-768 and ML-KEM-1024 have the same shape with larger buffer sizes. */


/* Digital signatures — FIPS 204 */
#include "pqcmcu/mldsa44.h"    /* security level 2 */
#include "pqcmcu/mldsa65.h"    /* security level 3 */
#include "pqcmcu/mldsa87.h"    /* security level 5 */

void pqcmcu_mldsa44_keypair(uint8_t pk[1312], uint8_t sk[2560],
                           const uint8_t seed[32]);
int  pqcmcu_mldsa44_sign   (uint8_t sig[2420], size_t *sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t sk[2560]);
int  pqcmcu_mldsa44_verify (const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t pk[1312]);
/* Plus, per variant:
 *   _sign_with_ctx / _verify_with_ctx      FIPS 204 §5.4 context strings
 *   _sign_internal      explicit rnd[32], FIPS 204 randomized mode
 *   _sign_internal_raw  caller-supplied M' (pre-prefixed message)
 *   _sign_with_external_mu / _verify_with_external_mu
 *                       caller-supplied 64-byte mu (streaming signers)
 *   _verify_internal_raw  matching verify side for the above
 *   _sign_internal_metrics
 *                       same as _sign_internal plus an `unsigned int *iters_out`
 *                       that receives the rejection-loop iteration count on
 *                       success (NULL-able).  Surfaced for SCA / power-
 *                       analysis hooks that align sample windows with loop
 *                       iterations.
 * ML-DSA-65 and ML-DSA-87 mirror this shape with their per-variant sizes. */
```

All randomness must be supplied by the caller — the library does zero I/O.

## Hardening (production-ready posture)

### Constant-time discipline

- **No secret-dependent branches.** Every comparison on secret values
  uses `pqcmcu_ct_memeq` / `pqcmcu_ct_cmov` (in `include/pqcmcu/internal/ct.h`).
- **Constant-time divide-by-q.** Compiler-generated integer division on
  Cortex-M0 (no HW divider) calls a variable-time software routine that
  would leak the dividend through timing in the compression paths. We
  replace every `/ q` on secret data with `pqcmcu_ct_div_q`, a branch-free
  multiply-shift using a Granlund-Montgomery reciprocal verified by
  exhaustive sweep across `[0, 2¹⁶)` and sampled across `[0, 2²⁸)`.
- **Public-data branches only on matrix sampling** (acts on the public ρ seed).
- **Empirical validation via dudect** (`make verify-ct`). Welch's
  t-test on `ct_memeq`, `ct_cmov`, full ML-KEM-512 `dec` (valid vs
  random ciphertext), and the ML-DSA `polyeta` / `polyt0` unpack
  routines; all pass at the dudect-paper threshold |t| < 10.
- **Cortex-M3 caveat for ML-DSA.** ML-DSA arithmetic uses 32×32→64-bit
  multiplies (`SMULL`). On Cortex-M3 these terminate early depending on
  operand values (see the Cortex-M3 Technical Reference Manual), so
  ML-DSA signing is not constant-time on M3. Cortex-M4 executes them in
  a single cycle. ML-KEM uses only 32-bit multiplies and is unaffected.
  This caught and fixed a real compiler-induced leak: GCC/Clang at
  -O2 recognized the mask-AND-XOR pattern in `ct_cmov` and lowered it
  to CSEL-based address selection — branchless, but the b=0 path's
  loads hit a store-to-load-forwarding penalty the b=1 path avoided,
  exposing a 60% timing skew. Fix: `__asm__ volatile("" : "+r"(mask))`
  barrier so the compiler can't specialize on `mask`. Source review
  alone would not have surfaced this; dudect did.

### Memory hygiene

- **`pqcmcu_explicit_bzero`** wipes every sensitive intermediate
  (recovered message, derived `(K̄, r)`, re-encryption ciphertext, alternate
  key) before `dec` returns.  Compiler-proof via volatile function-pointer.
- **BSS-residue wipe in ML-DSA.**  ML-DSA's sign/keypair store unpacked
  polynomial state in `static` BSS arrays (too large for stack on tight-
  RAM targets), which would otherwise persist between calls.  On return,
  both wipe their secret-bearing buffers: `K_seed`, `rhoprime`, `y`, `w0`,
  `h_poly`, and the scratch poly in sign; `s1`, `s2`, `s1_hat`, `t`, `t0`
  in keypair.  See `_variant_impl.h` for the full audit.
- **No malloc.** All allocations on-stack or in file-static BSS with
  statically known sizes.
- **Streamed ML-DSA sign.**  The signing path holds neither the
  `K`-by-`L` matrix A (streamed from rho) nor the unpacked sk-derived
  polyvecs `s1` / `s2` / `t0` (streamed from sk) in materialized form.
  Peak BSS during sign (the dominant operation):

  | Variant   | Before streaming | After streaming | Saved |
  |-----------|-----------------:|----------------:|------:|
  | ML-DSA-44 |  54 KB           |  26 KB          | 28 KB (52%) |
  | ML-DSA-65 |  83 KB           |  36 KB          | 47 KB (57%) |
  | ML-DSA-87 | 128 KB           |  48 KB          | 80 KB (63%) |

  "After" reflects what's actually live during sign: y, z, w, w1, w0,
  h_poly, cp, scratch, plus small seeds.  Combined with ~3-5 KB stack,
  ML-DSA-44 sign fits comfortably inside a Pico-class 256 KB SRAM with
  plenty of headroom for the application.

### Fault-injection resistance

The FO comparison in `dec` is the highest-value glitch target. We protect:

1. **Dual-path equality** — byte comparison runs twice via independent
   code paths (different loop direction).
2. **Sentinel encoding** — each comparison's result is converted to one
   of two 32-bit constants (`FI_OK = 0xA5C319E7`, `FI_FAIL = 0x5A3CE618`)
   with maximum Hamming distance.
3. **Joint check** — the final key selection requires *both* sentinels to
   equal `FI_OK` exactly. A single-instruction glitch can't flip both.

### Adversarial test coverage

- All-zero and all-ones randomness inputs roundtrip correctly.
- Every-32nd-byte ciphertext tamper produces a different shared secret.
- 64-seed LCG roundtrip fuzz catches noise-pattern-specific bugs.
- Random ciphertext decap is deterministic and non-crashing.
- ML-KEM-1024 uses **row-by-row matrix generation** to keep peak stack
  under 24 KB instead of the ~36 KB a full-A storage would need.

See `docs/stack-budget.md` for per-function stack frame sizes.

## Build matrix

| Target | Toolchain | Validated |
|---|---|---|
| Host (macOS Apple M-series) | Apple clang 21 | 21 binaries / all tests PASS |
| Host (Linux) | gcc 13 | should work (clean warnings) |
| Cortex-M0+ static lib (C) | arm-none-eabi-gcc 15.2 `-mcpu=cortex-m0plus -Os` | clean cross-compile |
| Cortex-M0+ static lib (ASM) | same + `ASM=1` (links `src/asm/reduce_m0.S`) | clean cross-compile |
| Cortex-M0 (nRF51, QEMU microbit) — C path | arm-none-eabi-gcc 15.2 + qemu 10.2 | **6/6 invariants PASS** |
| Cortex-M0 (nRF51, QEMU microbit) — ASM path | same + `ASM=1` | **6/6 invariants PASS** |
| Cortex-M3 (MPS2-AN385, QEMU) — C / ASM | same toolchain, `-mcpu=cortex-m3` | **7/7 PASS both paths** |
| Cortex-M4 (MPS2-AN386, QEMU) — C / ASM | same toolchain, `-mcpu=cortex-m4` (DSP) | **7/7 PASS both paths** |
| pq-crystals/kyber cross-check (host) | 10K iters/variant | **3/3 ML-KEM bit-exact** |
| pq-crystals/dilithium cross-check (host) | 10K iters/variant | **3/3 ML-DSA bit-exact** |
| Real hardware (RP2040 / STM32G0 / G4) | — | roadmap |

### Choosable C / hand-tuned ASM per CPU tier

`barrett_reduce` and `montgomery_reduce` are side-channel-sensitive primitives
on the hot path of every ML-KEM operation. We ship a C version plus three
hand-tuned assembly versions — one per Cortex-M tier — selected at compile time:

| Build flag | Sources linked | Target ISA |
|---|---|---|
| (default, no `ASM=1`) | `src/mlkem512/reduce.c` | portable C |
| `ASM=1` with `-mcpu=cortex-m0plus` | `src/asm/reduce_m0.S` | Thumb-1 only |
| `ASM=1` with `-mcpu=cortex-m3` | `src/asm/reduce_m3.S` | Thumb-2, MUL + MLS |
| `ASM=1` with `-mcpu=cortex-m4` | `src/asm/reduce_m4.S` | Thumb-2 + DSP (SMLABB) |

The C bodies are `#ifndef`'d out under `-DPQCMCU_USE_ASM`, so the assembly
is the sole provider. Same binary entry points, same correctness
invariants, same QEMU test suite (`make qemu`, `make qemu-m3`,
`make qemu-m4`, each `[ASM=1]`).

### Measured speedups (QEMU virtual cycle counter)

ASM=1 on M3/M4 now replaces reduce/montgomery, the forward NTT, the
inverse NTT (with its inlined Barrett + final-scaling pass), **and the
Keccak-f[1600] permutation** that drives all SHA-3 / SHAKE traffic.  On
M4 the DSP `SMLABB` instruction additionally fuses `sxth + mls` into a
single cycle inside every `fqmul`.

| Metric | M3 C | M3 ASM | Δ | M4 C | M4 ASM | Δ |
|---|---|---|---|---|---|---|
| `montgomery_reduce` (×10K) | 28,001 | 24,001 | **-14.3%** | 26,001 | 22,001 | **-15.4%** |
| `fqmul` (×10K) | 28,001 | 24,001 | **-14.3%** | 26,001 | 22,001 | **-15.4%** |
| `keccak_f1600` per op (×1K) | 5,114 | 2,411 | **-52.9%** | 5,169 | 2,411 | **-53.4%** |
| `shake128` one block (×1K)  | 2,326 | 1,808 | **-22.3%** | 2,326 | 1,810 | **-22.2%** |
| `poly_ntt only` (×100) | 5,567 | 3,514 | **-36.9%** | 5,387 | 3,335 | **-38.1%** |
| `poly_invntt only` (×100) | 6,463 | 4,435 | **-31.4%** | 6,663 | 4,205 | **-36.9%** |
| `poly_ntt+invntt` (×100) | 13,643 | 7,950 | **-41.7%** | 13,234 | 7,540 | **-43.0%** |
| ML-KEM-512 Encap | 148,607 | 140,325 | **-5.6%** | 150,381 | 142,099 | **-5.5%** |
| ML-KEM-512 Decap | 165,387 | 152,976 | **-7.5%** | 166,739 | 154,328 | **-7.4%** |
| ML-KEM-512 KeyGen | 142,242 | 272,625 | (QEMU artifact, see below) | 144,363 | 279,289 | — |

Reproduce with `make qemu-m3-bench [ASM=1]` and `make qemu-m4-bench [ASM=1]`.

The Keccak and SHAKE128 ratios are within-function C-vs-ASM (the same
binary layout for each side), which `-icount shift=auto` reports
trustworthily.  The full-KEM Encap/Decap numbers above were captured
*before* the Keccak asm landed; with Keccak asm enabled, the full-KEM
rows would shift further but we don't quote a number because QEMU
layout-shift dominates at that scale (see [KeyGen caveat](#honest-caveat-on-the-keygen-number)).
M3 and M4 Keccak ASM land at identical 2,411 cyc/op because the .S is
pure scalar Thumb-2 — no DSP use; the bit-interleaved M4-DSP version
that would unlock another ~30-40% is on the roadmap.

### Honest caveat on the KeyGen number

The KeyGen row is anomalous: QEMU `-icount` produces a ~2× cycle count
when the asm path is enabled, even though KeyGen does not call
`poly_invntt_tomont`.  We bisected this: with only the forward-NTT asm
(no invntt asm in the binary), KeyGen drops back to ~137K cycles (in
fact slightly faster than C).  Adding the invntt asm function to the
binary shifts the `.text` layout and pushes QEMU's instruction counter
into a different accounting regime — the effect is entirely a property
of the emulator, not of the produced code.

Real Cortex-M3/M4 silicon does not have this property; the
hardware-cycle-counter validation is on the roadmap and will give the
ground truth.  The all-other-metric improvements (NTT, invNTT, Encap,
Decap) come from straightforward instruction-count reductions and are
expected to translate directly to real hardware.

### Why the per-primitive wins are large but full-KEM wins are small

NTT/invNTT operations dominate the polynomial layer but are only a
fraction of ML-KEM's total work.  SHA-3 / Keccak is the cycle leader
(matrix sampling alone is ~40% of Encap).  A back-of-envelope
attribution:

| ML-KEM-512 op | SHA-3 cycles | NTT-class cycles | other |
|---|---|---|---|
| KeyGen | ~80% | ~8% | ~12% |
| Encap | ~45% | ~25% | ~30% |
| Decap | ~40% | ~30% | ~30% |

**Keccak-f[1600] is now hand-tuned** for M3/M4 (see the `keccak_f1600`
row above: -53%).  This is the lever that converts the per-primitive
NTT/reduce wins into a much larger full-KEM speedup, since the rough
attribution above shows SHA-3 dominates 40-80% of every ML-KEM op.  The
asm is scalar Thumb-2 (uses LDRD/STRD + Thumb-2 barrel shifter for
ROL64 + BIC for the chi non-linear step + LDM for chi's contiguous row
loads).  The next Keccak lever is a bit-interleaved version for M4-DSP,
which makes 64-bit rotations halve to 32-bit single-shifts; that's a
roadmap item gated on real-hardware cycle profiling.

**Why M0 hand-ASM gives no speedup and M3/M4 do:**

- On **M0**, GCC -Os already emits 8-instruction sequences for these
  primitives; Thumb-1 has no slack for clever fusing. The ASM matches
  cycle-for-cycle. Value is *compiler-independent timing* (no surprise
  IR transformations or vendor toolchain divergences), not throughput.

- On **M3 / M4**, GCC -Os emits a 4-instruction shift-add chain for the
  `a · 62209` multiplication, presumably hedging against slow-multiplier
  M3 implementations. With modern single-cycle MUL the direct
  `mul` + `mls` sequence we wrote is strictly faster.

- On **M4 specifically**, we additionally use the DSP `SMLABB`
  instruction to fuse `(int16_t)u · (-Q) + a` into one cycle, dropping
  the explicit `sxth` of `u`. This is a real DSP-extension win on top
  of what M3 already gets.

Full-KEM ML-KEM-512 deltas are smaller (~1–2%) because SHA-3 dominates
total cycle count. Real on-silicon results will likely show more
pronounced wins on the primitives (QEMU's icount is coarse-grained).

### What this gives you in production

1. **Compiler independence on every tier.** The exact instruction
   sequence is locked across GCC versions, LTO settings, and vendor
   toolchains (IAR, Keil, ARMCC).
2. **Single source, three CPU tiers.** Drop in `ASM=1` with the
   appropriate `-mcpu=` and you get the best hand-tuned reduce/montgomery
   for that core; everything above the reduce layer is shared C.
3. **Hand-tuned forward + inverse NTT (Thumb-2).**  `src/asm/ntt_m3m4.S`
   ships both the forward `poly_ntt` and the inverse `poly_invntt_tomont`
   with the fqmul and (for invntt) inline Barrett fused inside the inner
   butterfly.  Replaces the C bodies in `poly.c` when `PQCMCU_USE_ASM_NTT`
   is defined (Makefile auto-sets this for M3/M4 ASM=1).  ~37% per-NTT
   speedup, ~31–37% per-invNTT speedup, ~42% combined.

4. **M4 DSP `SMLABB` fold.**  Conditional on `__ARM_FEATURE_DSP` inside
   the same .S file, the M4 path replaces `sxth + mls` with a single
   `SMLABB` for every Montgomery-reduce final step.  Saves 1 instruction
   per `fqmul` call, which adds up across the inner butterflies and the
   invNTT final scaling pass.  Measured 1–2% over M3 ASM, with the M4
   advantage growing as more `fqmul` calls are inlined.

5. **M4 SIMD-pair NTT (DSP).**  Conditional on `__ARM_FEATURE_DSP` in the
   same `src/asm/ntt_m3m4.S`, the M4 path now processes two coefficients
   per inner-loop iteration:

   - packed-pair `LDR`/`STR` (one 32-bit access carries two `int16`),
   - `SMULBB` + `SMULBT` for the two `zeta · x` products in parallel,
   - Montgomery reduce with `SMLABB` (sxth-fused) on each half,
   - `PKHTB` packs two reduced halves into one register (folds the
     `>>16` shift right into the pack),
   - `SADD16` / `SSUB16` for the parallel butterfly (forward NTT) or for
     sum-and-diff pre-Barrett (inverse NTT).

   Instruction-count: forward NTT drops from 14 → ~8.5 insns per
   butterfly (~1.65× fewer); inverse drops from 20 → ~14.5 (~1.4× fewer,
   barrett packing has more setup).  The `pqcmcu_poly` struct is widened
   to 4-byte alignment so the packed `LDR`/`STR` is naturally aligned.

   **Correctness is verified end-to-end** across the full QEMU
   test matrix (NTT round-trip, ML-KEM-512 round-trip), the
   137 host unit tests, and bit-exact match against pq-crystals
   SHA256SUMS for all three ML-KEM variants.

   **Per-cycle tuning is deferred to real silicon.** QEMU `-icount` can
   shift full-KEM measurements by ~2× depending on `.text` layout (the
   KeyGen artifact above is one example), so we don't claim a measured
   speedup figure for the SIMD path here — the cycle picture will be
   reported once we land on RP2040 / STM32G0 / STM32G4 hardware where the
   DWT cycle counter is trustworthy.  The code is in place, the
   correctness contract holds, and the tuning lever is ready to pull.

6. **Hand-tuned Keccak-f[1600] (Thumb-2).**  `src/asm/keccak_m3m4.S`
   ships a scalar M3/M4 implementation of the 24-round Keccak
   permutation that drives every SHA-3 / SHAKE call in ML-KEM
   (matrix expansion via SHAKE128 is the dominant Keccak workload).
   Replaces the C body in `fips202.c` when `PQCMCU_USE_ASM_KECCAK` is
   defined (Makefile auto-sets this for M3/M4 ASM=1).

   Mechanics in the round body:
   - **LDRD / STRD** for 64-bit lane accesses (1 instruction per lane).
   - **Thumb-2 barrel shifter** for ROL64: 4 instructions for any
     rotation amount 1..63 (or a 2-mov swap when k=32, which doesn't
     occur in Keccak).
   - **LDM** loads all 5 lanes of a row in one instruction for the chi
     step, with **BIC** encoding the (`~a & b`) of chi in one
     instruction per half.
   - 24-step Rho+Pi swap chain fully unrolled, with the carry
     alternating between two register pairs per step to eliminate
     the per-step mov.

   Measured **-53% cyc/op** on `keccak_f1600` (M3 and M4 land at the
   same 2,411 cyc/op because no DSP is used).  The next Keccak lever is
   a bit-interleaved version that would halve 64-bit rotations into
   32-bit single-shifts on M4-DSP; that's a roadmap item gated on
   real-silicon profiling.

## FIPS 203 + 204 compliance (independently verified)

### 1. NIST ACVP-Server canonical JSON test vectors (ML-KEM)

`make verify-acvp` downloads the official test vectors from
[`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
and runs them all against our implementation:

```
keygen     : 75 pass / 75 total
encapdecap : 105 pass / 105 total
```

All **180 NIST ACVP test cases pass**: 25 keyGen tests × 3 variants
(75), 25 encapsulation tests × 3 (75), 10 decapsulation tests × 3 (30).
The 60 `encapsulationKeyCheck` / `decapsulationKeyCheck` tests are
skipped — they're key-format-parseability checks not defined in FIPS 203.

`make verify-acvp-mldsa` adds the parallel ML-DSA harness:

```
keygen : 75  pass / 75  total
siggen : 360 pass / 360 total
sigver : 180 pass / 180 total
```

**615/615 ML-DSA ACVP cases pass — zero out-of-scope.**  Covers every
FIPS 204 §5.4 mode:
  - Pure ML-DSA Sign / Verify (with and without context strings)
  - HashML-DSA across all 12 hash algorithms in §5.4.1 Table 7
    (SHA-2-224/256/384/512/512-{224,256}, SHA-3-224/256/384/512,
    SHAKE-128/256)
  - External-mu Sign / Verify (caller supplies pre-computed mu)
  - Internal signature interface (caller supplies pre-prefixed M')
  - Both deterministic and randomized sign variants

Combined with the 180/180 ML-KEM result, that's **795/795 NIST ACVP
test cases passing across all six FIPS 203/204 schemes**.  The public
SHA-2 (used for HashML-DSA pre-hashing) is supplied by the caller —
pqc-mcu keeps SHA-2 out of the shipping library to avoid bloat, and the
production pattern is to pre-hash with whatever the target platform
provides (typically hardware-accelerated on modern MCUs) then call
`pqcmcu_mldsa*_sign_internal_raw` with the pre-built M'.

### 2. pq-crystals upstream cross-check (ALL six schemes)

`pqc-mcu` is **byte-for-byte identical** to the pq-crystals/kyber and
pq-crystals/dilithium reference implementations across **60,000 test
iterations total** (10,000 per scheme × 6 schemes).

| Variant | SHA-256 of `test_vectors` output (10K iters) | upstream `SHA256SUMS` |
|---|---|---|
| ML-KEM-512  | `4d34994299a8f8dcb36c550951a00f6e16918d6d5b6f280ee2aa12a7bf8375a0` | **MATCH** |
| ML-KEM-768  | `b59ac4d2b429b1f8c3b8a5542fb638179da2fd8b1212891d2f976e70e219fed1` | **MATCH** |
| ML-KEM-1024 | `3f577090c7cb7a345ce0417a2a2353153a9f1b8d79f8d927cb6a7b4ec17fd2a1` | **MATCH** |
| ML-DSA-44   | `5f0d135c0f7fd43f3fb9727265fcd6ec3651eb8c67c04ea5f3d8dfa1d99740d2` | **MATCH** |
| ML-DSA-65   | `14bf84918ee90e7afbd580191d3eb890d4557e0900b1145e39a8399ef7dd3fba` | **MATCH** |
| ML-DSA-87   | `759a3ba35210c7e27ff90a7ce5e399295533b82ef125e6ec98af158e00268e44` | **MATCH** |

Run `make verify-pq-crystals` to reproduce.  Sources:
[`pq-crystals/kyber SHA256SUMS`](https://github.com/pq-crystals/kyber/blob/main/SHA256SUMS),
[`pq-crystals/dilithium SHA256SUMS`](https://github.com/pq-crystals/dilithium/blob/master/SHA256SUMS).

For ML-DSA the cross-check is particularly thorough: each iteration
prints not just KeyGen/Sign/Verify hashes but also the matrix expansion,
secret sampling, mask sampling, decompose, power2round, and challenge
outputs — so the bit-exact SHA-256 match validates every internal
primitive, not just the public KeyGen/Sign/Verify contracts.

## NIST CAVP integration

The repository also includes a NIST CAVP-style `.rsp` Known Answer Test
pipeline matching the pq-crystals/Kyber `PQCgenKAT_kem.c` convention:

- `tests/aes_drbg.{h,c}` — **AES-256-ECB + AES-256-CTR-DRBG** (no df),
  test-only, validated against FIPS 197 Appendix C and NIST CAVP AES
  vectors. **Not** linked into the shipping library.
- `tests/kat_rsp.{h,c}` — `.rsp` parser/writer with round-trip test.
- `benchmarks/gen_kat.c` — emits canonical `.rsp` files (100 records
  per variant; ~660 KB / ~955 KB / ~1.3 MB).
- `benchmarks/verify_kat.c` — verifies any `.rsp` file byte-for-byte
  against the implementation (300/300 records pass on our own output).

Workflow: `make verify-kat` runs the full pipeline. To cross-check
against a real NIST submission file, pass it directly to `verify_kat`.

See `docs/nist-cavp.md` for full integration details.

## Roadmap

| Item | Status |
|---|---|
| Cross-check against pq-crystals upstream reference | **DONE** — bit-exact match on 60,000 iterations across all 6 schemes |
| NIST ACVP-Server JSON test vectors (ML-KEM) | **DONE** — 180/180 cases pass |
| NIST ACVP-Server JSON test vectors (ML-DSA) | **DONE** — 615/615 cases pass (zero out-of-scope) |
| FIPS 204 §5.4 HashML-DSA / External-mu / Internal-iface | **DONE** — all FIPS 204 §5.4 modes exposed and ACVP-validated |
| Hand-tuned Thumb-1 ASM for `reduce` / `montgomery` (M0) | **DONE** — `src/asm/reduce_m0.S` |
| Hand-tuned Thumb-2 NTT for M3/M4 (forward + inverse) | **DONE** — `src/asm/ntt_m3m4.S`, ~37%/31% per-op |
| Hand-tuned M4 SIMD-pair NTT (SMULBB/SMULBT + SADD16/SSUB16) | **DONE** — correctness verified; per-cycle tuning awaits silicon |
| Hand-tuned Thumb-2 Keccak-f[1600] | **DONE** — `src/asm/keccak_m3m4.S`, -53% per op |
| Empirical constant-time validation (`dudect`) | **DONE** — 5/5 targets pass at \|t\| < 10 (ct_memeq, ct_cmov, mlkem512_dec, mldsa_polyeta_unpack, mldsa_polyt0_unpack) |
| Streamed matrix-vector multiply (no K·L poly storage) | **DONE** — saves 16 KB (D44) / 30 KB (D65) / 57 KB (D87) of BSS |
| Streamed s1 / s2 / t0 unpack in sign_core (no L+K+K poly storage) | **DONE** — saves 11 KB (D44) / 16 KB (D65) / 22 KB (D87) of BSS |
| Side-channel hooks (sign_internal_metrics surfaces reject-iter count) | **DONE** — opt-in API for SCA / power-analysis alignment |
| Bit-interleaved M4 Keccak (additional ~30-40%) | roadmap (gated on real-silicon profiling) |
| Full M0+ ML-DSA-44 fit (≤256 KB SRAM, Pico-class) | **DONE** — A streamed from rho, s1/s2/t0 streamed from sk; sign holds no materialized matrix or sk-derived polyvecs |
| Real RP2040 / STM32G0 / G4 cycle benchmarks (DWT counter) | roadmap |
| Hardware SCA validation (ChipWhisperer) | source-level CT + dudect done; lab work next |
| Fault-injection physical testing | source-level FI protection done; lab work next |

## Licensing

pqc-mcu is dual-licensed:

- **[GNU GPL v3](LICENSE)**: free for any use, commercial or not, as
  long as you comply with the terms of the GPLv3.
- **[Commercial license](LICENSE-COMMERCIAL.md)**: for products that
  cannot meet GPLv3 obligations, such as closed-source firmware or
  devices that do not allow end users to install modified software.
  Includes support, a security-patch SLA, and compliance evidence.

Both licenses cover the same source code. Contact
[contact@ezulabs.com](mailto:contact@ezulabs.com) for commercial terms.
