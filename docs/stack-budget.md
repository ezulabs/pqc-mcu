# pqc-mcu — Stack Budget per Public Function

Measured with `arm-none-eabi-gcc 15.2 -Os -mcpu=cortex-m0plus -fstack-usage`.
Frame sizes include local variables and saved registers but **not** callee
frames. Peak stack = caller's frame + maximum depth of called subtree.

These numbers should be used to size your task / thread stack on the target.

## Public function frames (own frame only)

| Function | Own frame (bytes) |
|---|---|
| `pqcmcu_mlkem512_keypair`  |    16 |
| `pqcmcu_mlkem512_enc`      |   152 |
| `pqcmcu_mlkem512_dec`      | 1,784 |
| `pqcmcu_mlkem768_keypair`  |    16 |
| `pqcmcu_mlkem768_enc`      |   152 |
| `pqcmcu_mlkem768_dec`      | 4,216 |
| `pqcmcu_mlkem1024_keypair` |    16 |
| `pqcmcu_mlkem1024_enc`     |   152 |
| `pqcmcu_mlkem1024_dec`     | 5,232 |

## Peak stack including callees

The peak occurs inside the K-PKE encryption (called once in `enc`, twice
in `dec` — once for re-encryption verification).

| Public entry point | Peak stack (bytes) | Notes |
|---|---|---|
| `pqcmcu_mlkem512_keypair`  |  5,416 | dominated by indcpa_keypair (5,400) |
| `pqcmcu_mlkem512_enc`      |  8,184 | dominated by indcpa_enc (8,032) |
| `pqcmcu_mlkem512_dec`      |  9,816 | dec frame (1,784) + indcpa_enc (8,032) for re-enc |
| `pqcmcu_mlkem768_keypair`  |  7,424 | indcpa_keypair (7,408) |
| `pqcmcu_mlkem768_enc`      | 11,080 | indcpa_enc (10,928) |
| `pqcmcu_mlkem768_dec`      | 15,144 | dec (4,216) + indcpa_enc (10,928) |
| `pqcmcu_mlkem1024_keypair` |  9,456 | indcpa_keypair (9,440) with row-by-row matrix gen |
| `pqcmcu_mlkem1024_enc`     | 12,624 | indcpa_enc (12,472) |
| `pqcmcu_mlkem1024_dec`     | 17,704 | dec (5,232) + indcpa_enc (12,472) |

Plus typical 64-byte buffer for compiler register-spill and function-call
saves; round up by ~10%.

## Recommended target parts

| Variant | Recommended SRAM | Typical M0+ parts |
|---|---|---|
| ML-KEM-512  | ≥ 12 KB | STM32G030 (8 KB), STM32G031 (8 KB) — **tight**, prefer ≥ 16 KB parts |
| ML-KEM-512  | ≥ 16 KB | STM32L010 / nRF52810 (16 KB), STM32G070 (32 KB), RP2040 (264 KB) |
| ML-KEM-768  | ≥ 20 KB | STM32G071 (36 KB), RP2040, STM32L433 (64 KB) |
| ML-KEM-1024 | ≥ 24 KB | STM32G071+ (36 KB), RP2040 (264 KB) |

The smallest M0 parts (Cortex-M0 with 4-8 KB SRAM) can **only** run
ML-KEM-512, and even there the stack is the gating factor — not flash.

## Heap usage

**Zero.** The library never calls malloc. All allocations are on-stack
with statically known sizes.

## Tested on

- macOS host (Apple M-series, 64-bit) — host tests
- arm-none-eabi-gcc 15.2 with `-mcpu=cortex-m0plus -mthumb -mfloat-abi=soft -Os`
- Hardware-in-the-loop validation pending; QEMU validation in progress.
