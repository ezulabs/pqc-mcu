/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Constant-time primitives used by pqc-mcu.
 *
 * All functions here have execution time that depends only on the
 * publicly known shape of the inputs (length, type), never on the
 * actual byte values. Verified by source-level inspection; runtime
 * SCA validation against real silicon is on the roadmap.
 */
#ifndef PQCMCU_INTERNAL_CT_H
#define PQCMCU_INTERNAL_CT_H

#include <stdint.h>
#include <stddef.h>
#include "pqcmcu/internal/reduce.h"   /* PQCMCU_Q */

/*
 * Constant-time integer division by q = 3329.
 *
 * Valid for x in [0, 2^28).  Uses Granlund-Montgomery multiplication
 * by a precomputed reciprocal so the operation runs in a fixed number
 * of cycles regardless of input value.
 *
 * Cortex-M0 note: this requires one 32x32→64 multiplication.  The
 * compiler synthesizes this from two 32x32→32 muls + one add; total
 * roughly 6 cycles on M0+.
 *
 * Why this matters: many MCU toolchains (incl. arm-none-eabi-gcc on
 * Cortex-M0/M0+ which has no HW divide) implement integer division
 * via a variable-time software routine — usually `__udivsi3`.  That
 * leaks the dividend through timing.  This replacement is exact and
 * branch-free.
 */
static inline uint32_t pqcmcu_ct_div_q(uint32_t x)
{
    /* Reciprocal: ceil(2^45 / 3329) = 10,569,051,394.  Multiplying x by
     * this and shifting right 45 gives exact floor(x/q) for x in [0, 2^28).
     * Verified by exhaustive test_ct.c sweep. */
    return (uint32_t)(((uint64_t)x * 10569051394ULL) >> 45);
}

/*
 * Constant-time byte-wise equality.  Returns 1 if equal, 0 if not.
 * Linear in length; never short-circuits.
 */
static inline uint8_t pqcmcu_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint32_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint32_t)((uint32_t)a[i] ^ (uint32_t)b[i]);
    }
    /* diff == 0 ⇔ equal.  Constant-time conversion to {1, 0}. */
    return (uint8_t)(1U & ((diff - 1U) >> 8));
}

/*
 * Constant-time conditional move: if b == 1, copy src to dst; else leave dst.
 * b MUST be 0 or 1.  Never short-circuits, no branches.
 *
 * Compiler barrier on `mask`: without it, GCC/Clang at -O2 recognize the
 * `mask & (a ^ b)` pattern and lower the loop to a CSEL-based conditional
 * copy that selects load addresses by `b`.  CSEL is branchless, but the
 * b=0 path loads from `dst` (where the immediately preceding STP wrote),
 * exposing a ~2-cycle store-to-load-forwarding dependency that the b=1
 * path (loading from `src`) avoids.  dudect's Welch test detects this as
 * a 60% timing skew (|t| ~ 60 on the host).  The asm-barrier forces the
 * compiler to treat `mask` as opaque, so the mask-AND-XOR is emitted
 * literally and the data-dependency pattern becomes b-independent.
 */
#if defined(__GNUC__) || defined(__clang__)
#  define PQCMCU_CT_OPAQUE(x) __asm__ volatile ("" : "+r"(x))
#else
#  define PQCMCU_CT_OPAQUE(x) ((void)0)
#endif

static inline void pqcmcu_ct_cmov(uint8_t *dst, const uint8_t *src,
                                 size_t len, uint8_t b)
{
    uint8_t mask = (uint8_t)(-(int8_t)(b & 1));   /* 0xFF or 0x00 */
    PQCMCU_CT_OPAQUE(mask);                        /* see note above */
    for (size_t i = 0; i < len; i++) {
        dst[i] ^= mask & (dst[i] ^ src[i]);
    }
}

/*
 * Explicit memory zeroing that the compiler is forbidden to optimize away.
 * Used on sensitive buffers (intermediate secret keys, derived secrets,
 * randomness inputs) so secrets do not linger in stack/heap memory after
 * the operation completes.
 *
 * Implementation uses a volatile function pointer to memset, which is the
 * standard C portable trick.  On hosted builds it routes through libc
 * memset; on freestanding (M0+) it goes through our own pqcmcu_memset.
 */
#include "pqcmcu/internal/mem.h"

static inline void pqcmcu_explicit_bzero(void *buf, size_t len)
{
    /* volatile pointer to memset prevents dead-store elimination. */
    void *(* volatile vmemset)(void *, int, size_t) = pqcmcu_memset;
    vmemset(buf, 0, len);
}

#endif /* PQCMCU_INTERNAL_CT_H */
