/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * Minimal portable byte-mem primitives — used in place of <string.h>
 * so the library does not depend on libc on bare-metal MCU targets.
 */
#ifndef PQCMCU_INTERNAL_MEM_H
#define PQCMCU_INTERNAL_MEM_H

#include <stdint.h>
#include <stddef.h>

static inline void *pqcmcu_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}

static inline void *pqcmcu_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
    return dst;
}

static inline void *pqcmcu_memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        while (n--) *d++ = *s++;
    } else {
        d += n; s += n;
        while (n--) *--d = *--s;
    }
    return dst;
}

/* Sources call pqcmcu_memcpy / pqcmcu_memset / pqcmcu_memmove explicitly so
 * the library remains independent of any libc string macros (notably the
 * macOS fortify-source set, which would otherwise collide). */

#endif /* PQCMCU_INTERNAL_MEM_H */
