// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial
// Copyright (c) 2026 EzuLabs

/*
 * Hand-tuned forward and inverse NTT for Cortex-M3 and Cortex-M4 (Thumb-2).
 *
 * Activated when PQCMCU_USE_ASM_NTT is defined (Makefile auto-sets this
 * for `make qemu-m3 ASM=1` and `make qemu-m4 ASM=1`).  The C bodies of
 * pqcmcu_poly_ntt and pqcmcu_poly_invntt_tomont in src/mlkem512/poly.c are
 * #ifndef'd out under PQCMCU_USE_ASM_NTT.
 *
 * Two CPU paths in one file, selected at preprocess time via
 * __ARM_FEATURE_DSP (auto-defined by GCC when -mcpu=cortex-m4 or higher):
 *
 *   M3 path  : Thumb-2 scalar.  One coefficient per inner-loop iteration.
 *              Montgomery reduce = MUL + SXTH + MLS; Barrett uses MLS.
 *
 *   M4 path  : Thumb-2 + DSP SIMD-pair butterfly.  Two coefficients per
 *              inner-loop iteration via packed 32-bit LDR/STR plus
 *              SMULBB/SMULBT (parallel 16x16 multiplies) and
 *              SADD16/SSUB16 (parallel halfword add/sub).  SMLABB folds
 *              SXTH into the Montgomery reduce tail (saves 1 cycle per
 *              fqmul).  PKHTB packs two reduced halves into one register.
 *              ~1.65x fewer instructions per butterfly vs. the scalar
 *              path on forward NTT; ~1.4x on inverse (Barrett packing
 *              has more setup).  Per-cycle tuning awaits real silicon —
 *              QEMU instruction counts are not cycle-accurate.
 *
 * Register convention (shared across both paths):
 *   r0   poly pointer  (preserved through entire function)
 *   r1   inner-loop end_byte
 *   r2   current zeta (sign-extended int16 in low 16 bits)
 *   r3   M3: Q = +3329  /  M4: -Q = -3329 (low 16) — loop-invariant
 *   r4   QINV = 62209                                — loop-invariant
 *   r5   pointer into pqcmcu_zetas[] (clobbered during M4 inner loop;
 *        the M4 path restores from saved start_byte at middle-loop
 *        bottom — see the per-function comments)
 *   r6   scratch / loaded coefficient pair (M4) or single (M3)
 *   r7   scratch / loaded coefficient pair (M4) or single (M3)
 *   r8   scratch / butterfly result (M4) or new p[j] (M3)
 *   r9   scratch / butterfly result (M4) or new p[j+len] (M3)
 *   r10  j_byte (inner loop)
 *   r11  len_byte (outer loop)
 *   r12  &p[j]
 *   lr   start_byte (middle loop)
 *
 * Important: SMLABB(Rd, Rn, Rm, Ra) = (int16)Rn.lo · (int16)Rm.lo + Ra.
 * With r3 = -Q on M4, the invocation `smlabb Rd, Ru, r3, Rtmp32` yields
 *   Rd = (int16)u · (-Q) + tmp32 = tmp32 - u·Q
 * which is the Montgomery reduce final step with the SXTH of u absorbed.
 *
 * PKHTB(Rd, Rn, Rm, ASR #16) yields:
 *   Rd[31:16] = Rn[31:16]
 *   Rd[15:0]  = (signed Rm >> 16)[15:0]
 * After Montgomery reduce, r_tmp = (t << 16) | 0, so reading the high
 * half with `Rm ASR #16` gives sign-extended t in low 16 — exactly what
 * we want to pack alongside Rn's high half (also a reduced t).
 */

    .syntax unified
#if defined(__ARM_FEATURE_DSP)
    .cpu    cortex-m4
#else
    .cpu    cortex-m3
#endif
    .thumb

    .extern pqcmcu_zetas
    .extern pqcmcu_poly_reduce


/* ====================================================================== */
/* M3 scalar implementation                                               */
/* ====================================================================== */

#if !defined(__ARM_FEATURE_DSP)

/* ----------------------------------------------------------------------
 * fqmul-tail macro (M3): r_tmp holds tmp32 = zeta · x (low 32).  After
 * macro, r_tmp holds t = (tmp32 - u·Q) >> 16 with u = (int16)(tmp32·QINV).
 * 4 insns.  Clobbers r9.
 * --------------------------------------------------------------------- */
.macro FQMUL_TAIL r_tmp
    mul     r9, \r_tmp, r4         @ r9 = tmp32 · QINV (low 16 = u·R)
    sxth    r9, r9                 @ u = sign-extend low 16
    mls     \r_tmp, r3, r9, \r_tmp @ tmp32 - Q·u
    asrs    \r_tmp, \r_tmp, #16    @ t = signed >> 16
.endm

/* ----------------------------------------------------------------------
 * barrett-inline macro (M3): r_x holds the int16 to reduce.  After macro,
 * r_x holds barrett_reduce(r_x) sign-extended in low 16.  6 insns.
 * Clobbers r9.
 * --------------------------------------------------------------------- */
.macro BARRETT_INLINE r_x
    movw    r9, #20159             @ v = floor((2^26 + q/2) / q)
    mul     r9, r9, \r_x           @ v · x
    add     r9, r9, #(1 << 25)
    asrs    r9, r9, #26            @ barrett quotient q
    mls     \r_x, r3, r9, \r_x     @ x - Q·q
    sxth    \r_x, \r_x
.endm

    .section .text.pqcmcu_poly_ntt,"ax",%progbits
    .global pqcmcu_poly_ntt
    .type   pqcmcu_poly_ntt, %function
    .thumb_func
pqcmcu_poly_ntt:
    push    {r4-r11, lr}

    ldr     r5, =pqcmcu_zetas
    adds    r5, r5, #2             @ k starts at 1, so skip zetas[0]
    movw    r3, #3329              @ Q
    movw    r4, #62209             @ QINV

    movw    r11, #256              @ len_byte = 2·128 = 256

1:  /* outer: len ∈ {128, 64, ..., 2} */
    mov     lr, #0                 @ start_byte = 0
2:  /* middle: start ∈ {0, 2·len, ...} < 256 */
    ldrsh   r2, [r5], #2           @ zeta = *zetas_ptr++

    add     r1, lr, r11            @ end_byte = start_byte + len_byte
    mov     r10, lr                @ j_byte = start_byte
3:  /* inner: j ∈ [start, start+len) */
    ldrsh   r6, [r0, r10]          @ r6 = p[j]
    add     r12, r0, r10           @ &p[j]
    ldrsh   r7, [r12, r11]         @ r7 = p[j+len]

    mul     r8, r2, r7             @ tmp32 = zeta · x
    FQMUL_TAIL r8                  @ r8 = t = fqmul(zeta, p[j+len])

    add     r9, r6, r8             @ new p[j]      = p[j] + t
    sub     r6, r6, r8             @ new p[j+len]  = p[j] - t

    strh    r9, [r0, r10]
    strh    r6, [r12, r11]

    adds    r10, r10, #2
    cmp     r10, r1
    blt     3b

    add     lr, lr, r11, lsl #1    @ start_byte += 2·len_byte
    cmp     lr, #512
    blt     2b

    asrs    r11, r11, #1           @ len_byte >>= 1
    cmp     r11, #4                @ stop when len = 2 done
    bge     1b

    pop     {r4-r11, lr}
    b       pqcmcu_poly_reduce      @ tail-call final barrett pass
    .size   pqcmcu_poly_ntt, .-pqcmcu_poly_ntt


    .section .text.pqcmcu_poly_invntt_tomont,"ax",%progbits
    .global pqcmcu_poly_invntt_tomont
    .type   pqcmcu_poly_invntt_tomont, %function
    .thumb_func
pqcmcu_poly_invntt_tomont:
    push    {r4-r11, lr}

    ldr     r5, =pqcmcu_zetas
    add     r5, r5, #256           @ pre-decrement starts at &zetas[128]
    movw    r3, #3329              @ Q
    movw    r4, #62209             @ QINV

    movs    r11, #4                @ len_byte = 4 (len = 2)

1:  /* outer: len ∈ {2, 4, ..., 128} */
    mov     lr, #0                 @ start_byte = 0
2:  /* middle */
    ldrsh   r2, [r5, #-2]!         @ pre-decrement load: zeta = *--zetas_ptr

    add     r1, lr, r11            @ end_byte
    mov     r10, lr                @ j_byte = start_byte
3:  /* inner butterfly */
    ldrsh   r6, [r0, r10]          @ t = p[j]
    add     r12, r0, r10
    ldrsh   r7, [r12, r11]         @ p[j+len]

    /* new p[j] = barrett_reduce(t + p[j+len]) */
    add     r8, r6, r7             @ sum
    BARRETT_INLINE r8

    /* new p[j+len] = fqmul(zeta, p[j+len] - t) */
    sub     r7, r7, r6             @ diff
    mul     r6, r2, r7             @ tmp32 = zeta · diff
    FQMUL_TAIL r6

    strh    r8, [r0, r10]
    strh    r6, [r12, r11]

    adds    r10, r10, #2
    cmp     r10, r1
    blt     3b

    add     lr, lr, r11, lsl #1    @ start_byte += 2·len_byte
    cmp     lr, #512
    blt     2b

    lsls    r11, r11, #1           @ len_byte <<= 1
    cmp     r11, #256              @ stop when len = 128 done
    ble     1b

    /* Final scaling pass: p[j] = fqmul(p[j], f), f = 1441 = R²/128. */
    movw    r2, #1441
    mov     r10, #0
4:
    ldrsh   r6, [r0, r10]
    mul     r8, r2, r6
    FQMUL_TAIL r8
    strh    r8, [r0, r10]
    adds    r10, r10, #2
    cmp     r10, #512
    blt     4b

    pop     {r4-r11, pc}
    .size   pqcmcu_poly_invntt_tomont, .-pqcmcu_poly_invntt_tomont

#endif  /* !__ARM_FEATURE_DSP — end M3 scalar path */


/* ====================================================================== */
/* M4 SIMD-pair implementation                                            */
/* ====================================================================== */

#if defined(__ARM_FEATURE_DSP)

/* ----------------------------------------------------------------------
 * fqmul-pair macro (M4): r_xp holds two int16 in packed form (high/low).
 *   r_xp = (x1 << 16) | x0
 * After macro, r_out = (t1 << 16) | t0 where t_i = fqmul(zeta, x_i),
 * with zeta in r2 (low 16, sign-extended).  Clobbers r_a, r_b, r_xp.
 *
 * Steps:
 *   smulbb r_a, r2, r_xp       @ tmp_lo = (int16)zeta · (int16)x_lo
 *   smulbt r_b, r2, r_xp       @ tmp_hi = (int16)zeta · (int16)x_hi
 *   mul    r_xp, r_a, r4       @ tmp_lo · QINV   (u_lo·R in low 16)
 *   smlabb r_a, r_xp, r3, r_a  @ tmp_lo - u_lo·Q   (low 16 = 0, high = t_lo)
 *   mul    r_xp, r_b, r4       @ tmp_hi · QINV
 *   smlabb r_b, r_xp, r3, r_b  @ tmp_hi - u_hi·Q   (low 16 = 0, high = t_hi)
 *   pkhtb  r_out, r_b, r_a, asr #16
 *     r_out[31:16] = r_b[31:16] = t_hi
 *     r_out[15:0]  = (r_a ASR 16)[15:0] = sign-extended t_lo's low 16 = t_lo
 *
 * 7 insns per pair = 3.5 per fqmul vs. scalar M4's 4 per fqmul.
 * --------------------------------------------------------------------- */
.macro FQMUL_PAIR r_out, r_xp, r_a, r_b
    smulbb  \r_a, r2, \r_xp
    smulbt  \r_b, r2, \r_xp
    mul     \r_xp, \r_a, r4
    smlabb  \r_a, \r_xp, r3, \r_a
    mul     \r_xp, \r_b, r4
    smlabb  \r_b, \r_xp, r3, \r_b
    pkhtb   \r_out, \r_b, \r_a, asr #16
.endm

/* ----------------------------------------------------------------------
 * barrett-pair macro (M4): r_xp holds two int16 sums in packed form.
 * After macro, r_xp holds the packed barrett-reduced values.  r3 = -Q.
 *
 * Caller passes the scratch register r_tmp explicitly — the macro uses it
 * for both v=20159 and the SXTH/ASR-extracted halves of r_xp.  Aliasing
 * r_tmp with r_a or r_b would clobber v before the smulbt reads it; the
 * caller must keep all four argument registers distinct.
 *
 * v is loaded fresh on each call (1 inst); the alternative — keeping it
 * loop-invariant in a register — would force spilling another live reg.
 *
 * Clobbers r_tmp, r_a, r_b.  r_xp is overwritten with the result.
 * --------------------------------------------------------------------- */
.macro BARRETT_PAIR r_xp, r_a, r_b, r_tmp
    movw    \r_tmp, #20159         @ v
    smulbb  \r_a, \r_tmp, \r_xp    @ v · x_lo
    smulbt  \r_b, \r_tmp, \r_xp    @ v · x_hi
    add     \r_a, \r_a, #(1 << 25)
    add     \r_b, \r_b, #(1 << 25)
    asrs    \r_a, \r_a, #26        @ q_lo
    asrs    \r_b, \r_b, #26        @ q_hi
    sxth    \r_tmp, \r_xp          @ r_tmp = sign-extended x_lo
    mla     \r_a, r3, \r_a, \r_tmp @ x_lo + (-Q)·q_lo = x_lo - Q·q_lo
    asrs    \r_tmp, \r_xp, #16     @ r_tmp = sign-extended x_hi
    mla     \r_b, r3, \r_b, \r_tmp @ x_hi - Q·q_hi
    pkhbt   \r_xp, \r_a, \r_b, lsl #16
.endm

/* ======================================================================
 * void pqcmcu_poly_ntt(pqcmcu_poly *r);
 *
 * SIMD-pair forward NTT.  Each inner iteration processes 2 coefficients
 * (one packed LDR/STR pair per side of the butterfly).  r5 is clobbered
 * inside BARRETT_PAIR/FQMUL_PAIR macros and restored at the middle-loop
 * bottom by re-deriving from the saved zetas table position (we keep r5
 * stable for forward NTT by *not* invoking BARRETT_PAIR — only the inverse
 * NTT and final scale need r5-as-scratch, with explicit save/restore).
 *
 * For forward NTT, FQMUL_PAIR is the only macro called and it does not
 * clobber r5 (it uses its r_xp argument as the per-pair scratch).  So r5
 * remains the zetas pointer throughout.
 * ====================================================================== */
    .section .text.pqcmcu_poly_ntt,"ax",%progbits
    .global pqcmcu_poly_ntt
    .type   pqcmcu_poly_ntt, %function
    .thumb_func
pqcmcu_poly_ntt:
    push    {r4-r11, lr}

    ldr     r5, =pqcmcu_zetas
    adds    r5, r5, #2             @ skip zetas[0]
    movw    r3, #62207             @ -Q in low 16 (= -3329 as int16)
    movw    r4, #62209             @ QINV

    movw    r11, #256              @ len_byte = 256 (len = 128)

1:  /* outer */
    mov     lr, #0                 @ start_byte
2:  /* middle */
    ldrsh   r2, [r5], #2           @ zeta

    add     r1, lr, r11            @ end_byte
    mov     r10, lr                @ j_byte
3:  /* inner SIMD pair */
    ldr     r6, [r0, r10]          @ r6 = (p[j+1] << 16) | p[j]
    add     r12, r0, r10           @ &p[j]
    ldr     r7, [r12, r11]         @ r7 = (p[j+1+len] << 16) | p[j+len]

    /* t_packed = fqmul-pair(zeta, p[j+len..j+1+len]) into r7 */
    FQMUL_PAIR r7, r7, r8, r9      @ now r7 = (t_hi << 16) | t_lo

    sadd16  r8, r6, r7             @ new p[j..j+1]      = old + t   (packed)
    ssub16  r9, r6, r7             @ new p[j+len..]     = old - t   (packed)

    str     r8, [r0, r10]
    str     r9, [r12, r11]

    adds    r10, r10, #4           @ advance 2 coefficients
    cmp     r10, r1
    blt     3b

    add     lr, lr, r11, lsl #1    @ start_byte += 2·len_byte
    cmp     lr, #512
    blt     2b

    asrs    r11, r11, #1
    cmp     r11, #4
    bge     1b

    pop     {r4-r11, lr}
    b       pqcmcu_poly_reduce
    .size   pqcmcu_poly_ntt, .-pqcmcu_poly_ntt


/* ======================================================================
 * void pqcmcu_poly_invntt_tomont(pqcmcu_poly *r);
 *
 * SIMD-pair inverse NTT + final R²/128 scaling.  BARRETT_PAIR clobbers r5,
 * so we save/restore the zetas pointer around each inner loop via push/pop.
 * For len=2 (1 SIMD iter per middle) the save/restore is overhead, but the
 * SIMD'd butterfly still wins overall.
 * ====================================================================== */
    .section .text.pqcmcu_poly_invntt_tomont,"ax",%progbits
    .global pqcmcu_poly_invntt_tomont
    .type   pqcmcu_poly_invntt_tomont, %function
    .thumb_func
pqcmcu_poly_invntt_tomont:
    push    {r4-r11, lr}

    ldr     r5, =pqcmcu_zetas
    add     r5, r5, #256           @ pre-decrement starts at &zetas[128]
    movw    r3, #62207             @ -Q
    movw    r4, #62209             @ QINV

    movs    r11, #4                @ len_byte = 4 (len = 2)

1:  /* outer */
    mov     lr, #0                 @ start_byte
2:  /* middle */
    ldrsh   r2, [r5, #-2]!         @ zeta = *--zetas_ptr

    add     r1, lr, r11            @ end_byte
    mov     r10, lr                @ j_byte

    push    {r5}                   @ save zetas pointer; BARRETT_PAIR clobbers r5
3:  /* inner SIMD pair butterfly */
    ldr     r6, [r0, r10]          @ r6 = p[j..j+1] packed
    add     r12, r0, r10
    ldr     r7, [r12, r11]         @ r7 = p[j+len..j+1+len] packed

    sadd16  r8, r6, r7             @ sum   = p[j..] + p[j+len..]   (packed)
    ssub16  r9, r7, r6             @ diff  = p[j+len..] - p[j..]   (packed)

    /* new p[j..] = barrett_reduce(sum), packed.  r6/r7 freed by sadd16/ssub16
     * — use them as primary scratch; r5 is the macro's r_tmp (zetas pointer
     * was saved on stack so r5 is free to clobber inside this inner loop). */
    BARRETT_PAIR r8, r6, r7, r5

    /* new p[j+len..] = fqmul_pair(zeta, diff).  r5/r6 freed by BARRETT_PAIR. */
    FQMUL_PAIR r9, r9, r5, r6

    str     r8, [r0, r10]
    str     r9, [r12, r11]

    adds    r10, r10, #4
    cmp     r10, r1
    blt     3b

    pop     {r5}                   @ restore zetas pointer

    add     lr, lr, r11, lsl #1
    cmp     lr, #512
    blt     2b

    lsls    r11, r11, #1
    cmp     r11, #256
    ble     1b

    /* Final scaling pass: p[j] = fqmul(p[j], f) for j ∈ [0,256), f = 1441.
     * Packed: process two coefficients per LDR/STR.  r2 = f; r3 = -Q. */
    movw    r2, #1441
    mov     r10, #0
4:
    ldr     r6, [r0, r10]          @ p[j..j+1] packed
    FQMUL_PAIR r6, r6, r8, r9      @ in-place: r6 = (t_hi << 16) | t_lo
    str     r6, [r0, r10]
    adds    r10, r10, #4
    cmp     r10, #512
    blt     4b

    pop     {r4-r11, pc}
    .size   pqcmcu_poly_invntt_tomont, .-pqcmcu_poly_invntt_tomont

#endif  /* __ARM_FEATURE_DSP — end M4 SIMD path */
