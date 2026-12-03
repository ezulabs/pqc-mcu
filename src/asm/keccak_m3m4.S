// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial
// Copyright (c) 2026 EzuLabs

/*
 * Hand-tuned Keccak-f[1600] for Cortex-M3 and Cortex-M4 (Thumb-2).
 *
 * Activated when PQCMCU_USE_ASM_KECCAK is defined (Makefile auto-sets this
 * for `make qemu-m3 ASM=1` and `make qemu-m4 ASM=1`).  The C body of
 * pqcmcu_keccak_f1600 in src/common/fips202.c is #ifndef'd out under the
 * same flag.  Same pattern as PQCMCU_USE_ASM_NTT for poly.c.
 *
 * Why this matters: SHA-3 dominates 40-80% of ML-KEM cycles (SHAKE128 in
 * particular for matrix expansion).  Replacing keccak_f1600 with a tight
 * asm version drops a large fraction of total runtime for every KEM op.
 *
 * Design (scalar, no bit-interleaving):
 *   - State stored as 25 little-endian 64-bit lanes in memory; each lane
 *     accessed as two consecutive 32-bit halves via LDRD/STRD.
 *   - Round body is one loop iteration (24 iters total); the only thing
 *     that changes between rounds is the round constant fetched from
 *     pqcmcu_keccak_rc[] in Iota.
 *   - Theta:    column parity bc[0..4] kept on stack, then t = bc[x-1]
 *               ^ ROL64(bc[x+1], 1) is streamed into the 5 lanes of each
 *               column.
 *   - Rho+Pi:   24-step swap chain fully unrolled.  Carry t alternates
 *               between (r2, r3) and (r4, r5) every step to avoid the
 *               two-mov-per-step pattern of a single-pair carry.
 *   - Chi:      LDM loads all 5 lanes of a row in one instruction, then
 *               5 × (BIC + EOR + STRD) per row.  BIC encodes the
 *               (~x & y) of the chi step in one instruction.
 *   - Iota:     s[0] ^= pqcmcu_keccak_rc[round].
 *
 * Bit-interleaving (faster but more complex — round rotates become 32-bit
 * single-shifts) is on the roadmap if real-silicon profiling shows the
 * scalar path leaving cycles on the table.  pqm4's armv7m-fast Keccak is
 * the reference for that next stage.
 *
 * Register convention (across the entire function):
 *   r0   state pointer  (preserved through entire function)
 *   r1   inner scratch / loaded lane half / chi temp
 *   r2-r10  general scratch (chi loads all 5 lanes here via LDM)
 *   r11, r12  chi temp / general scratch
 *   lr   round counter (spilled to [sp, #40] across Chi where all 13
 *        non-r0 regs are needed simultaneously)
 *
 * Stack frame: 48 bytes total
 *   [sp, #0..#40)   bc[5] for Theta column parities (5 × int64)
 *   [sp, #40]       saved round counter during Chi
 *   [sp, #44]       pad (keep 8-byte alignment)
 */

    .syntax unified
#if defined(__ARM_FEATURE_DSP)
    .cpu    cortex-m4
#else
    .cpu    cortex-m3
#endif
    .thumb

    .extern pqcmcu_keccak_rc


/* ----------------------------------------------------------------------
 * ROL64 macro — rotate left a 64-bit value (src_lo, src_hi) by a
 * compile-time constant k, result in (dst_lo, dst_hi).  All four
 * registers must be distinct.
 *
 *   k == 32       : swap halves (2 movs)
 *   1..31         : 4 insns (lsl + orr-with-lsr × 2)
 *   33..63        : 4 insns, treat as ROL by (k-32) of (hi, lo)
 *
 * k=0 doesn't occur in Keccak so the macro asserts on it.
 * --------------------------------------------------------------------- */
.macro ROL64 dst_lo, dst_hi, src_lo, src_hi, k
.if (\k) == 0
    .error "ROL64 by 0 not supported"
.elseif (\k) == 32
    mov     \dst_lo, \src_hi
    mov     \dst_hi, \src_lo
.elseif (\k) < 32
    lsl     \dst_lo, \src_lo, #(\k)
    orr     \dst_lo, \dst_lo, \src_hi, lsr #(32 - (\k))
    lsl     \dst_hi, \src_hi, #(\k)
    orr     \dst_hi, \dst_hi, \src_lo, lsr #(32 - (\k))
.else
    .set    k_minus_32, (\k) - 32
    lsl     \dst_lo, \src_hi, #k_minus_32
    orr     \dst_lo, \dst_lo, \src_lo, lsr #(64 - (\k))
    lsl     \dst_hi, \src_lo, #k_minus_32
    orr     \dst_hi, \dst_hi, \src_hi, lsr #(64 - (\k))
.endif
.endm

/* ----------------------------------------------------------------------
 * Theta column-parity macro: bc[x] = s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15]
 *                                  ^ s[x+20], stored to [sp, #bc_off].
 * Uses r2, r3 as the accumulator and r4, r5 as scratch for each lane.
 * --------------------------------------------------------------------- */
.macro THETA_BC bc_off, s_off_0, s_off_1, s_off_2, s_off_3, s_off_4
    ldrd    r2, r3, [r0, #(\s_off_0)]
    ldrd    r4, r5, [r0, #(\s_off_1)]
    eors    r2, r4
    eors    r3, r5
    ldrd    r4, r5, [r0, #(\s_off_2)]
    eors    r2, r4
    eors    r3, r5
    ldrd    r4, r5, [r0, #(\s_off_3)]
    eors    r2, r4
    eors    r3, r5
    ldrd    r4, r5, [r0, #(\s_off_4)]
    eors    r2, r4
    eors    r3, r5
    strd    r2, r3, [sp, #(\bc_off)]
.endm

/* ----------------------------------------------------------------------
 * Theta column-apply macro: for column x, compute t = bc[x_minus] ^
 * ROL64(bc[x_plus], 1), then XOR t into s[x], s[x+5], s[x+10], s[x+15],
 * s[x+20].  bc indices are byte-offsets into the on-stack bc[] array
 * (so 0, 8, 16, 24, 32 for bc[0..4]).
 * --------------------------------------------------------------------- */
.macro THETA_APPLY bc_plus, bc_minus, s_off_0, s_off_1, s_off_2, s_off_3, s_off_4
    /* Load bc[x+1], rotate left by 1 into r4, r5 */
    ldrd    r2, r3, [sp, #(\bc_plus)]
    ROL64   r4, r5, r2, r3, 1
    /* Load bc[x-1], XOR with the rotated value → t in (r4, r5) */
    ldrd    r2, r3, [sp, #(\bc_minus)]
    eors    r4, r2
    eors    r5, r3
    /* XOR t into 5 lanes */
    ldrd    r2, r3, [r0, #(\s_off_0)]
    eors    r2, r4
    eors    r3, r5
    strd    r2, r3, [r0, #(\s_off_0)]
    ldrd    r2, r3, [r0, #(\s_off_1)]
    eors    r2, r4
    eors    r3, r5
    strd    r2, r3, [r0, #(\s_off_1)]
    ldrd    r2, r3, [r0, #(\s_off_2)]
    eors    r2, r4
    eors    r3, r5
    strd    r2, r3, [r0, #(\s_off_2)]
    ldrd    r2, r3, [r0, #(\s_off_3)]
    eors    r2, r4
    eors    r3, r5
    strd    r2, r3, [r0, #(\s_off_3)]
    ldrd    r2, r3, [r0, #(\s_off_4)]
    eors    r2, r4
    eors    r3, r5
    strd    r2, r3, [r0, #(\s_off_4)]
.endm

/* ----------------------------------------------------------------------
 * Rho+Pi step macros.  The 24-step swap chain alternates which register
 * pair holds the current carry: even steps (A) take carry from (r2, r3)
 * and write the new carry to (r4, r5); odd steps (B) swap roles.  This
 * lets every step avoid the mov-pair that a single-carry-register design
 * would need.
 *
 * `idx_off` is byte-offset of the target state lane (idx * 8).
 * `k` is the rotation amount in 1..63 (never 0, never 32 in this chain).
 * --------------------------------------------------------------------- */
.macro RHO_PI_A idx_off, k
    ldrd    r4, r5, [r0, #(\idx_off)]       /* new carry = old s[idx] */
    ROL64   r6, r7, r2, r3, \k              /* rotated old carry */
    strd    r6, r7, [r0, #(\idx_off)]
.endm

.macro RHO_PI_B idx_off, k
    ldrd    r2, r3, [r0, #(\idx_off)]
    ROL64   r6, r7, r4, r5, \k
    strd    r6, r7, [r0, #(\idx_off)]
.endm

/* ----------------------------------------------------------------------
 * Chi macro: process one row of 5 lanes.  LDM loads all 5 lanes (10
 * halves) in a single instruction into r1..r10, then per lane do
 *   new = lane ^ ((~next_lane) & next_next_lane)
 * with BIC encoding the AND-NOT in one instruction.
 *
 * Register map for the loaded row:
 *   r1, r2   = l0.lo, l0.hi
 *   r3, r4   = l1.lo, l1.hi
 *   r5, r6   = l2.lo, l2.hi
 *   r7, r8   = l3.lo, l3.hi
 *   r9, r10  = l4.lo, l4.hi
 *
 * r11, r12 are the new-lane temp pair (held in 2 regs so we can STRD).
 * --------------------------------------------------------------------- */
.macro CHI_ROW row_off
    add     r11, r0, #(\row_off)
    ldm     r11, {r1-r10}

    /* new_l0 = l0 ^ (~l1 & l2) */
    bic     r11, r5, r3
    eors    r11, r1
    bic     r12, r6, r4
    eors    r12, r2
    strd    r11, r12, [r0, #(\row_off + 0)]

    /* new_l1 = l1 ^ (~l2 & l3) */
    bic     r11, r7, r5
    eors    r11, r3
    bic     r12, r8, r6
    eors    r12, r4
    strd    r11, r12, [r0, #(\row_off + 8)]

    /* new_l2 = l2 ^ (~l3 & l4) */
    bic     r11, r9, r7
    eors    r11, r5
    bic     r12, r10, r8
    eors    r12, r6
    strd    r11, r12, [r0, #(\row_off + 16)]

    /* new_l3 = l3 ^ (~l4 & l0) */
    bic     r11, r1, r9
    eors    r11, r7
    bic     r12, r2, r10
    eors    r12, r8
    strd    r11, r12, [r0, #(\row_off + 24)]

    /* new_l4 = l4 ^ (~l0 & l1) */
    bic     r11, r3, r1
    eors    r11, r9
    bic     r12, r4, r2
    eors    r12, r10
    strd    r11, r12, [r0, #(\row_off + 32)]
.endm


/* ======================================================================
 * void pqcmcu_keccak_f1600(uint64_t s[25]);
 * ====================================================================== */
    .section .text.pqcmcu_keccak_f1600,"ax",%progbits
    .global pqcmcu_keccak_f1600
    .type   pqcmcu_keccak_f1600, %function
    .thumb_func
pqcmcu_keccak_f1600:
    push    {r4-r11, lr}
    sub     sp, sp, #48                     @ bc[5] = 40 bytes, +4 round-ctr, +4 pad

    mov     lr, #0                          @ round counter

round_loop:
    /* =====================================================================
     * Theta
     * ===================================================================== */
    /* Column parities bc[0..4] on stack at [sp, #0..#40).
     *   bc[x] = s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20]
     * Lane offsets in bytes from r0: s[i] at i*8.
     */
    THETA_BC  0,  0,  40,  80, 120, 160      @ bc[0] = s[0]^s[5]^s[10]^s[15]^s[20]
    THETA_BC  8,  8,  48,  88, 128, 168      @ bc[1] = s[1]^s[6]^s[11]^s[16]^s[21]
    THETA_BC 16, 16,  56,  96, 136, 176      @ bc[2] = s[2]^s[7]^s[12]^s[17]^s[22]
    THETA_BC 24, 24,  64, 104, 144, 184      @ bc[3] = s[3]^s[8]^s[13]^s[18]^s[23]
    THETA_BC 32, 32,  72, 112, 152, 192      @ bc[4] = s[4]^s[9]^s[14]^s[19]^s[24]

    /* For each column x: t = bc[(x+4)%5] ^ ROL64(bc[(x+1)%5], 1),
     * then s[y*5 + x] ^= t for y in 0..4. */
    THETA_APPLY  8, 32,   0,  40,  80, 120, 160   @ x=0: bc[4] ^ ROL(bc[1], 1)
    THETA_APPLY 16,  0,   8,  48,  88, 128, 168   @ x=1: bc[0] ^ ROL(bc[2], 1)
    THETA_APPLY 24,  8,  16,  56,  96, 136, 176   @ x=2: bc[1] ^ ROL(bc[3], 1)
    THETA_APPLY 32, 16,  24,  64, 104, 144, 184   @ x=3: bc[2] ^ ROL(bc[4], 1)
    THETA_APPLY  0, 24,  32,  72, 112, 152, 192   @ x=4: bc[3] ^ ROL(bc[0], 1)

    /* =====================================================================
     * Rho + Pi (24-step swap chain, fully unrolled)
     *
     * Chain (indices):   1 → 10 →  7 → 11 → 17 → 18 →  3 →  5 → 16 →  8 →
     *                   21 → 24 →  4 → 15 → 23 → 19 → 13 → 12 →  2 → 20 →
     *                   14 → 22 →  9 →  6 →  1
     * Rotations r[i] = ((i+1)(i+2)/2) % 64.
     * ===================================================================== */
    /* Initial carry = s[1] */
    ldrd    r2, r3, [r0, #8]

    /* Steps 0..23, alternating A (carry in r2,r3 → r4,r5)
     *               and       B (carry in r4,r5 → r2,r3) */
    RHO_PI_A  80,  1      @  i= 0: idx=10, r= 1
    RHO_PI_B  56,  3      @  i= 1: idx= 7, r= 3
    RHO_PI_A  88,  6      @  i= 2: idx=11, r= 6
    RHO_PI_B 136, 10      @  i= 3: idx=17, r=10
    RHO_PI_A 144, 15      @  i= 4: idx=18, r=15
    RHO_PI_B  24, 21      @  i= 5: idx= 3, r=21
    RHO_PI_A  40, 28      @  i= 6: idx= 5, r=28
    RHO_PI_B 128, 36      @  i= 7: idx=16, r=36
    RHO_PI_A  64, 45      @  i= 8: idx= 8, r=45
    RHO_PI_B 168, 55      @  i= 9: idx=21, r=55
    RHO_PI_A 192,  2      @  i=10: idx=24, r= 2   (66 mod 64)
    RHO_PI_B  32, 14      @  i=11: idx= 4, r=14   (78 mod 64)
    RHO_PI_A 120, 27      @  i=12: idx=15, r=27   (91 mod 64)
    RHO_PI_B 184, 41      @  i=13: idx=23, r=41   (105 mod 64)
    RHO_PI_A 152, 56      @  i=14: idx=19, r=56   (120 mod 64)
    RHO_PI_B 104,  8      @  i=15: idx=13, r= 8   (136 mod 64)
    RHO_PI_A  96, 25      @  i=16: idx=12, r=25   (153 mod 64)
    RHO_PI_B  16, 43      @  i=17: idx= 2, r=43   (171 mod 64)
    RHO_PI_A 160, 62      @  i=18: idx=20, r=62   (190 mod 64)
    RHO_PI_B 112, 18      @  i=19: idx=14, r=18   (210 mod 64)
    RHO_PI_A 176, 39      @  i=20: idx=22, r=39   (231 mod 64)
    RHO_PI_B  72, 61      @  i=21: idx= 9, r=61   (253 mod 64)
    RHO_PI_A  48, 20      @  i=22: idx= 6, r=20   (276 mod 64)
    RHO_PI_B   8, 44      @  i=23: idx= 1, r=44   (300 mod 64)

    /* =====================================================================
     * Chi (5 rows, all 13 working registers used; spill round counter)
     * ===================================================================== */
    str     lr, [sp, #40]                   @ spill round counter

    CHI_ROW   0       @ row 0: s[0..4]
    CHI_ROW  40       @ row 1: s[5..9]
    CHI_ROW  80       @ row 2: s[10..14]
    CHI_ROW 120       @ row 3: s[15..19]
    CHI_ROW 160       @ row 4: s[20..24]

    ldr     lr, [sp, #40]                   @ reload round counter

    /* =====================================================================
     * Iota: s[0] ^= pqcmcu_keccak_rc[round]
     * ===================================================================== */
    ldr     r12, =pqcmcu_keccak_rc
    add     r12, r12, lr, lsl #3            @ &RC[round]
    ldrd    r2, r3, [r12]
    ldrd    r4, r5, [r0]                    @ s[0] (lo, hi)
    eors    r4, r2
    eors    r5, r3
    strd    r4, r5, [r0]

    /* Loop control */
    add     lr, lr, #1
    cmp     lr, #24
    bne     round_loop

    add     sp, sp, #48
    pop     {r4-r11, pc}
    .size   pqcmcu_keccak_f1600, .-pqcmcu_keccak_f1600
