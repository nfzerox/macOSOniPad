/*
 * arm64_emu_ext_cave.c — Secondary EL0 ARMv8.5+ instruction emulator cave
 *
 * macos_compat_cave.c is pinned to a 0x2FC0-byte slot in
 * com.apple.kernel.__TEXT_EXEC; this companion cave occupies a separate zero
 * run in the same segment and runs right before sleh_undef_emulate_trampoline
 * on EC=0x00 traps.
 *
 * Currently emulates:
 *   - FEAT_FRINTTS (ARMv8.5-A): FRINT32Z, FRINT32X, FRINT64Z, FRINT64X
 *     (scalar single/double and AdvSIMD 2S/4S/2D), emitted unconditionally by
 *     macOS arm64e JavaScriptCore JIT (DFG/FTL/B3) and absent on ARMv8.3-A.
 *   - FEAT_SHA512 (ARMv8.2-A): SHA512H, SHA512H2, SHA512SU0, SHA512SU1,
 *     emitted unconditionally by M1-baseline macOS arm64 crypto runtimes
 *     (Chrome BoringSSL, Node/Raycast native addons) and absent on ARMv8.3-A.
 *   - FEAT_LRCPC2 (ARMv8.4-A), aligned LDAPUR* and 32/64-bit STLUR only. They are
 *     single-copy atomic, but copyin()/copyout() go byte by byte below 16 bytes, and
 *     another core then sees half of a pointer. Everything else, MAP_JIT memory
 *     included, is left to macos_compat_cave.c.
 *
 * Compiled with -mgeneral-regs-only -Oz (no FP/SIMD register usage in EL1).
 */

#include <stdint.h>

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyin_atomic32(uint64_t uaddr, uint32_t *val);
extern int copyin_atomic64(uint64_t uaddr, uint64_t *val);
extern int copyout_atomic32(uint32_t val, uint64_t uaddr);
extern int copyout_atomic64(uint64_t val, uint64_t uaddr);
extern void ml_sign_thread_state(void *st, uint64_t pc, uint64_t cpsr,
                                 uint64_t lr, uint64_t x16, uint64_t x17);
extern int jit_patch_insn(uint64_t pc, uint32_t insn);
extern void sleh_undef_prev_trampoline(void);
extern void sleh_sync_clean_exit(void);

/* Round IEEE-754 binary32 (is_f64=0) or binary64 (is_f64=1) to integer per
 * ARMv8.5-A FPRoundIntN(op, N, rmode):
 *   - N is 32 (is_64=0) or 64 (is_64=1).
 *   - rm is 0=RN (ties to even), 1=RP (+inf), 2=RM (-inf), 3=RZ (toward 0).
 *   - NaN, +/-Inf, and any value whose rounded result is outside
 *     [-2^(N-1), 2^(N-1) - 1] return exact -2^(N-1).
 *   - Zero preserves sign.
 */
static uint64_t frintn_bits(uint64_t bits, int is_f64, int is_64, uint32_t rm) {
    uint32_t ebits = is_f64 ? 11u : 8u;
    uint32_t mbits = is_f64 ? 52u : 23u;
    int32_t  bias  = is_f64 ? 1023 : 127;
    int32_t  limit_exp = is_64 ? 63 : 31; /* N - 1 */

    uint64_t sign_shift = (uint64_t)(ebits + mbits);
    uint64_t sign = (bits >> sign_shift) & 1ULL;
    uint64_t emask = (1ULL << ebits) - 1ULL;
    uint64_t mmask = (1ULL << mbits) - 1ULL;
    uint32_t raw_exp = (uint32_t)((bits >> mbits) & emask);
    uint64_t frac = bits & mmask;

    /* Exact -2^(N-1) encoding in the same FP format. */
    uint64_t neg_min = (1ULL << sign_shift) | ((uint64_t)(uint32_t)(bias + limit_exp) << mbits);

    /* NaN or Inf -> -2^(N-1) */
    if (raw_exp == (uint32_t)emask) {
        return neg_min;
    }

    /* +0.0 / -0.0 -> preserve sign */
    if (raw_exp == 0u && frac == 0ULL) {
        return sign << sign_shift;
    }

    /* Subnormal: |x| < 2^(1-bias) < 0.5, nonzero */
    if (raw_exp == 0u) {
        int inc = (rm == 1u && !sign) || (rm == 2u && sign);
        if (!inc) return sign << sign_shift;
        return (sign << sign_shift) | ((uint64_t)(uint32_t)bias << mbits);
    }

    int32_t exp = (int32_t)raw_exp - bias;

    /* |x| >= 2^(N-1): either exact -2^(N-1) (returns neg_min) or overflow (returns neg_min). */
    if (exp >= limit_exp) {
        return neg_min;
    }

    /* Already an exact integer and strictly within (-2^(N-1), 2^(N-1)). */
    if (exp >= (int32_t)mbits) {
        return bits;
    }

    /* 0 < |x| < 1 */
    if (exp < 0) {
        int inc = 0;
        if (rm == 0u) {
            inc = (exp == -1 && frac != 0ULL); /* ties (0.5) go to even 0 */
        } else if (rm == 1u) {
            inc = !sign;
        } else if (rm == 2u) {
            inc = (int)sign;
        }
        if (!inc) return sign << sign_shift;
        return (sign << sign_shift) | ((uint64_t)(uint32_t)bias << mbits);
    }

    /* 0 <= exp < mbits */
    uint32_t shift = mbits - (uint32_t)exp;
    uint64_t sig = (1ULL << mbits) | frac;
    uint64_t int_part = sig >> shift;
    uint64_t rem = sig & ((1ULL << shift) - 1ULL);

    if (rem != 0ULL) {
        int inc = 0;
        if (rm == 0u) {
            uint64_t half = 1ULL << (shift - 1u);
            inc = (rem > half) || (rem == half && (int_part & 1ULL));
        } else if (rm == 1u) {
            inc = !sign;
        } else if (rm == 2u) {
            inc = (int)sign;
        }
        if (inc) int_part++;
    }

    /* Rounded to +/-2^(N-1) -> -2^(N-1) either way (exact neg or pos overflow). */
    if (int_part == (1ULL << (uint32_t)limit_exp)) {
        return neg_min;
    }

    uint64_t shifted = int_part << shift;
    if (shifted == (1ULL << (mbits + 1u))) {
        exp++;
        shifted = 0ULL;
    }
    return (sign << sign_shift) | ((uint64_t)(uint32_t)(exp + bias) << mbits) | (shifted & mmask);
}

static inline uint64_t ror64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static inline uint64_t sha512_big_s0(uint64_t x) {
    return ror64(x, 28u) ^ ror64(x, 34u) ^ ror64(x, 39u);
}

static inline uint64_t sha512_big_s1(uint64_t x) {
    return ror64(x, 14u) ^ ror64(x, 18u) ^ ror64(x, 41u);
}

static inline uint64_t sha512_small_s0(uint64_t x) {
    return ror64(x, 1u) ^ ror64(x, 8u) ^ (x >> 7u);
}

static inline uint64_t sha512_small_s1(uint64_t x) {
    return ror64(x, 19u) ^ ror64(x, 61u) ^ (x >> 6u);
}

/* STLUR / LDAPUR{B,H,,SB,SH,SW}: returns 1 if done */
static int emulate_lrcpc2_atomic(char *st, uint32_t w) {
    uint32_t size = w >> 30, opc = (w >> 22) & 3u;
    uint32_t bits = 8u << size, rn = (w >> 5) & 31u, rt = w & 31u;
    int64_t imm9 = (int64_t)((uint64_t)w << 43) >> 55;
    if ((size == 3u && opc >= 2u) || (size == 2u && opc == 3u)) return 0;
    uint64_t *x = (uint64_t *)(st + 0x08u);
    uint64_t addr = (rn == 31u ? *(uint64_t *)(st + 0x100u) : x[rn]) + (uint64_t)imm9;
    if ((addr & ((1u << size) - 1u)) != 0u) return 0;

    if (opc == 0u) {
        uint64_t v = rt == 31u ? 0ULL : x[rt];
        int rc = -1;
        __asm__ volatile("dmb ish\n" ::: "memory");
        if (size == 3u) rc = copyout_atomic64(v, addr);
        else if (size == 2u) rc = copyout_atomic32((uint32_t)v, addr);
        __asm__ volatile("dmb ish\n" ::: "memory");
        return rc == 0;
    }
    uint64_t v = 0;
    if (size == 3u) {
        if (copyin_atomic64(addr, &v) != 0) return 0;
    } else {
        uint32_t word = 0;
        if (copyin_atomic32(addr & ~3ULL, &word) != 0) return 0;
        v = (uint64_t)word >> ((addr & 3u) * 8u) << (64u - bits);
        v = opc == 1u ? v >> (64u - bits) : (uint64_t)((int64_t)v >> (64u - bits));
        if (opc == 3u) v = (uint32_t)v;
    }
    __asm__ volatile("dmb ish\n" ::: "memory");
    if (rt != 31u) x[rt] = v;
    return 1;
}

/* JavaScriptCore asks "is this double an integer?" for every Math.floor() & co. with
 *     fcvtzs/fcvtns Rt, Dn;  frint32z/frint64z Dd, Dn;  fcmp Dn, Dd;  b.ne
 * and an exception for each makes them ~100x slower. scvtf Dd, Rt gives the same answer to the
 * comparison, NaN, -0 and values out of range included, so the JIT code gets that instead.
 * The one exception is 2^63: 64-bit is only done where the Int52 range check follows, directly
 * or after a zero check. Returns 1 to run the instruction at pc again. */
static int frint_to_scvtf(uint64_t pc, uint32_t w) {
    uint32_t c[6];
    if ((w & 0x7FFFFC00u) == 0x1E620000u) return 1; /* another core has just replaced it */
    uint32_t is_64 = (w >> 16) & 1u, sf = is_64 << 31, n = w & 0x3E0u, d = w & 31u;
    if ((w & 0xFFFEFC00u) != 0x1E684000u || copyin(pc - 4u, c, sizeof(c)) != 0) return 0;
    uint32_t cvt = (c[0] & ~31u) ^ (sf | n), t = c[0] & 31u;
    if (cvt != 0x1E780000u && cvt != 0x1E600000u) return 0;
    if (t == 31u || c[1] != w || d == n >> 5) return 0;
    if (c[2] != (0x1E602000u | (d << 16) | n) && c[2] != (0x1E602000u | (n << 11) | (d << 5))) return 0;
    if ((c[3] & 0xFF00001Eu) != 0x54000000u) return 0; /* b.eq, b.ne */
    if (is_64) {
        if (!(c[3] & 1u)) return 0; /* the range check is looked for behind b.ne only */
        uint32_t next = c[4], cb = next & 0xFF00001Fu;
        if (cb == (0xB4000000u | t)) {
            next = c[5]; /* cbz Xt: goes on for values other than 0 */
        } else if (cb == (0xB5000000u | t)) { /* cbnz Xt: they jump */
            int64_t off = (int64_t)((uint64_t)next << 40) >> 45;
            if (copyin(pc + 12u + (uint64_t)(off * 4), &next, 4u) != 0) return 0;
        }
        if ((next & ~31u) != 0xB24D03E0u) return 0; /* mov Xm, #0x8000000000000 */
    }
    return jit_patch_insn(pc, 0x1E620000u | sf | (t << 5) | d);
}

int emulate_arm64_ext_el0(void *state_ptr) {
    char *st = (char *)state_ptr;
    if (*(const uint32_t *)st != 0x15u) return 0; /* ARM_SAVED_STATE64 */
    uint32_t cpsr = *(const uint32_t *)(st + 0x110u);
    if ((cpsr & 0x0Cu) != 0u) return 0;           /* EL0 only */

    uint64_t pc = *(const uint64_t *)(st + 0x108u);
    uint32_t w = 0;
    if (copyin(pc, &w, 4u) != 0) return 0;

    uint32_t rn = (w >> 5) & 31u;
    uint32_t rd = w & 31u;
    volatile uint64_t *dst = (volatile uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
    const volatile uint64_t *srcn = (const volatile uint64_t *)(st + 0x140u + (uint64_t)rn * 16u);

    /* 0. FEAT_LRCPC2 */
    if ((w & 0x3F200C00u) == 0x19000000u) {
        if (emulate_lrcpc2_atomic(st, w)) goto advance_pc;
        return 0;
    }

    if (frint_to_scvtf(pc, w)) return 1;

    /* 1. FEAT_SHA512: SHA512H, SHA512H2, SHA512SU0, SHA512SU1 */
    if ((w & 0xFFFFFC00u) == 0xCEC08000u) {
        /* SHA512SU0 Vd.2D, Vn.2D */
        uint64_t d0 = dst[0], d1 = dst[1];
        uint64_t n0 = srcn[0];
        dst[0] = d0 + sha512_small_s0(d1);
        dst[1] = d1 + sha512_small_s0(n0);
        goto advance_pc;
    }
    if ((w & 0xFFE0F000u) == 0xCE608000u) {
        uint32_t op = (w >> 10) & 3u;
        if (op <= 2u) {
            uint32_t rm = (w >> 16) & 31u;
            const volatile uint64_t *srcm = (const volatile uint64_t *)(st + 0x140u + (uint64_t)rm * 16u);
            uint64_t d0 = dst[0], d1 = dst[1];
            uint64_t n0 = srcn[0], n1 = srcn[1];
            uint64_t m0 = srcm[0], m1 = srcm[1];
            if (op == 0u) {
                /* SHA512H Qd, Qn, Vm.2D */
                uint64_t out1 = sha512_big_s1(m1) + ((m1 & n0) ^ (~m1 & n1)) + d1;
                uint64_t t = out1 + m0;
                uint64_t out0 = sha512_big_s1(t) + ((t & m1) ^ (~t & n0)) + d0;
                dst[0] = out0;
                dst[1] = out1;
            } else if (op == 1u) {
                /* SHA512H2 Qd, Qn, Vm.2D */
                uint64_t out1 = sha512_big_s0(m0) + ((m0 & n0) ^ (m0 & m1) ^ (n0 & m1)) + d1;
                uint64_t out0 = sha512_big_s0(out1) + ((out1 & m0) ^ (out1 & m1) ^ (m0 & m1)) + d0;
                dst[0] = out0;
                dst[1] = out1;
            } else {
                /* SHA512SU1 Vd.2D, Vn.2D, Vm.2D */
                dst[0] = d0 + m0 + sha512_small_s1(n0);
                dst[1] = d1 + m1 + sha512_small_s1(n1);
            }
            goto advance_pc;
        }
    }

    /* 2. FEAT_FRINTTS: FRINT32Z/X, FRINT64Z/X (scalar & AdvSIMD) */
    int is_scalar = ((w & 0xFFBE7C00u) == 0x1E284000u);
    int is_vec    = ((w & 0x9FBFEC00u) == 0x0E21E800u);
    if (!is_scalar && !is_vec) return 0;

    uint32_t fpcr = *(const volatile uint32_t *)(st + 0x344u);
    uint32_t fpcr_rm = (fpcr >> 22) & 3u;

    uint64_t s0 = srcn[0], s1 = srcn[1];
    uint64_t d0 = 0ULL, d1 = 0ULL;

    if (is_scalar) {
        int is_f64 = (int)((w >> 22) & 1u);
        int is_exact = (int)((w >> 15) & 1u);
        int is_64 = (int)((w >> 16) & 1u);
        uint32_t rm = is_exact ? fpcr_rm : 3u;
        uint64_t in = is_f64 ? s0 : (s0 & 0xFFFFFFFFULL);
        d0 = frintn_bits(in, is_f64, is_64, rm);
    } else {
        int q = (int)((w >> 30) & 1u);
        int is_exact = (int)((w >> 29) & 1u);
        int is_f64 = (int)((w >> 22) & 1u);
        int is_64 = (int)((w >> 12) & 1u);
        if (is_f64 && !q) return 0; /* 1D reserved */
        uint32_t rm = is_exact ? fpcr_rm : 3u;
        if (is_f64) {
            d0 = frintn_bits(s0, 1, is_64, rm);
            d1 = frintn_bits(s1, 1, is_64, rm);
        } else {
            uint64_t l0 = frintn_bits(s0 & 0xFFFFFFFFULL, 0, is_64, rm);
            uint64_t l1 = frintn_bits(s0 >> 32,           0, is_64, rm);
            d0 = l0 | (l1 << 32);
            if (q) {
                uint64_t l2 = frintn_bits(s1 & 0xFFFFFFFFULL, 0, is_64, rm);
                uint64_t l3 = frintn_bits(s1 >> 32,           0, is_64, rm);
                d1 = l2 | (l3 << 32);
            }
        }
    }

    dst[0] = d0;
    dst[1] = d1;

advance_pc:
    {
        uint64_t new_pc = pc + 4u;
        *(uint64_t *)(st + 0x108u) = new_pc;
        uint64_t lr  = *(const uint64_t *)(st + 0xF8u);
        uint64_t x16 = *(const uint64_t *)(st + 0x88u);
        uint64_t x17 = *(const uint64_t *)(st + 0x90u);
        ml_sign_thread_state(st, new_pc, (uint64_t)cpsr, lr, x16, x17);
    }
    return 1;
}

__attribute__((naked)) void arm64_emu_ext_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-32]!\n"
        "str  x0, [sp, #16]\n"
        "bl   emulate_arm64_ext_el0\n"
        "cbnz w0, 1f\n"
        "ldr  x0, [sp, #16]\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_undef_prev_trampoline\n"
        "1:\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_sync_clean_exit\n"
    );
}
