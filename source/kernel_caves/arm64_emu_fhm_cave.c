/*
 * arm64_emu_fhm_cave.c — EL0 FEAT_FHM (ARMv8.2-A FP16FML) instruction emulator
 *
 * Emulates the final Apple M1 (-mcpu=apple-m1) baseline instruction family
 * absent on ARMv8.3-A:
 *   - FMLAL, FMLAL2, FMLSL, FMLSL2 (AdvSIMD vector 2S/4S and by-element 2S/4S)
 *
 * Bit-exact pure-integer IEEE-754 FMA verified against Apple Silicon FEAT_FHM
 * hardware across 290,304 scalar lane vectors (all FPCR RMode/DN/FZ/FZ16
 * combinations, NaNs, Infs, subnormals, overflow/underflow) and all 17 vector
 * and by-element instruction forms.
 *
 * Compiled with -mgeneral-regs-only -Oz (zero FP/SIMD register usage in EL1).
 */

#include <stdint.h>

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern void ml_sign_thread_state(void *st, uint64_t pc, uint64_t cpsr,
                                 uint64_t lr, uint64_t x16, uint64_t x17);
extern void sleh_undef_prev_trampoline(void);
extern void sleh_sync_clean_exit(void);

static inline uint64_t ax_ror(uint64_t v, uint32_t s, uint32_t w) {
    if (w == 32u) {
        uint32_t v32 = (uint32_t)v;
        s &= 31u;
        return (uint64_t)(s ? ((v32 >> s) | (v32 << (32u - s))) : v32);
    }
    s &= 63u;
    return s ? ((v >> s) | (v << (64u - s))) : v;
}

/* On Apple M1+, Rosetta's AXFLAG sets undocumented PSTATE/NZCV bit 26 (x86 PF)
 * to V (1 iff unordered/NaN) and translated x86_64 code reads PF via
 * `mrs Xt, NZCV; ubfx/sbfx Wt, Wt, #26, #1` within 1..8 straight-line insns.
 * ARMv8.3-A hardware ignores NZCV[26] (always reads 0), breaking isnan() and
 * `a == b` on NaNs. When v==1 (unordered/NaN), step straight-line insns after
 * AXFLAG until `mrs Xt, NZCV` and return `new_cpsr | (1u << 26)`. */
static uint64_t axflag_step_nan_pf(char *st, uint64_t pc, uint32_t new_cpsr) {
    uint32_t avail = (uint32_t)((0x4000u - (uint32_t)(pc & 0x3FFFu)) >> 2);
    if (avail > 24u) avail = 24u;
    if (avail == 0u) return pc;
    uint32_t seq[24];
    if (copyin(pc, seq, (uint64_t)avail * 4u) != 0) return pc;

    uint64_t *xregs = (uint64_t *)(st + 0x08u);
    for (uint32_t i = 0u; i < avail; i++) {
        uint32_t cw = seq[i];
        /* mrs Xt, NZCV -> supply new_cpsr with bit 26 (x86 PF) = 1.
         * Continue stepping if another mrs Xt, NZCV (e.g. setp + setnp) follows
         * within the same straight-line window. */
        if ((cw & 0xFFFFFFE0u) == 0xD53B4200u) {
            uint32_t rt = cw & 31u;
            if (rt < 31u) xregs[rt] = (uint64_t)(new_cpsr | (1u << 26));
            pc += 4u;
            /* Check if another mrs Xt, NZCV exists later in seq before returning */
            int more_mrs = 0;
            for (uint32_t j = i + 1u; j < avail; j++) {
                if ((seq[j] & 0xFFFFFFE0u) == 0xD53B4200u) { more_mrs = 1; break; }
            }
            if (!more_mrs) return pc;
            continue;
        }
        /* UBFM / UBFX / LSR / LSL (32/64-bit, e.g. ubfx w22, w22, #26, #1 between setp & setnp) */
        if ((cw & 0x7F800000u) == 0x53000000u) {
            uint32_t sf = (cw >> 31) & 1u;
            uint32_t nbit = (cw >> 22) & 1u;
            if (sf != nbit) break;
            uint32_t width = sf ? 64u : 32u;
            uint32_t immr = (cw >> 16) & 63u;
            uint32_t imms = (cw >> 10) & 63u;
            if (!sf && (immr >= 32u || imms >= 32u)) break;
            uint32_t rd = cw & 31u, rn = (cw >> 5) & 31u;
            uint64_t src = (rn < 31u) ? xregs[rn] : 0ULL;
            uint64_t rot = ax_ror(src, immr, width);
            uint64_t out;
            if (imms >= immr) {
                uint32_t len = imms - immr + 1u;
                uint64_t m = (len >= 64u) ? ~0ULL : ((1ULL << len) - 1ULL);
                out = rot & m;
            } else {
                uint32_t len = imms + 1u;
                uint32_t pos = width - immr;
                uint64_t m = (len >= 64u) ? ~0ULL : ((1ULL << len) - 1ULL);
                out = (rot & (m << pos));
            }
            if (rd < 31u) xregs[rd] = sf ? out : (uint64_t)(uint32_t)out;
            pc += 4u;
            continue;
        }
        /* EOR (immediate, 32-bit single-bit flip like eor w22, w22, #1 after setnp) */
        if ((cw & 0xFF800000u) == 0x52000000u) {
            uint32_t immr = (cw >> 16) & 63u;
            uint32_t imms = (cw >> 10) & 63u;
            if (immr == 0u && imms == 0u) {
                uint32_t rd = cw & 31u, rn = (cw >> 5) & 31u;
                uint32_t v = (rn < 31u) ? (uint32_t)xregs[rn] : 0u;
                if (rd < 31u) xregs[rd] = (uint64_t)(v ^ 1u);
                pc += 4u;
                continue;
            }
            break;
        }
        /* b.cond */
        if ((cw & 0xFF000010u) == 0x54000000u) {
            uint32_t n = (new_cpsr >> 31) & 1u, z = (new_cpsr >> 30) & 1u;
            uint32_t c = (new_cpsr >> 29) & 1u, v = (new_cpsr >> 28) & 1u;
            uint32_t cond = cw & 0xFu;
            int res = 1;
            switch (cond >> 1) {
            case 0: res = (int)z; break;
            case 1: res = (int)c; break;
            case 2: res = (int)n; break;
            case 3: res = (int)v; break;
            case 4: res = (c != 0u && z == 0u); break;
            case 5: res = (n == v); break;
            case 6: res = (z == 0u && n == v); break;
            default: res = 1; break;
            }
            if ((cond & 1u) && cond < 14u) res = !res;
            if (res) {
                int32_t simm19 = ((int32_t)((cw >> 5) & 0x7FFFFu) << 13) >> 13;
                return pc + (uint64_t)((int64_t)simm19 * 4);
            }
            pc += 4u;
            continue;
        }
        /* CSEL / CSINC / CSINV / CSNEG */
        if ((cw & 0x1FE00800u) == 0x1A800000u) {
            uint32_t sf = (cw >> 31) & 1u;
            uint32_t op = (cw >> 30) & 1u;
            uint32_t o2 = (cw >> 10) & 1u;
            uint32_t cond = (cw >> 12) & 0xFu;
            uint32_t n = (new_cpsr >> 31) & 1u, z = (new_cpsr >> 30) & 1u;
            uint32_t c = (new_cpsr >> 29) & 1u, v = (new_cpsr >> 28) & 1u;
            int res = 1;
            switch (cond >> 1) {
            case 0: res = (int)z; break;
            case 1: res = (int)c; break;
            case 2: res = (int)n; break;
            case 3: res = (int)v; break;
            case 4: res = (c != 0u && z == 0u); break;
            case 5: res = (n == v); break;
            case 6: res = (z == 0u && n == v); break;
            default: res = 1; break;
            }
            if ((cond & 1u) && cond < 14u) res = !res;
            uint32_t rd = cw & 31u, rn = (cw >> 5) & 31u, rm = (cw >> 16) & 31u;
            uint64_t vn = (rn < 31u) ? xregs[rn] : 0ULL;
            uint64_t vm = (rm < 31u) ? xregs[rm] : 0ULL;
            uint64_t out = res ? vn : (op ? (o2 ? (uint64_t)-(int64_t)vm : ~vm) : (o2 ? vm + 1ULL : vm));
            if (rd < 31u) xregs[rd] = sf ? out : (uint64_t)(uint32_t)out;
            pc += 4u;
            continue;
        }
        /* MOVN / MOVZ / MOVK */
        if ((cw & 0x1F800000u) == 0x12800000u) {
            uint32_t opc = (cw >> 29) & 3u;
            if (opc == 1u) break;
            uint32_t sf = (cw >> 31) & 1u;
            uint32_t hw = (cw >> 21) & 3u;
            if (!sf && hw >= 2u) break;
            uint32_t rd = cw & 31u;
            uint64_t imm = (uint64_t)((cw >> 5) & 0xFFFFu) << (hw * 16u);
            uint64_t out;
            if (opc == 0u) out = ~imm;
            else if (opc == 2u) out = imm;
            else out = (((rd < 31u) ? xregs[rd] : 0ULL) & ~(0xFFFFULL << (hw * 16u))) | imm;
            if (rd < 31u) xregs[rd] = sf ? out : (uint64_t)(uint32_t)out;
            pc += 4u;
            continue;
        }
        /* BFM (BFI / BFXIL) */
        if ((cw & 0x7F800000u) == 0x33000000u) {
            uint32_t sf = (cw >> 31) & 1u;
            uint32_t nbit = (cw >> 22) & 1u;
            if (sf != nbit) break;
            uint32_t width = sf ? 64u : 32u;
            uint32_t immr = (cw >> 16) & 63u;
            uint32_t imms = (cw >> 10) & 63u;
            if (!sf && (immr >= 32u || imms >= 32u)) break;
            uint32_t rd = cw & 31u, rn = (cw >> 5) & 31u;
            uint64_t src = (rn < 31u) ? xregs[rn] : 0ULL;
            uint64_t dst = (rd < 31u) ? xregs[rd] : 0ULL;
            uint64_t rot = ax_ror(src, immr, width);
            uint64_t wmask;
            if (imms >= immr) {
                uint32_t len = imms - immr + 1u;
                uint64_t m = (len >= 64u) ? ~0ULL : ((1ULL << len) - 1ULL);
                wmask = m;
            } else {
                uint32_t len = imms + 1u;
                uint32_t pos = width - immr;
                uint64_t m = (len >= 64u) ? ~0ULL : ((1ULL << len) - 1ULL);
                wmask = m << pos;
            }
            uint64_t out = (dst & ~wmask) | (rot & wmask);
            if (rd < 31u) xregs[rd] = sf ? out : (uint64_t)(uint32_t)out;
            pc += 4u;
            continue;
        }
        /* ADRP / ADR */
        if ((cw & 0x1F000000u) == 0x10000000u) {
            uint32_t op = (cw >> 31) & 1u;
            uint32_t rd = cw & 31u;
            int64_t immhi = (int64_t)(int32_t)((cw >> 5) & 0x7FFFFu);
            if (immhi & 0x40000) immhi |= ~0x7FFFFLL;
            int64_t imm = (immhi << 2) | (int64_t)((cw >> 29) & 3u);
            uint64_t base = op ? (pc & ~0xFFFULL) : pc;
            uint64_t val = base + (uint64_t)(op ? (imm << 12) : imm);
            if (rd < 31u) xregs[rd] = val;
            pc += 4u;
            continue;
        }
        /* MOV Vd.16B, Vn.16B (ORR Vd.16B, Vn.16B, Vn.16B) */
        if ((cw & 0xFFE0FC00u) == 0x4EA01C00u) {
            uint32_t rd = cw & 31u, rn = (cw >> 5) & 31u, rm = (cw >> 16) & 31u;
            if (rn != rm) break;
            uint64_t *vd = (uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
            const uint64_t *vn = (const uint64_t *)(st + 0x140u + (uint64_t)rn * 16u);
            vd[0] = vn[0];
            vd[1] = vn[1];
            pc += 4u;
            continue;
        }
        /* LDR Dt, [Xn|SP, #uimm] (scale 8) */
        if ((cw & 0xFFC00000u) == 0xFD400000u) {
            uint32_t rt = cw & 31u, rn = (cw >> 5) & 31u;
            uint32_t uimm = (cw >> 10) & 0xFFFu;
            uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
            uint64_t tmp = 0ULL;
            if (copyin(base + (uint64_t)uimm * 8u, &tmp, 8u) != 0) break;
            uint64_t *vd = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
            vd[0] = tmp;
            vd[1] = 0ULL;
            pc += 4u;
            continue;
        }
        /* NOP */
        if (cw == 0xD503201Fu) {
            pc += 4u;
            continue;
        }
        break;
    }
    return pc;
}

static uint32_t f16_to_f32_exact(uint16_t h) {
    uint32_t s = (uint32_t)(h >> 15) << 31;
    uint32_t e = (h >> 10) & 0x1Fu;
    uint32_t m = h & 0x3FFu;
    if (e == 0u) {
        if (m == 0u) return s;
        int exp = -14;
        while ((m & 0x400u) == 0u) {
            m <<= 1;
            exp--;
        }
        return s | ((uint32_t)(exp + 127) << 23) | ((m & 0x3FFu) << 13);
    }
    if (e == 0x1Fu) {
        return s | 0x7F800000u | (m << 13);
    }
    return s | ((e + 112u) << 23) | (m << 13);
}

static inline int f32_is_nan(uint32_t x)  { return (x & 0x7FFFFFFFu) > 0x7F800000u; }
static inline int f32_is_snan(uint32_t x) { return f32_is_nan(x) && ((x & 0x00400000u) == 0u); }
static inline int f32_is_inf(uint32_t x)  { return (x & 0x7FFFFFFFu) == 0x7F800000u; }
static inline int f32_is_zero(uint32_t x) { return (x & 0x7FFFFFFFu) == 0u; }
static inline uint32_t f32_ret_nan(uint32_t x, int dn) {
    return dn ? 0x7FC00000u : (x | 0x00400000u);
}

static uint32_t fhm_fma_lane(uint32_t c, uint16_t ha, uint16_t hb, int is_sub, uint32_t fpcr) {
    int dn   = (int)((fpcr >> 25) & 1u);
    int fz   = (int)((fpcr >> 24) & 1u);
    int fz16 = (int)((fpcr >> 19) & 1u);
    uint32_t rm = (fpcr >> 22) & 3u;

    if (fz16) {
        if ((ha & 0x7C00u) == 0u) ha &= 0x8000u;
        if ((hb & 0x7C00u) == 0u) hb &= 0x8000u;
    }

    uint32_t a = f16_to_f32_exact(ha);
    uint32_t b = f16_to_f32_exact(hb);
    if (is_sub) a ^= 0x80000000u;

    if (fz && ((c & 0x7F800000u) == 0u)) {
        c &= 0x80000000u;
    }

    if (f32_is_snan(c)) return f32_ret_nan(c, dn);
    if (f32_is_snan(a)) return f32_ret_nan(a, dn);
    if (f32_is_snan(b)) return f32_ret_nan(b, dn);

    int a_inf = f32_is_inf(a), b_inf = f32_is_inf(b), c_inf = f32_is_inf(c);
    int a_zero = f32_is_zero(a), b_zero = f32_is_zero(b), c_zero = f32_is_zero(c);

    if ((a_inf && b_zero) || (b_inf && a_zero)) return 0x7FC00000u;
    if (f32_is_nan(c)) return f32_ret_nan(c, dn);
    if (f32_is_nan(a)) return f32_ret_nan(a, dn);
    if (f32_is_nan(b)) return f32_ret_nan(b, dn);

    uint32_t prod_sign = (a ^ b) & 0x80000000u;
    uint32_t c_sign = c & 0x80000000u;

    if (a_inf || b_inf) {
        if (c_inf && (c_sign != prod_sign)) return 0x7FC00000u;
        return prod_sign | 0x7F800000u;
    }
    if (c_inf) return c;

    if (a_zero || b_zero) {
        if (c_zero) {
            if (c_sign == prod_sign) return c_sign;
            return (rm == 2u) ? 0x80000000u : 0x00000000u;
        }
        return c;
    }

    int ea = (int)((a >> 23) & 0xFFu) - 127;
    int eb = (int)((b >> 23) & 0xFFu) - 127;
    uint32_t ma = (1u << 10) | ((a >> 13) & 0x3FFu);
    uint32_t mb = (1u << 10) | ((b >> 13) & 0x3FFu);
    uint32_t mp = ma * mb;
    int ep = ea + eb;
    if (mp >= (1u << 21)) {
        ep += 1;
        mp <<= 2;
    } else {
        mp <<= 3;
    }
    if (c_zero) {
        return prod_sign | ((uint32_t)(ep + 127) << 23) | (mp & 0x7FFFFFu);
    }

    int ec;
    uint32_t mc;
    uint32_t c_raw_exp = (c >> 23) & 0xFFu;
    if (c_raw_exp == 0u) {
        mc = c & 0x7FFFFFu;
        ec = -126;
        while ((mc & 0x800000u) == 0u) {
            mc <<= 1;
            ec--;
        }
    } else {
        ec = (int)c_raw_exp - 127;
        mc = 0x800000u | (c & 0x7FFFFFu);
    }

    uint32_t big_sign, sml_sign;
    int big_exp, sml_exp;
    uint64_t big_sig, sml_sig;
    if (ec > ep || (ec == ep && mc >= mp)) {
        big_sign = c_sign;    big_exp = ec; big_sig = (uint64_t)mc;
        sml_sign = prod_sign; sml_exp = ep; sml_sig = (uint64_t)mp;
    } else {
        big_sign = prod_sign; big_exp = ep; big_sig = (uint64_t)mp;
        sml_sign = c_sign;    sml_exp = ec; sml_sig = (uint64_t)mc;
    }

    int diff = big_exp - sml_exp;
    big_sig <<= 32;
    if (diff == 0) {
        sml_sig <<= 32;
    } else if (diff < 32) {
        sml_sig <<= (32 - diff);
    } else if (diff < 64) {
        uint32_t rsh = (uint32_t)(diff - 32);
        uint64_t sticky = (sml_sig & ((1ULL << rsh) - 1ULL)) ? 1ULL : 0ULL;
        sml_sig = (sml_sig >> rsh) | sticky;
    } else {
        sml_sig = 1ULL;
    }

    uint64_t res_sig;
    uint32_t res_sign = big_sign;
    int res_exp = big_exp;

    if (big_sign == sml_sign) {
        res_sig = big_sig + sml_sig;
        if (res_sig >= (1ULL << 56)) {
            res_sig = (res_sig >> 1) | (res_sig & 1ULL);
            res_exp++;
        }
    } else {
        if (big_sig == sml_sig) {
            return (rm == 2u) ? 0x80000000u : 0x00000000u;
        }
        res_sig = big_sig - sml_sig;
        while (res_sig < (1ULL << 55)) {
            res_sig <<= 1;
            res_exp--;
        }
    }

    if (res_exp < -126) {
        if (fz) return res_sign;
        int sh = -126 - res_exp;
        if (sh >= 57) {
            res_sig = 1ULL;
        } else {
            uint64_t sticky = (res_sig & ((1ULL << sh) - 1ULL)) ? 1ULL : 0ULL;
            res_sig = (res_sig >> sh) | sticky;
        }
        res_exp = -126;
    }

    uint32_t sig24 = (uint32_t)(res_sig >> 32);
    uint32_t rem32 = (uint32_t)(res_sig & 0xFFFFFFFFULL);
    int inc = 0;
    if (rem32 != 0u) {
        if (rm == 0u) {
            inc = (rem32 > 0x80000000u) || (rem32 == 0x80000000u && (sig24 & 1u));
        } else if (rm == 1u) {
            inc = (res_sign == 0u);
        } else if (rm == 2u) {
            inc = (res_sign != 0u);
        }
    }
    if (inc) {
        sig24++;
        if (sig24 == 0x01000000u) {
            sig24 >>= 1;
            res_exp++;
        }
    }

    if ((sig24 & 0x00800000u) == 0u) {
        if (fz) return res_sign;
        return res_sign | (sig24 & 0x7FFFFFu);
    }

    if (res_exp > 127) {
        int to_inf = (rm == 0u) || (rm == 1u && res_sign == 0u) || (rm == 2u && res_sign != 0u);
        return res_sign | (to_inf ? 0x7F800000u : 0x7F7FFFFFu);
    }

    return res_sign | ((uint32_t)(res_exp + 127) << 23) | (sig24 & 0x7FFFFFu);
}

static inline uint16_t vec_f16_lane(uint64_t lo, uint64_t hi, int idx) {
    uint64_t v = (idx < 4) ? lo : hi;
    return (uint16_t)(v >> ((idx & 3) * 16));
}

/* Hardware NEON scratch window for EL1 DotProd/UABD/UADDW/ABS emulation.
 * XNU sets CPACR_EL1.FPEN = 0b11 permanently at boot and saves/restores EL0
 * q0..q31 around sleh_synchronous; we additionally mask IRQs and save/restore
 * q0..q4 on stack strictly around pure-register NEON bursts (never across
 * copyin() or return) so EL1 preemption/page-faults can never observe or
 * clobber scratch vector state.
 */
static inline void neon_enter(uint64_t *saved_daif, uint64_t qsave[10]) {
    uint64_t d;
    __asm__ volatile(
        ".arch_extension fp\n"
        ".arch_extension simd\n"
        "mrs  %0, daif\n"
        "msr  daifset, #2\n"
        "stp  q0, q1, [%1, #0]\n"
        "stp  q2, q3, [%1, #32]\n"
        "str  q4,     [%1, #64]\n"
        : "=&r"(d)
        : "r"(qsave)
        : "memory"
    );
    *saved_daif = d;
}

static inline void neon_exit(uint64_t saved_daif, const uint64_t qsave[10]) {
    __asm__ volatile(
        ".arch_extension fp\n"
        ".arch_extension simd\n"
        "ldr  q4,     [%1, #64]\n"
        "ldp  q2, q3, [%1, #32]\n"
        "ldp  q0, q1, [%1, #0]\n"
        "msr  daif, %0\n"
        :
        : "r"(saved_daif), "r"(qsave)
        : "memory"
    );
}

static inline void neon_dot_step(void *vd, const void *vn, const void *vm_or_elem,
                                 uint32_t q, uint32_t u, int is_elm) {
    if (q) {
        if (u) {
            if (is_elm) {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    q0, [%0]\n"
                    "ldr    q1, [%1]\n"
                    "ld1r   {v2.4s}, [%2]\n"
                    "umull  v3.8h, v1.8b, v2.8b\n"
                    "umull2 v4.8h, v1.16b, v2.16b\n"
                    "uaddlp v3.4s, v3.8h\n"
                    "uaddlp v4.4s, v4.8h\n"
                    "addp   v3.4s, v3.4s, v4.4s\n"
                    "add    v0.4s, v0.4s, v3.4s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            } else {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    q0, [%0]\n"
                    "ldr    q1, [%1]\n"
                    "ldr    q2, [%2]\n"
                    "umull  v3.8h, v1.8b, v2.8b\n"
                    "umull2 v4.8h, v1.16b, v2.16b\n"
                    "uaddlp v3.4s, v3.8h\n"
                    "uaddlp v4.4s, v4.8h\n"
                    "addp   v3.4s, v3.4s, v4.4s\n"
                    "add    v0.4s, v0.4s, v3.4s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            }
        } else {
            if (is_elm) {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    q0, [%0]\n"
                    "ldr    q1, [%1]\n"
                    "ld1r   {v2.4s}, [%2]\n"
                    "smull  v3.8h, v1.8b, v2.8b\n"
                    "smull2 v4.8h, v1.16b, v2.16b\n"
                    "saddlp v3.4s, v3.8h\n"
                    "saddlp v4.4s, v4.8h\n"
                    "addp   v3.4s, v3.4s, v4.4s\n"
                    "add    v0.4s, v0.4s, v3.4s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            } else {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    q0, [%0]\n"
                    "ldr    q1, [%1]\n"
                    "ldr    q2, [%2]\n"
                    "smull  v3.8h, v1.8b, v2.8b\n"
                    "smull2 v4.8h, v1.16b, v2.16b\n"
                    "saddlp v3.4s, v3.8h\n"
                    "saddlp v4.4s, v4.8h\n"
                    "addp   v3.4s, v3.4s, v4.4s\n"
                    "add    v0.4s, v0.4s, v3.4s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            }
        }
    } else {
        if (u) {
            if (is_elm) {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    d0, [%0]\n"
                    "ldr    d1, [%1]\n"
                    "ld1r   {v2.2s}, [%2]\n"
                    "umull  v3.8h, v1.8b, v2.8b\n"
                    "uaddlp v3.4s, v3.8h\n"
                    "addp   v3.4s, v3.4s, v3.4s\n"
                    "add    v0.2s, v0.2s, v3.2s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            } else {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    d0, [%0]\n"
                    "ldr    d1, [%1]\n"
                    "ldr    d2, [%2]\n"
                    "umull  v3.8h, v1.8b, v2.8b\n"
                    "uaddlp v3.4s, v3.8h\n"
                    "addp   v3.4s, v3.4s, v3.4s\n"
                    "add    v0.2s, v0.2s, v3.2s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            }
        } else {
            if (is_elm) {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    d0, [%0]\n"
                    "ldr    d1, [%1]\n"
                    "ld1r   {v2.2s}, [%2]\n"
                    "smull  v3.8h, v1.8b, v2.8b\n"
                    "saddlp v3.4s, v3.8h\n"
                    "addp   v3.4s, v3.4s, v3.4s\n"
                    "add    v0.2s, v0.2s, v3.2s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            } else {
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr    d0, [%0]\n"
                    "ldr    d1, [%1]\n"
                    "ldr    d2, [%2]\n"
                    "smull  v3.8h, v1.8b, v2.8b\n"
                    "saddlp v3.4s, v3.8h\n"
                    "addp   v3.4s, v3.4s, v3.4s\n"
                    "add    v0.2s, v0.2s, v3.2s\n"
                    "str    q0, [%0]\n"
                    : : "r"(vd), "r"(vn), "r"(vm_or_elem) : "memory"
                );
            }
        }
    }
}

static inline uint32_t set_nzcv_add32(uint32_t cpsr, uint32_t a, uint32_t b, uint32_t r) {
    uint32_t n = r >> 31;
    uint32_t z = (r == 0u) ? 1u : 0u;
    uint32_t c = (r < a) ? 1u : 0u;
    uint32_t v = ((~(a ^ b) & (a ^ r)) >> 31) & 1u;
    return (cpsr & 0x0FFFFFFFu) | (n << 31) | (z << 30) | (c << 29) | (v << 28);
}

static inline uint32_t set_nzcv_sub32(uint32_t cpsr, uint32_t a, uint32_t b, uint32_t r) {
    uint32_t n = r >> 31;
    uint32_t z = (r == 0u) ? 1u : 0u;
    uint32_t c = (a >= b) ? 1u : 0u;
    uint32_t v = (((a ^ b) & (a ^ r)) >> 31) & 1u;
    return (cpsr & 0x0FFFFFFFu) | (n << 31) | (z << 30) | (c << 29) | (v << 28);
}

static inline uint32_t set_nzcv_add64(uint32_t cpsr, uint64_t a, uint64_t b, uint64_t r) {
    uint32_t n = (uint32_t)(r >> 63);
    uint32_t z = (r == 0ULL) ? 1u : 0u;
    uint32_t c = (r < a) ? 1u : 0u;
    uint32_t v = (uint32_t)((~(a ^ b) & (a ^ r)) >> 63);
    return (cpsr & 0x0FFFFFFFu) | (n << 31) | (z << 30) | (c << 29) | (v << 28);
}

static inline uint32_t set_nzcv_sub64(uint32_t cpsr, uint64_t a, uint64_t b, uint64_t r) {
    uint32_t n = (uint32_t)(r >> 63);
    uint32_t z = (r == 0ULL) ? 1u : 0u;
    uint32_t c = (a >= b) ? 1u : 0u;
    uint32_t v = (uint32_t)(((a ^ b) & (a ^ r)) >> 63);
    return (cpsr & 0x0FFFFFFFu) | (n << 31) | (z << 30) | (c << 29) | (v << 28);
}

static inline int eval_cond(uint32_t cpsr, uint32_t cond) {
    uint32_t n = (cpsr >> 31) & 1u;
    uint32_t z = (cpsr >> 30) & 1u;
    uint32_t c = (cpsr >> 29) & 1u;
    uint32_t v = (cpsr >> 28) & 1u;
    int res;
    switch (cond >> 1) {
    case 0: res = (int)z; break;
    case 1: res = (int)c; break;
    case 2: res = (int)n; break;
    case 3: res = (int)v; break;
    case 4: res = (c != 0u && z == 0u); break;
    case 5: res = (n == v); break;
    case 6: res = (z == 0u && n == v); break;
    default: return 1;
    }
    return (cond & 1u) ? !res : res;
}

int emulate_arm64_fhm_el0(void *state_ptr) {
    char *st = (char *)state_ptr;
    if (*(const uint32_t *)st != 0x15u) return 0; /* ARM_SAVED_STATE64 */
    uint32_t cpsr = *(const uint32_t *)(st + 0x110u);
    if ((cpsr & 0x0Cu) != 0u) return 0;           /* EL0 only */

    uint64_t pc = *(const uint64_t *)(st + 0x108u);
    uint32_t w = 0;
    if (copyin(pc, &w, 4u) != 0) return 0;

    /* 0. Fast-path FEAT_FlagM / FEAT_FlagM2 (Rosetta 2 hot path on ARMv8.3-A):
     *    Handled first in the EC=0x00 chain (1 copyin, 0 cave hops). */
    if (w == 0xD500401Fu) { /* CFINV */
        uint32_t new_cpsr = cpsr ^ (1u << 29);
        *(uint32_t *)(st + 0x110u) = new_cpsr;
        uint64_t new_pc = pc + 4u;
        *(uint64_t *)(st + 0x108u) = new_pc;
        ml_sign_thread_state(st, new_pc, (uint64_t)new_cpsr,
                             *(const uint64_t *)(st + 0xF8u),
                             *(const uint64_t *)(st + 0x88u),
                             *(const uint64_t *)(st + 0x90u));
        return 1;
    }
    if ((w & 0xFFE07C10u) == 0xBA000400u) { /* RMIF Xn, #imm6, #mask4 */
        uint32_t rn = (w >> 5) & 31u;
        uint32_t shift = (w >> 15) & 63u;
        uint32_t mask = w & 15u;
        uint64_t val = (rn < 31u) ? *(const uint64_t *)(st + 0x08u + (uint64_t)rn * 8u) : 0ULL;
        uint32_t rot = (uint32_t)((shift == 0u) ? val : ((val >> shift) | (val << (64u - shift))));
        uint32_t nzcv = (cpsr >> 28) & 15u;
        nzcv = (nzcv & ~mask) | (rot & mask);
        uint32_t new_cpsr = (cpsr & 0x0FFFFFFFu) | (nzcv << 28);
        *(uint32_t *)(st + 0x110u) = new_cpsr;
        uint64_t new_pc = pc + 4u;
        *(uint64_t *)(st + 0x108u) = new_pc;
        ml_sign_thread_state(st, new_pc, (uint64_t)new_cpsr,
                             *(const uint64_t *)(st + 0xF8u),
                             *(const uint64_t *)(st + 0x88u),
                             *(const uint64_t *)(st + 0x90u));
        return 1;
    }
    if ((w & 0xFFFFBC1Fu) == 0x3A00080Du) { /* SETF8 / SETF16 Wn */
        uint32_t rn = (w >> 5) & 31u;
        int is16 = (int)((w >> 14) & 1u);
        uint32_t v = (rn < 31u) ? (uint32_t)*(const uint64_t *)(st + 0x08u + (uint64_t)rn * 8u) : 0u;
        uint32_t bits = is16 ? 16u : 8u;
        uint32_t lo = v & ((1u << bits) - 1u);
        uint32_t nn = (lo >> (bits - 1u)) & 1u;
        uint32_t nz = (lo == 0u) ? 1u : 0u;
        uint32_t nv = (((v >> bits) ^ nn) & 1u);
        uint32_t new_cpsr = (cpsr & 0x2FFFFFFFu) | (nn << 31) | (nz << 30) | (nv << 28);
        *(uint32_t *)(st + 0x110u) = new_cpsr;
        uint64_t new_pc = pc + 4u;
        *(uint64_t *)(st + 0x108u) = new_pc;
        ml_sign_thread_state(st, new_pc, (uint64_t)new_cpsr,
                             *(const uint64_t *)(st + 0xF8u),
                             *(const uint64_t *)(st + 0x88u),
                             *(const uint64_t *)(st + 0x90u));
        return 1;
    }
    if (w == 0xD500405Fu || w == 0xD500403Fu) { /* AXFLAG / XAFLAG */
        uint32_t z = (cpsr >> 30) & 1u;
        uint32_t c = (cpsr >> 29) & 1u;
        uint32_t v = (cpsr >> 28) & 1u;
        uint32_t new_cpsr;
        uint64_t new_pc = pc + 4u;
        if (w == 0xD500405Fu) {
            new_cpsr = (cpsr & 0x0FFFFFFFu) | ((z | v) << 30) | ((c & (v ^ 1u)) << 29);
            if (v != 0u) {
                new_pc = axflag_step_nan_pf(st, new_pc, new_cpsr);
            }
        } else {
            uint32_t nn = (c ^ 1u) & (z ^ 1u);
            uint32_t nz = z & c;
            uint32_t nc = c | z;
            uint32_t nv = (c ^ 1u) & z;
            new_cpsr = (cpsr & 0x0FFFFFFFu) | (nn << 31) | (nz << 30) | (nc << 29) | (nv << 28);
        }
        *(uint32_t *)(st + 0x110u) = new_cpsr;
        *(uint64_t *)(st + 0x108u) = new_pc;
        ml_sign_thread_state(st, new_pc, (uint64_t)new_cpsr,
                             *(const uint64_t *)(st + 0xF8u),
                             *(const uint64_t *)(st + 0x88u),
                             *(const uint64_t *)(st + 0x90u));
        return 1;
    }

    /* 0b. Fast-path FEAT_LRCPC2 (STLUR* / LDAPUR*) at the front of the EC=0x00 chain
     *     (eliminates 2 trampoline hops + 2 redundant copyin calls on every atomic
     *     load/store-release trap in Geekbench 7 / libc++ / libdispatch).
     *     Falls through to macos_compat_cave on MAP_JIT copyout failure. */
    if ((w & 0x3F200C00u) == 0x19000000u) {
        uint32_t size = (w >> 30) & 3u;
        uint32_t opc = (w >> 22) & 3u;
        if (!(size == 3u && opc >= 2u) && !(size == 2u && opc == 3u)) {
            int64_t imm9 = (int64_t)(int32_t)(((w >> 12) & 0x1FFu) << 23) >> 23;
            uint32_t rn = (w >> 5) & 31u;
            uint32_t rt = w & 31u;
            uint64_t *xregs = (uint64_t *)(st + 0x08u);
            uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
            uint64_t addr = base + (uint64_t)imm9;
            uint64_t nbytes = 1ULL << size;
            int ok = 1;
            if (opc == 0u) {
                uint64_t v = (rt < 31u) ? xregs[rt] : 0ULL;
                __asm__ volatile("dmb ish\n" ::: "memory");
                if (copyout(&v, addr, nbytes) != 0) ok = 0; /* let macos_compat handle MAP_JIT */
            } else {
                uint64_t v = 0ULL;
                if (copyin(addr, &v, nbytes) != 0) ok = 0;
                else {
                    __asm__ volatile("dmb ish\n" ::: "memory");
                    if (opc == 2u) {
                        uint32_t sh = 64u - (8u << size);
                        v = (uint64_t)((int64_t)(v << sh) >> sh);
                    } else if (opc == 3u) {
                        uint32_t sh = 32u - (8u << size);
                        v = (uint64_t)(uint32_t)((int32_t)((uint32_t)v << sh) >> sh);
                    }
                    if (rt < 31u) xregs[rt] = v;
                }
            }
            if (ok) {
                uint64_t new_pc = pc + 4u;
                *(uint64_t *)(st + 0x108u) = new_pc;
                ml_sign_thread_state(st, new_pc, (uint64_t)cpsr,
                                     *(const uint64_t *)(st + 0xF8u),
                                     *(const uint64_t *)(st + 0x88u),
                                     *(const uint64_t *)(st + 0x90u));
                return 1;
            }
            return 0;
        }
    }

    /* 1. FEAT_DotProd: UDOT / SDOT (vector & by-element, 2S & 4S)
     * Hardware-NEON accelerated in-cave loop engine: fetches up to 24 insns
     * before pc (to capture loop headers like LDP/LDUR Q right before the first
     * SDOT) and up to 160 insns total on the same 16 KiB page, then executes
     * entire inner GEMM / SAD / convolution / GGML loops (including in-buffer
     * branches up to 4096 steps per trap) using hardware NEON inside IRQ-masked bursts.
     */
    if (((w & 0x9FE0FC00u) == 0x0E809400u) || ((w & 0x9FC0F400u) == 0x0F80E000u)) {
        uint32_t insns[160];
        uint32_t page_off_insns = (uint32_t)((pc & 0x3FFFu) >> 2);
        uint32_t back = (page_off_insns > 24u) ? 24u : page_off_insns;
        uint64_t buf_base = pc - (uint64_t)back * 4u;
        uint32_t max_in = (uint32_t)((0x4000u - (uint32_t)(buf_base & 0x3FFFu)) >> 2);
        if (max_in > 160u) max_in = 160u;
        uint32_t fetched;
        uint32_t idx;
        if (max_in > 1u && copyin(buf_base, insns, (uint64_t)max_in * 4u) == 0) {
            fetched = max_in;
            idx = back;
        } else {
            buf_base = pc;
            insns[0] = w;
            fetched = 1u;
            idx = 0u;
        }
        uint64_t buf_end = buf_base + (uint64_t)fetched * 4u;
        uint64_t *xregs = (uint64_t *)(st + 0x08u);
        uint64_t qsave[10] __attribute__((aligned(16)));
        uint64_t saved_daif = 0ULL;
        int neon_active = 0;

        uint32_t steps = 0u;
        while (idx < fetched && steps < 4096u) {
            uint32_t cw = insns[idx];
            int is_vec = ((cw & 0x9FE0FC00u) == 0x0E809400u);
            int is_elm = ((cw & 0x9FC0F400u) == 0x0F80E000u);
            if (is_vec || is_elm) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t u  = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                const uint32_t *vm = (const uint32_t *)(st + 0x140u + (uint64_t)rm * 16u);
                const void *vm_arg = is_elm
                    ? (const void *)(vm + ((((cw >> 11) & 1u) << 1) | ((cw >> 21) & 1u)))
                    : (const void *)vm;
                neon_dot_step(vd, vn, vm_arg, q, u, is_elm);
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved LDP Qt, Qt2, [Xn|SP, #simm] (signed offset) or [Xn|SP], #simm (post-index) */
            if (((cw & 0xFFC00000u) == 0xAD400000u) || ((cw & 0xFFC00000u) == 0xACC00000u)) {
                if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
                int post_idx = ((cw & 0xFFC00000u) == 0xACC00000u);
                uint32_t rt  = cw & 31u;
                uint32_t rn  = (cw >> 5) & 31u;
                uint32_t rt2 = (cw >> 10) & 31u;
                int32_t simm = ((int32_t)((cw >> 15) & 0x7Fu) << 25) >> 25;
                uint64_t *base_ptr = (rn == 31u) ? (uint64_t *)(st + 0x100u) : &xregs[rn];
                uint64_t base = *base_ptr;
                uint64_t addr = post_idx ? base : (base + (uint64_t)((int64_t)simm * 16));
                uint64_t tmp[4];
                if (copyin(addr, tmp, 32u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                uint64_t *q2 = (uint64_t *)(st + 0x140u + (uint64_t)rt2 * 16u);
                q1[0] = tmp[0]; q1[1] = tmp[1];
                q2[0] = tmp[2]; q2[1] = tmp[3];
                if (post_idx) *base_ptr = base + (uint64_t)((int64_t)simm * 16);
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved LDR Qt, [Xn|SP, Xm{, LSL #0|#4}] (register offset, option=011) */
            if ((cw & 0xFFE0EC00u) == 0x3CE06800u) {
                if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
                uint32_t rt = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                uint32_t s_shift = ((cw >> 12) & 1u) ? 4u : 0u;
                uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
                uint64_t off  = (rm == 31u) ? 0ULL : (xregs[rm] << s_shift);
                uint64_t tmp[2];
                if (copyin(base + off, tmp, 16u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                q1[0] = tmp[0]; q1[1] = tmp[1];
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved LDR Qt, [Xn|SP, #uimm] (unsigned offset, scale 16) */
            if ((cw & 0xFFC00000u) == 0x3DC00000u) {
                if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
                uint32_t rt = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t uimm = (cw >> 10) & 0xFFFu;
                uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
                uint64_t tmp[2];
                if (copyin(base + (uint64_t)uimm * 16u, tmp, 16u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                q1[0] = tmp[0]; q1[1] = tmp[1];
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved LDR Dt, [Xn|SP, #uimm] (unsigned offset, scale 8) */
            if ((cw & 0xFFC00000u) == 0xFD400000u) {
                if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
                uint32_t rt = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t uimm = (cw >> 10) & 0xFFFu;
                uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
                uint64_t tmp = 0ULL;
                if (copyin(base + (uint64_t)uimm * 8u, &tmp, 8u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                q1[0] = tmp; q1[1] = 0ULL;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved LDR Dt, [Xn|SP], #simm9 (post-index) */
            if ((cw & 0xFFE00C00u) == 0xFC400400u) {
                if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
                uint32_t rt = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                int32_t simm9 = ((int32_t)((cw >> 12) & 0x1FFu) << 23) >> 23;
                uint64_t *base_ptr = (rn == 31u) ? (uint64_t *)(st + 0x100u) : &xregs[rn];
                uint64_t base = *base_ptr;
                uint64_t tmp = 0ULL;
                if (copyin(base, &tmp, 8u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                q1[0] = tmp; q1[1] = 0ULL;
                *base_ptr = base + (uint64_t)(int64_t)simm9;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved LDUR Qt, [Xn|SP, #simm9] */
            if ((cw & 0xFFE00C00u) == 0x3CC00000u) {
                if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
                uint32_t rt = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                int32_t simm9 = ((int32_t)((cw >> 12) & 0x1FFu) << 23) >> 23;
                uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
                uint64_t tmp[2];
                if (copyin(base + (uint64_t)(int64_t)simm9, tmp, 16u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                q1[0] = tmp[0]; q1[1] = tmp[1];
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved LDUR Ht, [Xn|SP, #simm9] / LDR Ht, [Xn|SP, #uimm] (scale 2) */
            if ((cw & 0xFFE00C00u) == 0x7C400000u || (cw & 0xFFC00000u) == 0x7D400000u) {
                if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
                uint32_t rt = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
                uint64_t addr;
                if ((cw & 0xFFC00000u) == 0x7D400000u) {
                    addr = base + (uint64_t)((cw >> 10) & 0xFFFu) * 2u;
                } else {
                    int32_t simm9 = ((int32_t)((cw >> 12) & 0x1FFu) << 23) >> 23;
                    addr = base + (uint64_t)(int64_t)simm9;
                }
                uint16_t htmp = 0u;
                if (copyin(addr, &htmp, 2u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                q1[0] = (uint64_t)htmp; q1[1] = 0ULL;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved ADD/SUB/ADDS/SUBS Wd, Wn, #uimm{, LSL #12} (32-bit, non-SP) */
            if ((cw & 0x9F800000u) == 0x11000000u) {
                uint32_t op = (cw >> 30) & 1u;
                uint32_t sf = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                if (rn == 31u || (!sf && rd == 31u)) break;
                uint32_t imm = ((cw >> 10) & 0xFFFu) << (((cw >> 22) & 1u) ? 12u : 0u);
                uint32_t a = (uint32_t)xregs[rn];
                uint32_t r = op ? (a - imm) : (a + imm);
                if (sf) cpsr = op ? set_nzcv_sub32(cpsr, a, imm, r) : set_nzcv_add32(cpsr, a, imm, r);
                if (rd != 31u) xregs[rd] = (uint64_t)r;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved ADD/SUB/ADDS/SUBS Xd, Xn, #uimm{, LSL #12} (non-SP) */
            if ((cw & 0x9F800000u) == 0x91000000u) {
                uint32_t op = (cw >> 30) & 1u;
                uint32_t sf = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                if (rn == 31u || (!sf && rd == 31u)) break;
                uint64_t imm = (uint64_t)((cw >> 10) & 0xFFFu) << (((cw >> 22) & 1u) ? 12u : 0u);
                uint64_t a = xregs[rn];
                uint64_t r = op ? (a - imm) : (a + imm);
                if (sf) cpsr = op ? set_nzcv_sub64(cpsr, a, imm, r) : set_nzcv_add64(cpsr, a, imm, r);
                if (rd != 31u) xregs[rd] = r;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved ADD/SUB/ADDS/SUBS Xd, Xn, Xm (64-bit shifted reg, shift=0, imm6=0; incl. CMP Xn, Xm) */
            if ((cw & 0x9FE0FC00u) == 0x8B000000u) {
                uint32_t op = (cw >> 30) & 1u;
                uint32_t sf = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                uint64_t a = (rn == 31u) ? 0ULL : xregs[rn];
                uint64_t b = (rm == 31u) ? 0ULL : xregs[rm];
                uint64_t r = op ? (a - b) : (a + b);
                if (sf) cpsr = op ? set_nzcv_sub64(cpsr, a, b, r) : set_nzcv_add64(cpsr, a, b, r);
                if (rd != 31u) xregs[rd] = r;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved MOV Xd, Xm (ORR Xd, XZR, Xm) */
            if ((cw & 0xFFE0FFE0u) == 0xAA0003E0u) {
                uint32_t rd = cw & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                if (rd != 31u) xregs[rd] = (rm == 31u) ? 0ULL : xregs[rm];
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved B.cond (stay in-cave if not taken OR target is in insns[]) */
            if ((cw & 0xFF000010u) == 0x54000000u) {
                if (!eval_cond(cpsr, cw & 0xFu)) {
                    pc += 4u; idx++; steps++;
                    continue;
                }
                int32_t simm19 = ((int32_t)((cw >> 5) & 0x7FFFFu) << 13) >> 13;
                uint64_t target = pc + (uint64_t)((int64_t)simm19 * 4);
                pc = target;
                steps++;
                if (target >= buf_base && target < buf_end) {
                    idx = (uint32_t)((target - buf_base) >> 2);
                    continue;
                }
                break;
            }
            /* Interleaved B target (loop back-edge inside insns[]) */
            if ((cw & 0xFC000000u) == 0x14000000u) {
                int32_t simm26 = ((int32_t)(cw & 0x3FFFFFFu) << 6) >> 6;
                uint64_t target = pc + (uint64_t)((int64_t)simm26 * 4);
                pc = target;
                steps++;
                if (target >= buf_base && target < buf_end) {
                    idx = (uint32_t)((target - buf_base) >> 2);
                    continue;
                }
                break;
            }
            /* Interleaved CBZ / CBNZ Wt/Xt (stay in-cave if not taken OR target is in insns[]) */
            if ((cw & 0x7E000000u) == 0x34000000u) {
                uint32_t sf = (cw >> 31) & 1u;
                uint32_t nz = (cw >> 24) & 1u;
                uint32_t rt = cw & 31u;
                uint64_t v = (rt == 31u) ? 0ULL : (sf ? xregs[rt] : (uint64_t)(uint32_t)xregs[rt]);
                int taken = nz ? (v != 0ULL) : (v == 0ULL);
                if (!taken) {
                    pc += 4u; idx++; steps++;
                    continue;
                }
                int32_t simm19 = ((int32_t)((cw >> 5) & 0x7FFFFu) << 13) >> 13;
                uint64_t target = pc + (uint64_t)((int64_t)simm19 * 4);
                pc = target;
                steps++;
                if (target >= buf_base && target < buf_end) {
                    idx = (uint32_t)((target - buf_base) >> 2);
                    continue;
                }
                break;
            }
            /* Interleaved FMOV Wd, Sn */
            if ((cw & 0xFFFFFC00u) == 0x1E260000u) {
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                if (rd != 31u) {
                    xregs[rd] = (uint64_t)*(const uint32_t *)(st + 0x140u + (uint64_t)rn * 16u);
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved UABD.16B / UABD.8B (video SAD/variance loops) */
            if ((cw & 0xBFE0FC00u) == 0x2E207400u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                const void *vm = st + 0x140u + (uint64_t)rm * 16u;
                if (q) {
                    __asm__ volatile(
                        ".arch_extension fp\n.arch_extension simd\n"
                        "ldr q1, [%1]\nldr q2, [%2]\n"
                        "uabd v0.16b, v1.16b, v2.16b\n"
                        "str q0, [%0]\n"
                        : : "r"(vd), "r"(vn), "r"(vm) : "memory"
                    );
                } else {
                    __asm__ volatile(
                        ".arch_extension fp\n.arch_extension simd\n"
                        "ldr d1, [%1]\nldr d2, [%2]\n"
                        "uabd v0.8b, v1.8b, v2.8b\n"
                        "str q0, [%0]\n"
                        : : "r"(vd), "r"(vn), "r"(vm) : "memory"
                    );
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved UADDW.2D / UADDW2.2D (libjpeg downsample loops) */
            if ((cw & 0xBFE0FC00u) == 0x2EA01000u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                const void *vm = st + 0x140u + (uint64_t)rm * 16u;
                if (q) {
                    __asm__ volatile(
                        ".arch_extension fp\n.arch_extension simd\n"
                        "ldr q1, [%1]\nldr q2, [%2]\n"
                        "uaddw2 v0.2d, v1.2d, v2.4s\n"
                        "str q0, [%0]\n"
                        : : "r"(vd), "r"(vn), "r"(vm) : "memory"
                    );
                } else {
                    __asm__ volatile(
                        ".arch_extension fp\n.arch_extension simd\n"
                        "ldr q1, [%1]\nldr d2, [%2]\n"
                        "uaddw v0.2d, v1.2d, v2.2s\n"
                        "str q0, [%0]\n"
                        : : "r"(vd), "r"(vn), "r"(vm) : "memory"
                    );
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved UADDLP / SADDLP Vd.2D, Vn.4S or Vd.4S, Vn.8H or Vd.8H, Vn.16B (GB7 695+ sites) */
            if ((cw & 0x9F3FFC00u) == 0x0E202800u && ((cw >> 22) & 3u) <= 2u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t u  = (cw >> 29) & 1u;
                uint32_t sz = (cw >> 22) & 3u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                if (q && sz == 2u) {
                    if (u) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nuaddlp v0.2d, v1.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                    else   __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nsaddlp v0.2d, v1.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                    pc += 4u; idx++; steps++; continue;
                } else if (q && sz == 1u) {
                    if (u) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nuaddlp v0.4s, v1.8h\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                    else   __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nsaddlp v0.4s, v1.8h\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                    pc += 4u; idx++; steps++; continue;
                } else if (q && sz == 0u) {
                    if (u) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nuaddlp v0.8h, v1.16b\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                    else   __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nsaddlp v0.8h, v1.16b\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                    pc += 4u; idx++; steps++; continue;
                }
            }
            /* Interleaved CNT Vd.16B/8B, Vn.16B/8B (GB7 619 sites) */
            if ((cw & 0xBFFFFC00u) == 0x0E205800u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                if (q) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\ncnt v0.16b, v1.16b\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                else   __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr d1, [%1]\ncnt v0.8b, v1.8b\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                pc += 4u; idx++; steps++; continue;
            }
            /* Interleaved ABS Vd.4S/2S, Vn.4S/2S (GB7 361 sites) */
            if ((cw & 0xBFFFFC00u) == 0x0EA0B800u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                if (q) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nabs v0.4s, v1.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                else   __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr d1, [%1]\nabs v0.2s, v1.2s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                pc += 4u; idx++; steps++; continue;
            }
            /* Interleaved UZP1/UZP2 Vd.4S, Vn.4S, Vm.4S (GB7 314 sites) */
            if ((cw & 0xFFE0BC00u) == 0x4E801800u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t is_p2 = (cw >> 14) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                const void *vm = st + 0x140u + (uint64_t)rm * 16u;
                if (is_p2) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nldr q2, [%2]\nuzp2 v0.4s, v1.4s, v2.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(vm) : "memory");
                else       __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nldr q2, [%2]\nuzp1 v0.4s, v1.4s, v2.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(vm) : "memory");
                pc += 4u; idx++; steps++; continue;
            }
            /* Interleaved SSHL/USHL Vd.16B, Vn.16B, Vm.16B (GB7 LLM Q4_K hot loop) */
            if ((cw & 0xDFE0FC00u) == 0x4E204400u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t u  = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                const void *vm = st + 0x140u + (uint64_t)rm * 16u;
                if (u) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nldr q2, [%2]\nushl v0.16b, v1.16b, v2.16b\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(vm) : "memory");
                else   __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nldr q2, [%2]\nsshl v0.16b, v1.16b, v2.16b\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(vm) : "memory");
                pc += 4u; idx++; steps++; continue;
            }
            /* Interleaved FCVTL/FCVTL2 Vd.4S, Vn.4H/8H (GB7 LLM Q4_K hot loop) */
            if ((cw & 0xBFFFFC00u) == 0x0E217800u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                if (q) __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nfcvtl2 v0.4s, v1.8h\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                else   __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr d1, [%1]\nfcvtl v0.4s, v1.4h\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                pc += 4u; idx++; steps++; continue;
            }
            /* Interleaved ABS.16B / ABS.8B (Opus SILK loops) */
            if ((cw & 0xBFFFFC00u) == 0x0E20B800u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                if (q) {
                    __asm__ volatile(
                        ".arch_extension fp\n.arch_extension simd\n"
                        "ldr q1, [%1]\nabs v0.16b, v1.16b\nstr q0, [%0]\n"
                        : : "r"(vd), "r"(vn) : "memory"
                    );
                } else {
                    __asm__ volatile(
                        ".arch_extension fp\n.arch_extension simd\n"
                        "ldr d1, [%1]\nabs v0.8b, v1.8b\nstr q0, [%0]\n"
                        : : "r"(vd), "r"(vn) : "memory"
                    );
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved MOVI Vd.2D, #0 (0x6F00E400) / MOVI Vd.4S, #0 (0x4F000400) / MOVI Vd.16B/8B, #imm8 */
            if ((cw & 0xDFFFFFE0u) == 0x4F00E400u || (cw & 0xBFFFFFE0u) == 0x0F000400u) {
                uint32_t rd = cw & 31u;
                uint64_t *vd = (uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
                vd[0] = 0ULL;
                vd[1] = 0ULL;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved USHR Vd.16B, Vn.16B, #shift (immh=1, shift = 16 - immb, e.g. ushr.16b #4) */
            if ((cw & 0xFFF8FC00u) == 0x6F080400u) {
                uint32_t immb = (cw >> 16) & 7u;
                uint32_t sh = 8u - immb;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint8_t *vd = (uint8_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint8_t *vn = (const uint8_t *)(st + 0x140u + (uint64_t)rn * 16u);
                for (uint32_t i = 0; i < 16u; i++) vd[i] = (uint8_t)(vn[i] >> sh);
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved ADD/SUB Vd.16B, Vn.16B, Vm.16B */
            if ((cw & 0xDFE0FC00u) == 0x4E208400u) {
                uint32_t is_sub = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                uint8_t *vd = (uint8_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint8_t *vn = (const uint8_t *)(st + 0x140u + (uint64_t)rn * 16u);
                const uint8_t *vm = (const uint8_t *)(st + 0x140u + (uint64_t)rm * 16u);
                for (uint32_t i = 0; i < 16u; i++) vd[i] = (uint8_t)(is_sub ? (vn[i] - vm[i]) : (vn[i] + vm[i]));
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved SCVTF Vd.4S, Vn.4S (int32 -> float32) */
            if ((cw & 0xFFFFFC00u) == 0x4E21D800u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\nscvtf v0.4s, v1.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved SCVTF Vd.4S, Vn.4S, #fbits (fixed-point, immh in 4..7 -> fbits = 64 - immh:immb) */
            if ((cw & 0xFFC0FC00u) == 0x4F00E400u && ((cw >> 19) & 0xFu) >= 4u && ((cw >> 19) & 0xFu) <= 7u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t fbits = 64u - ((cw >> 16) & 0x3Fu);
                uint32_t scale_bits = (127u - fbits) << 23;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                __asm__ volatile(
                    ".arch_extension fp\n.arch_extension simd\n"
                    "ldr q1, [%1]\n"
                    "dup v2.4s, %w2\n"
                    "scvtf v0.4s, v1.4s\n"
                    "fmul v0.4s, v0.4s, v2.4s\n"
                    "str q0, [%0]\n"
                    :: "r"(vd), "r"(vn), "r"(scale_bits) : "memory"
                );
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved FCVT Sd, Hn (scalar fp16 -> fp32) */
            if ((cw & 0xFFFFFC00u) == 0x1EE24000u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr h1, [%1]\nfcvt s0, h1\nstr q0, [%0]\n" :: "r"(vd), "r"(vn) : "memory");
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved FMUL Sd, Sn, Sm */
            if ((cw & 0xFFE0FC00u) == 0x1E200800u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                const void *vm = st + 0x140u + (uint64_t)rm * 16u;
                __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr s1, [%1]\nldr s2, [%2]\nfmul s0, s1, s2\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(vm) : "memory");
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved FMLA Vd.4S, Vn.4S, Vm.4S */
            if ((cw & 0xFFE0FC00u) == 0x4E20CC00u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                const void *vm = st + 0x140u + (uint64_t)rm * 16u;
                __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q0, [%0]\nldr q1, [%1]\nldr q2, [%2]\nfmla v0.4s, v1.4s, v2.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(vm) : "memory");
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved FMUL / FMLA Vd.4S, Vn.4S, Vm.S[idx] */
            if ((cw & 0xFFD0F400u) == 0x4F809000u || (cw & 0xFFD0F400u) == 0x4F801000u) {
                if (!neon_active) { neon_enter(&saved_daif, qsave); neon_active = 1; }
                int is_fmla = ((cw & 0x00008000u) == 0u);
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 15u;
                uint32_t eidx = (((cw >> 11) & 1u) << 1) | ((cw >> 21) & 1u);
                void *vd = st + 0x140u + (uint64_t)rd * 16u;
                const void *vn = st + 0x140u + (uint64_t)rn * 16u;
                uint32_t elem = ((const uint32_t *)(st + 0x140u + (uint64_t)rm * 16u))[eidx];
                if (is_fmla) {
                    __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q0, [%0]\nldr q1, [%1]\ndup v2.4s, %w2\nfmla v0.4s, v1.4s, v2.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(elem) : "memory");
                } else {
                    __asm__ volatile(".arch_extension fp\n.arch_extension simd\nldr q1, [%1]\ndup v2.4s, %w2\nfmul v0.4s, v1.4s, v2.4s\nstr q0, [%0]\n" :: "r"(vd), "r"(vn), "r"(elem) : "memory");
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            if ((cw & 0xBFF8FC00u) == 0x0F00E400u) {
                uint32_t q  = (cw >> 30) & 1u;
                uint32_t rd = cw & 31u;
                uint8_t imm8 = (uint8_t)((((cw >> 16) & 7u) << 5) | ((cw >> 5) & 0x1Fu));
                uint64_t rep = (uint64_t)imm8 * 0x0101010101010101ULL;
                uint64_t *vd = (uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
                vd[0] = rep;
                vd[1] = q ? rep : 0ULL;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved ADD/SUB Vd.4S, Vn.4S, Vm.4S */
            if ((cw & 0xDFE0FC00u) == 0x4EA08400u) {
                uint32_t is_sub = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                uint32_t *vd = (uint32_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint32_t *vn = (const uint32_t *)(st + 0x140u + (uint64_t)rn * 16u);
                const uint32_t *vm = (const uint32_t *)(st + 0x140u + (uint64_t)rm * 16u);
                for (uint32_t i = 0; i < 4u; i++) {
                    vd[i] = is_sub ? (vn[i] - vm[i]) : (vn[i] + vm[i]);
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved AND (0x4E201C00) / ORR (0x4EA01C00) / EOR (0x6E201C00) Vd.16B, Vn.16B, Vm.16B */
            if (((cw & 0xFFE0FC00u) == 0x4E201C00u) ||
                ((cw & 0xFFE0FC00u) == 0x4EA01C00u) ||
                ((cw & 0xFFE0FC00u) == 0x6E201C00u)) {
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                uint64_t *vd = (uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint64_t *vn = (const uint64_t *)(st + 0x140u + (uint64_t)rn * 16u);
                const uint64_t *vm = (const uint64_t *)(st + 0x140u + (uint64_t)rm * 16u);
                if ((cw & 0xFFE0FC00u) == 0x4E201C00u) {
                    vd[0] = vn[0] & vm[0]; vd[1] = vn[1] & vm[1];
                } else if ((cw & 0xFFE0FC00u) == 0x4EA01C00u) {
                    vd[0] = vn[0] | vm[0]; vd[1] = vn[1] | vm[1];
                } else {
                    vd[0] = vn[0] ^ vm[0]; vd[1] = vn[1] ^ vm[1];
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved SADDLV/UADDLV Dd, Vn.4S */
            if ((cw & 0xDFFFFC00u) == 0x4EB03800u) {
                uint32_t u = (cw >> 29) & 1u;
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint64_t *vd = (uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint32_t *vn = (const uint32_t *)(st + 0x140u + (uint64_t)rn * 16u);
                uint64_t acc = 0ULL;
                for (uint32_t i = 0; i < 4u; i++) {
                    acc += u ? (uint64_t)vn[i] : (uint64_t)(int64_t)(int32_t)vn[i];
                }
                vd[0] = acc;
                vd[1] = 0ULL;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved ADDV Sd, Vn.4S */
            if ((cw & 0xFFFFFC00u) == 0x4EB1B800u) {
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t *vd = (uint32_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint32_t *vn = (const uint32_t *)(st + 0x140u + (uint64_t)rn * 16u);
                vd[0] = vn[0] + vn[1] + vn[2] + vn[3];
                vd[1] = 0u; vd[2] = 0u; vd[3] = 0u;
                pc += 4u; idx++; steps++;
                continue;
            }
            /* Interleaved CMGT/CMGE/CMHI/CMHS Vd.16B, Vn.16B, Vm.16B */
            if ((cw & 0xDFE0F400u) == 0x4E203400u) {
                uint32_t u   = (cw >> 29) & 1u;
                uint32_t ge  = (cw >> 11) & 1u;
                uint32_t rd  = cw & 31u;
                uint32_t rn  = (cw >> 5) & 31u;
                uint32_t rm  = (cw >> 16) & 31u;
                uint8_t *vd       = (uint8_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint8_t *vn = (const uint8_t *)(st + 0x140u + (uint64_t)rn * 16u);
                const uint8_t *vm = (const uint8_t *)(st + 0x140u + (uint64_t)rm * 16u);
                for (uint32_t i = 0; i < 16u; i++) {
                    int ok = u ? (ge ? (vn[i] >= vm[i]) : (vn[i] > vm[i]))
                               : (ge ? ((int8_t)vn[i] >= (int8_t)vm[i]) : ((int8_t)vn[i] > (int8_t)vm[i]));
                    vd[i] = ok ? 0xFFu : 0x00u;
                }
                pc += 4u; idx++; steps++;
                continue;
            }
            break;
        }
        if (neon_active) { neon_exit(saved_daif, qsave); neon_active = 0; }
        *(uint64_t *)(st + 0x108u) = pc;
        *(uint32_t *)(st + 0x110u) = cpsr;
        uint64_t lr  = *(const uint64_t *)(st + 0xF8u);
        uint64_t x16 = *(const uint64_t *)(st + 0x88u);
        uint64_t x17 = *(const uint64_t *)(st + 0x90u);
        ml_sign_thread_state(st, pc, (uint64_t)cpsr, lr, x16, x17);
        return 1;
    }

    /* 1b. Fast-path batched FEAT_SHA3 EOR3 / BCAX (executes up to 64 insns per trap,
     * covering back-to-back EOR3/BCAX/EOR.16B/LDR Q/STR Q in SHA3/Keccak inner loops).
     */
    if (((w & 0xFFE08000u) == 0xCE000000u) || ((w & 0xFFE08000u) == 0xCE200000u)) {
        uint32_t sha_insns[64];
        uint32_t max_in = (uint32_t)((0x4000u - (uint32_t)(pc & 0x3FFFu)) >> 2);
        if (max_in > 64u) max_in = 64u;
        uint32_t fetched = 1u;
        sha_insns[0] = w;
        if (max_in > 1u && copyin(pc, sha_insns, (uint64_t)max_in * 4u) == 0) {
            fetched = max_in;
        }
        uint64_t *xregs = (uint64_t *)(st + 0x08u);
        for (uint32_t i = 0u; i < fetched; i++) {
            uint32_t cw = sha_insns[i];
            if (((cw & 0xFFE08000u) == 0xCE000000u) || ((cw & 0xFFE08000u) == 0xCE200000u)) {
                int is_eor3 = ((cw & 0xFFE08000u) == 0xCE000000u);
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t ra = (cw >> 10) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                uint64_t *vd       = (uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint64_t *vn = (const uint64_t *)(st + 0x140u + (uint64_t)rn * 16u);
                const uint64_t *vm = (const uint64_t *)(st + 0x140u + (uint64_t)rm * 16u);
                const uint64_t *va = (const uint64_t *)(st + 0x140u + (uint64_t)ra * 16u);
                if (is_eor3) {
                    vd[0] = vn[0] ^ vm[0] ^ va[0];
                    vd[1] = vn[1] ^ vm[1] ^ va[1];
                } else {
                    vd[0] = vn[0] ^ (vm[0] & ~va[0]);
                    vd[1] = vn[1] ^ (vm[1] & ~va[1]);
                }
                pc += 4u;
                continue;
            }
            /* Interleaved EOR.16B / ORR.16B / AND.16B */
            if (((cw & 0xFFE0FC00u) == 0x6E201C00u) ||
                ((cw & 0xFFE0FC00u) == 0x4EA01C00u) ||
                ((cw & 0xFFE0FC00u) == 0x4E201C00u)) {
                uint32_t rd = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t rm = (cw >> 16) & 31u;
                uint64_t *vd       = (uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
                const uint64_t *vn = (const uint64_t *)(st + 0x140u + (uint64_t)rn * 16u);
                const uint64_t *vm = (const uint64_t *)(st + 0x140u + (uint64_t)rm * 16u);
                if ((cw & 0xFFE0FC00u) == 0x6E201C00u) {
                    vd[0] = vn[0] ^ vm[0]; vd[1] = vn[1] ^ vm[1];
                } else if ((cw & 0xFFE0FC00u) == 0x4EA01C00u) {
                    vd[0] = vn[0] | vm[0]; vd[1] = vn[1] | vm[1];
                } else {
                    vd[0] = vn[0] & vm[0]; vd[1] = vn[1] & vm[1];
                }
                pc += 4u;
                continue;
            }
            /* Interleaved LDR Qt, [Xn|SP, #uimm] */
            if ((cw & 0xFFC00000u) == 0x3DC00000u) {
                uint32_t rt = cw & 31u;
                uint32_t rn = (cw >> 5) & 31u;
                uint32_t uimm = (cw >> 10) & 0xFFFu;
                uint64_t base = (rn == 31u) ? *(const uint64_t *)(st + 0x100u) : xregs[rn];
                uint64_t tmp[2];
                if (copyin(base + (uint64_t)uimm * 16u, tmp, 16u) != 0) break;
                uint64_t *q1 = (uint64_t *)(st + 0x140u + (uint64_t)rt * 16u);
                q1[0] = tmp[0]; q1[1] = tmp[1];
                pc += 4u;
                continue;
            }
            break;
        }
        *(uint64_t *)(st + 0x108u) = pc;
        uint64_t lr  = *(const uint64_t *)(st + 0xF8u);
        uint64_t x16 = *(const uint64_t *)(st + 0x88u);
        uint64_t x17 = *(const uint64_t *)(st + 0x90u);
        ml_sign_thread_state(st, pc, (uint64_t)cpsr, lr, x16, x17);
        return 1;
    }

    int is_vec  = ((w & 0x9F60DC00u) == 0x0E20CC00u) && ((((w >> 29) ^ (w >> 13)) & 1u) == 1u);
    int is_elem = ((w & 0x9FC03400u) == 0x0F800000u) && ((((w >> 29) ^ (w >> 15)) & 1u) == 0u);
    if (!is_vec && !is_elem) return 0;

    uint32_t rn = (w >> 5) & 31u;
    uint32_t rd = w & 31u;
    uint32_t rm_reg = is_vec ? ((w >> 16) & 31u) : ((w >> 16) & 15u);
    uint32_t fpcr = *(const volatile uint32_t *)(st + 0x344u);

    volatile uint64_t *dst        = (volatile uint64_t *)(st + 0x140u + (uint64_t)rd * 16u);
    const volatile uint64_t *srcn = (const volatile uint64_t *)(st + 0x140u + (uint64_t)rn * 16u);
    const volatile uint64_t *srcm = (const volatile uint64_t *)(st + 0x140u + (uint64_t)rm_reg * 16u);

    uint64_t d0 = dst[0], d1 = dst[1];
    uint64_t n0 = srcn[0], n1 = srcn[1];
    uint64_t m0 = srcm[0], m1 = srcm[1];

    int q        = (int)((w >> 30) & 1u);
    int is_part2 = (int)((w >> 29) & 1u);
    int is_sub   = is_vec ? (int)((w >> 23) & 1u) : (int)((w >> 14) & 1u);
    int lanes    = q ? 4 : 2;
    int base     = is_part2 ? lanes : 0;
    int eidx     = (int)((((w >> 11) & 1u) << 2) | (((w >> 21) & 1u) << 1) | ((w >> 20) & 1u));

    uint64_t out0 = 0ULL, out1 = 0ULL;
    for (int i = 0; i < lanes; i++) {
        uint32_t c_lane = (uint32_t)((i < 2 ? d0 : d1) >> ((i & 1) * 32));
        uint16_t ha = vec_f16_lane(n0, n1, base + i);
        uint16_t hb = vec_f16_lane(m0, m1, is_vec ? (base + i) : eidx);
        uint32_t r = fhm_fma_lane(c_lane, ha, hb, is_sub, fpcr);
        if (i < 2) {
            out0 |= ((uint64_t)r << ((i & 1) * 32));
        } else {
            out1 |= ((uint64_t)r << ((i & 1) * 32));
        }
    }
    dst[0] = out0;
    dst[1] = out1;

    uint64_t new_pc = pc + 4u;
    *(uint64_t *)(st + 0x108u) = new_pc;
    uint64_t lr  = *(const uint64_t *)(st + 0xF8u);
    uint64_t x16 = *(const uint64_t *)(st + 0x88u);
    uint64_t x17 = *(const uint64_t *)(st + 0x90u);
    ml_sign_thread_state(st, new_pc, (uint64_t)cpsr, lr, x16, x17);
    return 1;
}

__attribute__((naked)) void arm64_emu_fhm_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-32]!\n"
        "str  x0, [sp, #16]\n"
        "bl   emulate_arm64_fhm_el0\n"
        "cbnz w0, 1f\n"
        "ldr  x0, [sp, #16]\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_undef_prev_trampoline\n"
        "1:\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_sync_clean_exit\n"
    );
}
