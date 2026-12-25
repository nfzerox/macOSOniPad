/*
 * rosetta_emit_hook.c — ARMv8.3-A zero-trap Rosetta 2 instruction emitter hook
 *
 * Injected into libRosettaRuntime and libRosettaAot.dylib __TEXT padding to
 * intercept emit_insn(CodeBuffer *buf, uint32_t insn) and lower Apple M1+
 * (ARMv8.4/v8.5) instructions absent on ARMv8.3-A directly to native ARMv8.3-A
 * sequences at translation time:
 *   - FEAT_FlagM:  CFINV, RMIF, SETF8, SETF16
 *   - FEAT_FlagM2: AXFLAG (inline V==0 ordered fast-path; V==1 NaN falls back
 *                  to trapping AXFLAG so EL1 axflag_step_nan_pf supplies PF)
 *   - FEAT_LRCPC2: LDAPUR{B,H,,SB,SH,SW}, STLUR{B,H,} -> LDUR/STUR + DMB ISH
 *
 * All temporary registers (x25/x26/x27) are saved/restored on Rosetta's native
 * ARM64 stack (sp; x86 RSP lives in x4), guaranteeing zero register clobbering
 * for every possible source register rn in 0..31.
 */

#include <stdint.h>

extern void emit_raw(void *buf, uint32_t insn);

void rosetta_emit_hook(void *buf, uint32_t w) {
    /* 1. CFINV (0xD500401F): flip NZCV.C (bit 29) */
    if (w == 0xD500401Fu) {
        emit_raw(buf, 0xF81F0FFAu); /* str  x26, [sp, #-16]! */
        emit_raw(buf, 0xD53B421Au); /* mrs  x26, NZCV */
        emit_raw(buf, 0xD263035Au); /* eor  x26, x26, #0x20000000 */
        emit_raw(buf, 0xD51B421Au); /* msr  NZCV, x26 */
        emit_raw(buf, 0xF84107FAu); /* ldr  x26, [sp], #16 */
        return;
    }

    /* 2. AXFLAG (0xD500405F): inline ordered fast-path (V==0 -> NZCV &= 0x60000000),
     *    fall back to EL1 axflag only when V==1 (NaN) so bit 26 (x86 PF) is supplied. */
    if (w == 0xD500405Fu) {
        emit_raw(buf, 0x540000E6u); /* b.vs +28 (axflag) */
        emit_raw(buf, 0xF81F0FFAu); /* str  x26, [sp, #-16]! */
        emit_raw(buf, 0xD53B421Au); /* mrs  x26, NZCV */
        emit_raw(buf, 0x9263075Au); /* and  x26, x26, #0x60000000 */
        emit_raw(buf, 0xD51B421Au); /* msr  NZCV, x26 */
        emit_raw(buf, 0xF84107FAu); /* ldr  x26, [sp], #16 */
        emit_raw(buf, 0x14000002u); /* b    +8 (done) */
        emit_raw(buf, 0xD500405Fu); /* axflag (V==1 NaN path only) */
        return;
    }

    /* 3. RMIF Xn, #shift6, #mask4 ((w & 0xFFE07C10) == 0xBA000400) */
    if ((w & 0xFFE07C10u) == 0xBA000400u) {
        uint32_t rn = (w >> 5) & 31u;
        uint32_t shift = (w >> 15) & 63u;
        uint32_t mask = w & 15u;
        if (mask == 0u) return;
        emit_raw(buf, 0xA9BF6FFAu); /* stp  x26, x27, [sp, #-16]! */
        if (rn == 31u) {
            emit_raw(buf, 0xD280001Au); /* mov x26, #0 */
        } else if (shift == 0u) {
            emit_raw(buf, 0xAA0003FAu | (rn << 16)); /* mov x26, xN */
        } else {
            emit_raw(buf, 0x93C0001Au | (rn << 16) | (shift << 10) | (rn << 5)); /* ror x26, xN, #shift */
        }
        emit_raw(buf, 0xD53B421Bu); /* mrs  x27, NZCV */
        emit_raw(buf, 0xD3648F5Au); /* lsl  x26, x26, #28 */
        emit_raw(buf, 0xCA1B035Au); /* eor  x26, x26, x27 */
        emit_raw(buf, 0x52A0001Bu | ((mask << 12) << 5)); /* movz w27, #(mask<<12), lsl #16 */
        emit_raw(buf, 0x8A1B035Au); /* and  x26, x26, x27 */
        emit_raw(buf, 0xD53B421Bu); /* mrs  x27, NZCV */
        emit_raw(buf, 0xCA1A037Bu); /* eor  x27, x27, x26 */
        emit_raw(buf, 0xD51B421Bu); /* msr  NZCV, x27 */
        emit_raw(buf, 0xA8C16FFAu); /* ldp  x26, x27, [sp], #16 */
        return;
    }

    /* 4. SETF8 / SETF16 Wn ((w & 0xFFFFBC1F) == 0x3A00080D) */
    if ((w & 0xFFFFBC1Fu) == 0x3A00080Du) {
        uint32_t rn = (w >> 5) & 31u;
        uint32_t is16 = (w >> 14) & 1u;
        uint32_t bits = is16 ? 16u : 8u;
        emit_raw(buf, 0xA9BE6BF9u); /* stp  x25, x26, [sp, #-32]! */
        emit_raw(buf, 0xF9000BFBu); /* str  x27, [sp, #16] */
        if (rn == 31u) {
            emit_raw(buf, 0x52800019u); /* mov w25, #0 */
        } else {
            emit_raw(buf, 0x2A0003F9u | (rn << 16)); /* mov w25, wN */
        }
        emit_raw(buf, 0xD53B421Bu); /* mrs  x27, NZCV */
        emit_raw(buf, 0x1203037Bu); /* and  w27, w27, #0x20000000 (preserve C) */
        emit_raw(buf, 0x5300033Au | ((bits - 1u) << 16) | (bits << 10)); /* ubfx w26, w25, #(bits-1), #2 */
        emit_raw(buf, 0x4A5A075Au); /* eor  w26, w26, w26, lsr #1 */
        emit_raw(buf, 0x3304035Bu); /* bfi  w27, w26, #28, #1 (V) */
        emit_raw(buf, 0x5300033Au | (bits << 16) | ((bits - 1u) << 10)); /* lsl w26, w25, #(32-bits) */
        emit_raw(buf, 0x6B1F035Fu); /* cmp  w26, wzr (sets HW N, Z) */
        emit_raw(buf, 0xD53B421Au); /* mrs  x26, NZCV */
        emit_raw(buf, 0x1202075Au); /* and  w26, w26, #0xC0000000 (N, Z) */
        emit_raw(buf, 0x2A1A037Bu); /* orr  w27, w27, w26 */
        emit_raw(buf, 0xD51B421Bu); /* msr  NZCV, x27 */
        emit_raw(buf, 0xF9400BFBu); /* ldr  x27, [sp, #16] */
        emit_raw(buf, 0xA8C26BF9u); /* ldp  x25, x26, [sp], #32 */
        return;
    }

    /* 5. FEAT_LRCPC2: LDAPUR / STLUR ((w & 0x3F200C00) == 0x19000000) */
    if ((w & 0x3F200C00u) == 0x19000000u) {
        uint32_t size = w >> 30;
        uint32_t opc = (w >> 22) & 3u;
        if (!((size == 3u && opc >= 2u) || (size == 2u && opc == 3u))) {
            uint32_t ldur_stur = w ^ 0x21000000u;
            if (opc == 0u) {
                emit_raw(buf, 0xD5033BBFu); /* dmb ish */
                emit_raw(buf, ldur_stur);
                emit_raw(buf, 0xD5033BBFu); /* dmb ish */
            } else {
                emit_raw(buf, ldur_stur);
                emit_raw(buf, 0xD5033BBFu); /* dmb ish */
            }
            return;
        }
    }

    /* 6. FEAT_FRINTTS scalar FRINT32Z/X, FRINT64Z/X ((w & 0xFFBE7C00) == 0x1E284000):
     *    When |x| is strictly below the signed 32/64-bit overflow threshold (and
     *    finite/non-NaN), hardware FRINTZ/FRINTI is 100% bit-exact in 1 cycle.
     *    Saves & restores NZCV so x86 RFLAGS remain untouched; overflows/NaNs
     *    fall through to the original FRINT32/64 instruction (EL1 exact path). */
    if ((w & 0xFFBE7C00u) == 0x1E284000u) {
        uint32_t is_f64   = (w >> 22) & 1u;
        uint32_t is_64    = (w >> 16) & 1u;
        uint32_t is_exact = (w >> 15) & 1u;
        uint32_t rn       = (w >> 5) & 31u;
        uint32_t rd       = w & 31u;
        /* For exact (rounding) mode, |x| = 2^(N-1)-0.5 can round up to 2^(N-1)
         * (overflow), so use threshold exp < bias + (N-2). For truncate-toward-zero
         * (Z), |x| < 2^(N-1) never overflows, so exp < bias + (N-1). */
        uint32_t bias   = is_f64 ? 1023u : 127u;
        uint32_t lim    = (is_64 ? 63u : 31u) - is_exact;
        uint32_t thresh = bias + lim;
        uint32_t frint  = (is_f64 ? 0x1E60C000u : 0x1E20C000u)
                        | (is_exact ? 0x00070000u : 0x00050000u)
                        | (rn << 5) | rd;
        emit_raw(buf, 0xA9BF6FFAu); /* stp  x26, x27, [sp, #-16]! */
        emit_raw(buf, 0xD53B421Bu); /* mrs  x27, NZCV */
        if (is_f64) {
            emit_raw(buf, 0x9E66001Au | (rn << 5));            /* fmov x26, dN */
            emit_raw(buf, 0xD374FB5Au);                        /* ubfx x26, x26, #52, #11 */
            emit_raw(buf, 0xF100035Fu | (thresh << 10));       /* cmp  x26, #thresh */
        } else {
            emit_raw(buf, 0x1E26001Au | (rn << 5));            /* fmov w26, sN */
            emit_raw(buf, 0x53177B5Au);                        /* ubfx w26, w26, #23, #8 */
            emit_raw(buf, 0x7100035Fu | (thresh << 10));       /* cmp  w26, #thresh */
        }
        emit_raw(buf, 0x54000062u); /* b.hs +12 (slow path) */
        emit_raw(buf, frint);       /* frintz/frinti dD, dN (or sD, sN) */
        emit_raw(buf, 0x14000003u); /* b    +12 (done) */
        emit_raw(buf, 0xD51B421Bu); /* msr  NZCV, x27 */
        emit_raw(buf, w);           /* original frint32/64z/x (overflow/NaN only) */
        emit_raw(buf, 0xD51B421Bu); /* msr  NZCV, x27 */
        emit_raw(buf, 0xA8C16FFAu); /* ldp  x26, x27, [sp], #16 */
        return;
    }

    /* 7. FRECPE / FRSQRTE (scalar F32 and vector 4S):
     *    Apple M1+ sets FPCR.AH (FEAT_AFP) which gives hardware FRECPE/FRSQRTE
     *    12-bit x86 SSE precision (1/4096). ARMv8.3-A lacks FPCR.AH so hardware
     *    FRECPE/FRSQRTE only achieves 8-bit precision (~0.004), failing tight
     *    tolerance checks such as MobileNet Softmax/BatchNorm (1e-5). Append
     *    one 2-cycle Newton-Raphson step (FRECPS/FRSQRTS + FMUL -> 16-bit). */
    if ((w & 0xCFFFFC00u) == 0x4EA1D800u) {
        uint32_t is_rsqrt = (w >> 29) & 1u;
        uint32_t is_scal  = (w >> 28) & 1u;
        uint32_t rn       = (w >> 5) & 31u;
        uint32_t rd       = w & 31u;
        if (rn < 30u && rd < 30u) {
            emit_raw(buf, 0xADBF7FFEu); /* stp q30, q31, [sp, #-32]! */
            if (!is_rsqrt) {
                if (is_scal) {
                    emit_raw(buf, 0x5EA1D81Eu | (rn << 5)); /* frecpe s30, sN */
                    emit_raw(buf, 0x5E3EFC1Fu | (rn << 5)); /* frecps s31, sN, s30 */
                    emit_raw(buf, 0x1E3F0BC0u | rd);        /* fmul   sD, s30, s31 */
                } else {
                    emit_raw(buf, 0x4EA1D81Eu | (rn << 5)); /* frecpe v30.4s, vN.4s */
                    emit_raw(buf, 0x4E3EFC1Fu | (rn << 5)); /* frecps v31.4s, vN.4s, v30.4s */
                    emit_raw(buf, 0x6E3FDFC0u | rd);        /* fmul   vD.4s, v30.4s, v31.4s */
                }
            } else {
                if (is_scal) {
                    emit_raw(buf, 0x7EA1D81Eu | (rn << 5)); /* frsqrte s30, sN */
                    emit_raw(buf, 0x1E3E0BDFu);             /* fmul    s31, s30, s30 */
                    emit_raw(buf, 0x5EBFFC1Fu | (rn << 5)); /* frsqrts s31, sN, s31 */
                    emit_raw(buf, 0x1E3F0BC0u | rd);        /* fmul    sD, s30, s31 */
                } else {
                    emit_raw(buf, 0x6EA1D81Eu | (rn << 5)); /* frsqrte v30.4s, vN.4s */
                    emit_raw(buf, 0x6E3EDFDFu);             /* fmul    v31.4s, v30.4s, v30.4s */
                    emit_raw(buf, 0x4EBFFC1Fu | (rn << 5)); /* frsqrts v31.4s, vN.4s, v31.4s */
                    emit_raw(buf, 0x6E3FDFC0u | rd);        /* fmul    vD.4s, v30.4s, v31.4s */
                }
            }
            emit_raw(buf, 0xACC17FFEu); /* ldp q30, q31, [sp], #32 */
            return;
        }
    }

    /* 8. Scalar FMAX / FMIN (F32 & F64): ((w & 0xFFA0EC00) == 0x1E204800)
     *    Apple M1+ sets FPCR.AH (FEAT_AFP) so FMAX/FMIN return Rm (second
     *    operand) whenever either operand is NaN or both are +/-0.0 (matching
     *    x86 MAXSS/MAXSD/MINSS/MINSD, which Clang emits for fmax/fmin).
     *    Without FPCR.AH, ARMv8.3-A FMAX/FMIN propagate NaN, breaking AppKit
     *    NSWindowResolvedScaleFactor (fmax(NaN, 2.0) -> NaN). */
    if ((w & 0xFFA0EC00u) == 0x1E204800u) {
        uint32_t is_f64 = (w >> 22) & 1u;
        uint32_t rm     = (w >> 16) & 31u;
        uint32_t is_min = (w >> 12) & 1u;
        uint32_t rn     = (w >> 5) & 31u;
        uint32_t rd     = w & 31u;
        uint32_t ftype  = is_f64 ? 0x00400000u : 0u;
        uint32_t cond   = is_min ? 4u : 12u; /* mi (Rn < Rm) / gt (Rn > Rm) */
        emit_raw(buf, 0xF81F0FFAu); /* str   x26, [sp, #-16]! */
        emit_raw(buf, 0xD53B421Au); /* mrs   x26, NZCV */
        emit_raw(buf, 0x1E202000u | ftype | (rm << 16) | (rn << 5)); /* fcmp s/dN, s/dM */
        emit_raw(buf, 0x1E200C00u | ftype | (rm << 16) | (cond << 12) | (rn << 5) | rd); /* fcsel */
        emit_raw(buf, 0xD51B421Au); /* msr   NZCV, x26 */
        emit_raw(buf, 0xF84107FAu); /* ldr   x26, [sp], #16 */
        return;
    }

    /* 9. Vector FMAX / FMIN (2S, 4S, 2D): ((w & 0xBF20FC00) == 0x0E20F400)
     *    Same FPCR.AH NaN/signed-zero semantics for packed SSE MINPS/MAXPS/
     *    MINPD/MAXPD using branchless FCMGT + BSL (zero NZCV clobber). */
    if ((w & 0xBF20FC00u) == 0x0E20F400u) {
        uint32_t q      = (w >> 30) & 1u;
        uint32_t is_min = (w >> 23) & 1u;
        uint32_t sz     = (w >> 22) & 1u;
        if (!(q == 0u && sz == 1u)) {
            uint32_t rm = (w >> 16) & 31u;
            uint32_t rn = (w >> 5) & 31u;
            uint32_t rd = w & 31u;
            uint32_t tmp = 31u;
            while (tmp == rn || tmp == rm || tmp == rd) tmp--;
            uint32_t cmp_rn = is_min ? rm : rn;
            uint32_t cmp_rm = is_min ? rn : rm;
            emit_raw(buf, 0x3C9F0FE0u | tmp); /* str qT, [sp, #-16]! */
            emit_raw(buf, 0x2EA0E400u | (q << 30) | (sz << 22) | (cmp_rm << 16) | (cmp_rn << 5) | tmp); /* fcmgt */
            emit_raw(buf, 0x2E601C00u | (q << 30) | (rm << 16) | (rn << 5) | tmp); /* bsl vT, vN, vM */
            emit_raw(buf, 0x0EA01C00u | (q << 30) | (tmp << 16) | (tmp << 5) | rd); /* mov vD, vT */
            emit_raw(buf, 0x3CC107E0u | tmp); /* ldr qT, [sp], #16 */
            return;
        }
    }

    emit_raw(buf, w);
}
