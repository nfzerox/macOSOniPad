/*
 * softreboot_cave.c — Zero-DFU EL1 XNU Soft-Reboot & Panic Auto-Recovery.
 *
 * ONLY compiled and linked into the kernelcache when MACOSONIPAD_DEBUG_HOTRELOAD=1
 * and MACOSONIPAD_SOFTREBOOT=1 (strictly disabled in release/public builds).
 *
 * On Apple Silicon (A12+), SCTLR_EL1.M is hardware-latched to 1 once enabled on
 * a core. Rather than attempting to clear SCTLR_EL1.M in software, we use Apple's
 * native hardware core power-cycle path:
 *   1. Park all secondary CPUs via cpu_xcall -> arm64_prepare_for_sleep(0) (core PD)
 *   2. Arm carveout + 0x180 = { KEXEC_MAGIC, target_mpidr, use_region_b }
 *   3. Wake target secondary CPU via AppleARMCPU::startCPU() -> ApplePMGR::enableCPUCore()
 *   4. Power down the triggering CPU via arm64_prepare_for_sleep(0)
 *   5. Target CPU boots from cold hardware reset into ResetHandler (SCTLR_EL1.M == 0!),
 *      where kexec_reset_hook branches straight to PIC kexec_trampoline_phys.
 *   6. Trampoline waits 20 ms for triggering CPU to power down, flushes D-cache,
 *      masks AIC, PMGR-quiesces DMA/coprocessors, restores boot_args + DeviceTree +
 *      Region B (or Region A fallback), invalidates I-cache, and jumps to XNU _start!
 *
 * Carveout layout (160 MiB at top of DRAM, hidden via boot_args->memSize):
 *   +0x00000000 .. +0x00000FFF : struct kexec_hdr + build-time HW MMIO table + arm mailbox (+0x180)
 *   +0x00001000 .. +0x00003FFF : PIC EL1 kexec trampoline (runs with MMU OFF, VA == PA)
 *   +0x00004000 .. +0x0000BFFF : Reserved (formerly identity L1/L2)
 *   +0x0000C000 .. +0x0000FFFF : Pristine boot_args backup (4 KiB, memSize shrunk)
 *   +0x00010000 .. +0x0007FFFF : Pristine DeviceTree backup (up to 448 KiB)
 *   +0x00080000 .. +0x04FFFFFF : Region A (known-good unrebased KC, up to 79.5 MiB)
 *   +0x05000000 .. +0x09FFFFFF : Region B (staged candidate KC, up to 80 MiB)
 */

#include <stdint.h>
#include <stddef.h>

#define KEXEC_MAGIC           0x534F465452454254ULL /* "SOFTREBT" */
#define KEXEC_CARVEOUT_SIZE   0x0A000000ULL         /* 160 MiB */
#define KEXEC_TRAMP_OFF       0x00001000ULL
#define KEXEC_BA_BACKUP_OFF   0x0000C000ULL
#define KEXEC_DT_BACKUP_OFF   0x00010000ULL
#define KEXEC_DT_MAX_LEN      0x00070000ULL         /* 448 KiB */
#define KEXEC_REGION_A_OFF    0x00080000ULL         /* 79.5 MiB */
#define KEXEC_REGION_B_OFF    0x05000000ULL         /* 80 MiB */
#define KEXEC_MAX_PMGR_PS     32U

#ifndef KEXEC_HOOK_MINUS_START
#define KEXEC_HOOK_MINUS_START 0ULL
#endif
#ifndef KEXEC_START_MINUS_BASE
#define KEXEC_START_MINUS_BASE 0ULL
#endif
#ifndef KEXEC_PE_BOOTARGS_OFF
#define KEXEC_PE_BOOTARGS_OFF 0xA0ULL
#endif

extern char k_start_first_cpu[];
extern char k_reset_resume[];
extern char k_PE_state[];
extern char k_pe_halt_resume[];
extern char k_cpu_data_entries[];
extern int k_cpu_xcall(int cpu_num, void *fn, void *param);
extern void k_arm64_prepare_for_sleep(uint64_t deep_sleep);
extern void k_apple_arm_cpu_quiesce(void *cpu_obj);
extern int k_apple_arm_cpu_start(void *cpu_obj, uint64_t a1, uint64_t a2);

/*
 * Build-time hardware config table patched into the cave right after compile
 * by kernel_patches.py using exact addresses parsed from devicetree.raw.
 * Layout matches kexec_hdr offsets +0x60 .. +0x17F (288 bytes = 36 u64s).
 */
struct kexec_hw_cfg_s {
    uint64_t uart0_phys;
    uint64_t aic_phys;
    uint64_t cpu_start_phys;
    uint64_t num_pmgr_ps;
    uint64_t pmgr_ps[KEXEC_MAX_PMGR_PS];
};

__attribute__((section(".text"), aligned(8)))
const struct kexec_hw_cfg_s kexec_hw_cfg = { 0 };

/* Patched by kernel_patches.py after port_kexts() with the exact final KC size. */
__attribute__((section(".text"), aligned(8)))
const uint64_t kexec_kc_size_slot = 0;

/* Written with MMU OFF by kexec_start_hook (on both cold & warm boot) so
 * kexec_reset_hook (MMU OFF) can locate carveout_base directly from DRAM. */
__attribute__((section(".text"), aligned(8)))
const uint64_t kexec_carveout_pa_slot = 0;

/*
 * Entry 1: kexec_start_hook — runs at XNU _start with MMU OFF, single core,
 * x0 = boot_args_phys, x30 preserved.
 */
__attribute__((naked)) void kexec_start_hook(void) {
    __asm__ volatile(
        "mov    x19, x0\n"              /* boot_args_phys */
        "mov    x20, x30\n"             /* caller lr */
        "mov    x16, x1\n"              /* warm-boot handoff magic (from kexec_trampoline_phys) */
        "mov    x17, x2\n"              /* warm-boot handoff carveout_base */

        /* x21 = xnu_start_phys = adr(kexec_start_hook) - KEXEC_HOOK_MINUS_START */
        "adr    x21, kexec_start_hook\n"
        "ldr    x1, .Lk_hook_minus_start\n"
        "sub    x21, x21, x1\n"

        /* x22 = kernel_phys_base = xnu_start_phys - KEXEC_START_MINUS_BASE */
        "ldr    x1, .Lk_start_minus_base\n"
        "sub    x22, x21, x1\n"

        /* Read boot_args->virtBase (+0x08), physBase (+0x10), memSize (+0x18) */
        "ldr    x28, [x19, #0x08]\n"    /* virtBase */
        "ldr    x23, [x19, #0x10]\n"    /* physBase */
        "ldr    x24, [x19, #0x18]\n"    /* memSize */

        /* Check if warm boot via explicit register handoff (x16 == KEXEC_MAGIC &&
         * x17 == physBase + memSize). NEVER read [physBase + memSize] on cold boot
         * because on Apple Silicon it immediately abuts AMCC/TZ0 protected DRAM! */
        "ldr    x1, .Lk_magic\n"
        "cmp    x16, x1\n"
        "b.ne   .Lcold_boot\n"
        "add    x25, x23, x24\n"
        "cmp    x17, x25\n"
        "b.ne   .Lcold_boot\n"
        "ldr    x2, [x25, #0x00]\n"
        "cmp    x2, x1\n"
        "b.ne   .Lcold_boot\n"

        /* Warm boot: record carveout_base in this KC's slot, clear arm flag, bump boot_count */
        "adr    x1, kexec_carveout_pa_slot\n"
        "str    x25, [x1]\n"
        "str    xzr, [x25, #0x180]\n"
        "ldr    x3, [x25, #0x50]\n"
        "add    x3, x3, #1\n"
        "str    x3, [x25, #0x50]\n"
        "dsb    sy\n"
        "adr    x1, kexec_hw_cfg\n"
        "ldr    x1, [x1]\n"
        "cbz    x1, .Ldone_start\n"
        "mov    w2, #'['\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'S'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'R'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'+'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #']'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'\\r'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'\\n'\n"
        "str    w2, [x1, #0x20]\n"
        "b      .Ldone_start\n"

    ".Lcold_boot:\n"
        /* Sanity check: memSize >= 1 GiB */
        "mov    x1, #0x40000000\n"
        "cmp    x24, x1\n"
        "b.lo   .Ldone_start\n"

        /* Load exact post-kextport kc_size from kexec_kc_size_slot */
        "adr    x1, kexec_kc_size_slot\n"
        "ldr    x26, [x1]\n"
        "cbz    x26, .Ldone_start\n"
        "ldr    x1, .Lk_max_region_a\n"
        "cmp    x26, x1\n"
        "b.hi   .Ldone_start\n"

        /* carveout_base = (physBase + memSize - 0x0A000000) & ~0xFFFFF */
        "add    x25, x23, x24\n"
        "ldr    x1, .Lk_carveout_sz\n"
        "sub    x25, x25, x1\n"
        "and    x25, x25, #~0xFFFFF\n"

        /* Sanity check: physBase <= kernel_phys_base && kernel_phys_base + kc_size <= carveout_base */
        "cmp    x22, x23\n"
        "b.lo   .Ldone_start\n"
        "add    x1, x22, x26\n"
        "cmp    x1, x25\n"
        "b.hi   .Ldone_start\n"

        /* Shrink boot_args->memSize = carveout_base - physBase BEFORE snapshotting boot_args! */
        "sub    x1, x25, x23\n"
        "str    x1, [x19, #0x18]\n"
        "dsb    sy\n"

        /* Record carveout_base in this KC's slot for kexec_reset_hook (MMU OFF) */
        "adr    x1, kexec_carveout_pa_slot\n"
        "str    x25, [x1]\n"
        "dsb    sy\n"

        /* Zero 4 KiB header at carveout_base */
        "mov    x2, x25\n"
        "add    x3, x25, #0x1000\n"
    "1:\n"
        "stp    xzr, xzr, [x2], #16\n"
        "cmp    x2, x3\n"
        "b.lo   1b\n"

        /* Snapshot boot_args (4 KiB) -> carveout_base + 0xC000 */
        "mov    x2, x19\n"
        "add    x3, x25, #0xC000\n"
        "mov    x5, #256\n"
    "10:\n"
        "ldp    x6, x7, [x2], #16\n"
        "stp    x6, x7, [x3], #16\n"
        "subs   x5, x5, #1\n"
        "b.ne   10b\n"

        /* Snapshot DeviceTree (dtP - virtBase + physBase, dtLen) -> carveout_base + 0x10000 */
        "ldr    x27, [x19, #0x60]\n"    /* deviceTreeP (VA) */
        "sub    x27, x27, x28\n"        /* - virtBase */
        "add    x27, x27, x23\n"        /* + physBase = dt_phys */
        "ldr    w1, [x19, #0x68]\n"     /* deviceTreeLength */
        "str    x27, [x25, #0x18]\n"    /* hdr->dt_phys */
        "str    x1, [x25, #0x58]\n"     /* hdr->dt_len */
        "ldr    x4, .Lk_dt_max\n"
        "cmp    x1, x4\n"
        "b.hi   13f\n"
        "cbz    x1, 13f\n"
        "mov    x2, x27\n"
        "add    x3, x25, #0x10000\n"
        "lsr    x5, x1, #4\n"
        "cbz    x5, 12f\n"
    "11:\n"
        "ldp    x6, x7, [x2], #16\n"
        "stp    x6, x7, [x3], #16\n"
        "subs   x5, x5, #1\n"
        "b.ne   11b\n"
    "12:\n"
        "and    x4, x1, #15\n"
        "cbz    x4, 13f\n"
    "120:\n"
        "ldrb   w6, [x2], #1\n"
        "strb   w6, [x3], #1\n"
        "subs   x4, x4, #1\n"
        "b.ne   120b\n"
    "13:\n"

        /* Snapshot KernelCache [kernel_phys_base .. +kc_size) -> Region A (carveout_base + 0x80000) */
        "mov    x2, x22\n"
        "ldr    x3, .Lk_region_a_off\n"
        "add    x3, x25, x3\n"
        "mov    x4, x26\n"
        "lsr    x5, x4, #4\n"
        "cbz    x5, 3f\n"
    "2:\n"
        "ldp    x6, x7, [x2], #16\n"
        "stp    x6, x7, [x3], #16\n"
        "subs   x5, x5, #1\n"
        "b.ne   2b\n"
    "3:\n"
        "and    x4, x4, #15\n"
        "cbz    x4, 5f\n"
    "4:\n"
        "ldrb   w6, [x2], #1\n"
        "strb   w6, [x3], #1\n"
        "subs   x4, x4, #1\n"
        "b.ne   4b\n"
    "5:\n"

        /* Copy PIC EL1 trampoline (kexec_trampoline_phys..end) -> carveout_base + 0x1000 */
        "adr    x2, kexec_trampoline_phys\n"
        "adr    x4, kexec_trampoline_end\n"
        "add    x3, x25, #0x1000\n"
    "6:\n"
        "cmp    x2, x4\n"
        "b.hs   7f\n"
        "ldr    x6, [x2], #8\n"
        "str    x6, [x3], #8\n"
        "b      6b\n"
    "7:\n"

        /* Copy build-time hardware config table (36 u64s = 288 B) -> hdr + 0x60 */
        "adr    x2, kexec_hw_cfg\n"
        "add    x3, x25, #0x60\n"
        "mov    x4, #36\n"
    "8:\n"
        "ldr    x6, [x2], #8\n"
        "str    x6, [x3], #8\n"
        "subs   x4, x4, #1\n"
        "b.ne   8b\n"

        /* Populate kexec_hdr fields */
        "str    x19, [x25, #0x08]\n"    /* boot_args_phys */
        "str    x22, [x25, #0x10]\n"    /* kernel_phys_base */
        "str    x21, [x25, #0x20]\n"    /* xnu_start_phys */
        "str    x26, [x25, #0x28]\n"    /* kc_size */
        "ldr    x1, .Lk_region_a_off\n"
        "add    x1, x25, x1\n"
        "str    x1, [x25, #0x30]\n"     /* region_a_phys */
        "ldr    x1, .Lk_region_b_off\n"
        "add    x1, x25, x1\n"
        "str    x1, [x25, #0x38]\n"     /* region_b_phys */
        "mov    x1, #1\n"
        "str    x1, [x25, #0x50]\n"     /* boot_count = 1 */

        /* Publish magic cookie + emit 2-byte UART breadcrumb ('[SR]') */
        "dsb    sy\n"
        "ldr    x1, .Lk_magic\n"
        "str    x1, [x25, #0x00]\n"
        "dsb    sy\n"
        "adr    x1, kexec_hw_cfg\n"
        "ldr    x1, [x1]\n"
        "cbz    x1, .Ldone_start\n"
        "mov    w2, #'['\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'S'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'R'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #']'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'\\r'\n"
        "str    w2, [x1, #0x20]\n"
        "mov    w2, #'\\n'\n"
        "str    w2, [x1, #0x20]\n"

    ".Ldone_start:\n"
        "mov    x0, x19\n"
        "mov    x1, xzr\n"
        "mov    x2, xzr\n"
        "mov    x30, x20\n"
        "b      k_start_first_cpu\n"

        ".align 3\n"
    ".Lk_magic:\n"
        ".quad  0x534F465452454254\n"
    ".Lk_carveout_sz:\n"
        ".quad  0x0A000000\n"
    ".Lk_dt_max:\n"
        ".quad  0x00070000\n"
    ".Lk_region_a_off:\n"
        ".quad  0x00080000\n"
    ".Lk_max_region_a:\n"
        ".quad  0x04F80000\n"
    ".Lk_region_b_off:\n"
        ".quad  0x05000000\n"
    ".Lk_hook_minus_start:\n"
        ".quad  %c0\n"
    ".Lk_start_minus_base:\n"
        ".quad  %c1\n"
        :
        : "i"((long long)(KEXEC_HOOK_MINUS_START)),
          "i"((long long)(KEXEC_START_MINUS_BASE))
    );
}

/*
 * Entry 2: kexec_reset_hook — hooked into XNU ResetHandler CTRR-skip site
 * (MMU OFF, SCTLR_EL1.M == 0, x21 = cpu_data must be preserved on normal wake).
 *
 * On normal secondary CPU boot/wake: 5 instructions -> b k_reset_resume.
 * When soft-reboot is armed (carveout + 0x180 == KEXEC_MAGIC):
 *   - The designated wake core (MPIDR & 0xFFFF == target_mpidr) disarms the
 *     mailbox and branches straight to PIC kexec_trampoline_phys with MMU OFF!
 *   - Any other core waking unexpectedly powers right back down.
 */
__attribute__((naked)) void kexec_reset_hook(void) {
    __asm__ volatile(
        "adr    x18, kexec_carveout_pa_slot\n"
        "ldr    x18, [x18]\n"
        "cbz    x18, .Lnormal_reset\n"
        "ldr    x17, [x18, #0x180]\n"
        "ldr    x16, .Lk_reset_magic\n"
        "cmp    x17, x16\n"
        "b.ne   .Lnormal_reset\n"

        /* Soft-reboot is armed! Verify this core matches target_mpidr (+0x188) */
        "mrs    x17, mpidr_el1\n"
        "and    x17, x17, #0xFFFF\n"
        "ldr    x16, [x18, #0x188]\n"
        "cmp    x17, x16\n"
        "b.eq   .Lclaim_kexec\n"

        /* Not the designated core: power back down immediately */
        "mrs    x17, s3_5_c15_c5_0\n"
        "and    x17, x17, #0xFFFFFFFFFF0FFFFF\n"
        "mov    x16, #0x00A00000\n"
        "orr    x17, x17, x16\n"
        "orr    x17, x17, #0x03000000\n"
        "orr    x17, x17, #1\n"
        "msr    s3_5_c15_c5_0, x17\n"
        "dsb    sy\n"
        "isb\n"
    ".Lother_core_wfi:\n"
        "wfi\n"
        "b      .Lother_core_wfi\n"

    ".Lclaim_kexec:\n"
        "str    xzr, [x18, #0x180]\n"   /* disarm immediately */
        "dsb    sy\n"
        "mov    x0, x18\n"              /* carveout_base */
        "ldr    x1, [x18, #0x190]\n"    /* use_region_b (0 or 1) */
        "add    x16, x18, #0x1000\n"    /* kexec_trampoline_phys */
        "br     x16\n"

    ".Lnormal_reset:\n"
        "b      k_reset_resume\n"

        ".align 3\n"
    ".Lk_reset_magic:\n"
        ".quad  0x534F465452454254\n"
    );
}

/*
 * Entry 3: PIC EL1 kexec trampoline copied to carveout_base + 0x1000.
 * Entered from kexec_reset_hook on a freshly reset core with SCTLR_EL1.M == 0:
 *   x0 = carveout_base (struct kexec_hdr *)
 *   x1 = use_region_b (0 = Region A fallback, 1 = Region B candidate)
 */
__attribute__((naked, aligned(8))) void kexec_trampoline_phys(void) {
    __asm__ volatile(
        "mov    x19, x0\n"              /* hdr_phys */
        "mov    x20, x1\n"              /* use_region_b */
        "ldr    x21, [x19, #0x60]\n"    /* uart0_phys */

        /* 1. Ensure DAIF masked, local timers disabled, TLB & D-cache clean */
        "msr    daifset, #0xf\n"
        "msr    cntp_ctl_el0, xzr\n"
        "msr    cntv_ctl_el0, xzr\n"
        "isb\n"
        "tlbi   vmalle1\n"
        "dsb    sy\n"
        "isb\n"
        "bl     .Lflush_dcache\n"

        "adr    x0, .Lmsg_quiesce\n"
        "bl     .Luart_puts\n"

        /* 1b. Wait ~25 ms (600,000 ticks @ 24 MHz) so triggering CPU finishes
         * entering arm64_prepare_for_sleep(0) hardware power-down cleanly. */
        "mrs    x8, cntvct_el0\n"
        "movz   x9, #0x27C0\n"
        "movk   x9, #0x0009, lsl #16\n" /* 600,000 ticks = 25 ms */
        "add    x8, x8, x9\n"
    ".Lsettle_wait:\n"
        "mrs    x9, cntvct_el0\n"
        "cmp    x9, x8\n"
        "b.lo   .Lsettle_wait\n"

        /* 2. Mask all AIC interrupts (AIC + 0x4100 .. +0x4180 = 0xFFFFFFFF) */
        "ldr    x8, [x19, #0x68]\n"     /* aic_phys */
        "cbz    x8, .Lskip_aic\n"
        "add    x8, x8, #0x4000\n"
        "add    x8, x8, #0x100\n"
        "mov    w9, #32\n"
        "mov    w10, #0xFFFFFFFF\n"
    ".Laic_loop:\n"
        "str    w10, [x8], #4\n"
        "subs   w9, w9, #1\n"
        "b.ne   .Laic_loop\n"
        "dsb    sy\n"
    ".Lskip_aic:\n"

        /* 3. PMGR-quiesce all active DMA/coprocessor power domains */
        "ldr    x9, [x19, #0x78]\n"     /* num_pmgr_ps */
        "cbz    x9, .Lskip_pmgr\n"
        "cmp    x9, #32\n"
        "b.hi   .Lskip_pmgr\n"
        "add    x8, x19, #0x80\n"       /* &pmgr_ps[0] */
    ".Lpmgr_loop:\n"
        "ldr    x10, [x8], #8\n"
        "cbz    x10, .Lpmgr_next\n"
        "str    wzr, [x10]\n"
        "dsb    sy\n"
        "movz   w11, #0x0D40\n"
        "movk   w11, #0x0003, lsl #16\n"
    ".Lpmgr_poll:\n"
        "ldr    w12, [x10]\n"
        "tst    w12, #0xF0\n"
        "b.eq   .Lpmgr_next\n"
        "subs   w11, w11, #1\n"
        "b.ne   .Lpmgr_poll\n"
    ".Lpmgr_next:\n"
        "subs   x9, x9, #1\n"
        "b.ne   .Lpmgr_loop\n"
    ".Lskip_pmgr:\n"

        "adr    x0, .Lmsg_copy\n"
        "bl     .Luart_puts\n"

        /* 4a. Restore pristine boot_args (4 KiB) -> boot_args_phys */
        "add    x2, x19, #0xC000\n"
        "ldr    x3, [x19, #0x08]\n"
        "mov    x4, #0x1000\n"
        "bl     .Lcopy_mem\n"

        /* 4b. Restore pristine DeviceTree -> dt_phys */
        "ldr    x4, [x19, #0x58]\n"     /* dt_len */
        "cbz    x4, .Lskip_dt\n"
        "add    x2, x19, #0x10000\n"
        "ldr    x3, [x19, #0x18]\n"     /* dt_phys */
        "cbz    x3, .Lskip_dt\n"
        "bl     .Lcopy_mem\n"
    ".Lskip_dt:\n"

        /* 5. Copy Region B (if use_region_b != 0 && region_b_len != 0), else Region A -> kernel_phys_base */
        "cbz    x20, .Luse_region_a\n"
        "ldr    x4, [x19, #0x40]\n"     /* region_b_len */
        "cbz    x4, .Luse_region_a\n"
        "str    xzr, [x19, #0x48]\n"    /* auto-clear region_b_ready */
        "ldr    x2, [x19, #0x38]\n"     /* src = region_b_phys */
        "b      .Ldo_kc_copy\n"
    ".Luse_region_a:\n"
        "ldr    x2, [x19, #0x30]\n"     /* src = region_a_phys */
        "ldr    x4, [x19, #0x28]\n"     /* kc_size */
    ".Ldo_kc_copy:\n"
        "ldr    x3, [x19, #0x10]\n"     /* dst = kernel_phys_base */
        "bl     .Lcopy_mem\n"

        /* 6. Invalidate I-cache and jump straight to XNU _start(boot_args_phys) */
        "dsb    sy\n"
        "ic     iallu\n"
        "dsb    sy\n"
        "isb\n"

        "adr    x0, .Lmsg_boot\n"
        "bl     .Luart_puts\n"

        "ldr    x0, [x19, #0x08]\n"     /* boot_args_phys */
        "ldr    x1, [x19, #0x00]\n"     /* KEXEC_MAGIC warm-boot handoff */
        "mov    x2, x19\n"              /* carveout_base warm-boot handoff */
        "ldr    x16, [x19, #0x20]\n"    /* xnu_start_phys */
        "mov    x3, xzr\n"
        "mov    x30, xzr\n"
        "br     x16\n"

    ".Lflush_dcache:\n"
        "mov    x0, #6\n"
        "dmb    sy\n"
        "mov    x1, #0\n"
    ".Lfc_lvl:\n"
        "mrs    x2, clidr_el1\n"
        "add    x3, x1, x1, lsl #1\n"
        "lsr    x2, x2, x3\n"
        "and    x2, x2, #7\n"
        "cbz    x2, .Lfc_done\n"
        "cmp    x2, #2\n"
        "b.lt   .Lfc_next\n"
        "lsl    x2, x1, #1\n"
        "msr    csselr_el1, x2\n"
        "isb\n"
        "mrs    x2, ccsidr_el1\n"
        "ubfx   x9, x2, #3, #10\n"
        "mov    x10, x9\n"
        "add    x9, x9, #1\n"
        "mov    x2, #63\n"
        "and    x10, x10, x9\n"
        "cmp    x10, #0\n"
        "cinc   x2, x2, ne\n"
        "clz    x9, x9\n"
        "sub    x2, x2, x9\n"
        "mov    x9, #32\n"
        "sub    x11, x9, x2\n"
        "mov    x9, #1\n"
        "lsl    x11, x9, x11\n"
        "mrs    x2, ccsidr_el1\n"
        "ubfx   x9, x2, #0, #3\n"
        "add    x9, x9, #4\n"
        "mov    x10, #1\n"
        "lsl    x9, x10, x9\n"
        "ubfx   x10, x2, #13, #15\n"
        "add    x10, x10, #1\n"
        "mul    x10, x9, x10\n"
        "lsl    x2, x1, #1\n"
    ".Lfc_sw:\n"
        "dc     cisw, x2\n"
        "add    x2, x2, x9\n"
        "tst    x2, x10\n"
        "b.eq   .Lfc_sw\n"
        "bic    x2, x2, x10\n"
        "adds   w2, w2, w11\n"
        "b.lo   .Lfc_sw\n"
        "dsb    sy\n"
    ".Lfc_next:\n"
        "add    x1, x1, #1\n"
        "cmp    x1, x0\n"
        "b.ls   .Lfc_lvl\n"
    ".Lfc_done:\n"
        "dsb    sy\n"
        "ret\n"

    ".Lcopy_mem:\n"
        "lsr    x5, x4, #4\n"
        "cbz    x5, 2f\n"
    "1:\n"
        "ldp    x6, x7, [x2], #16\n"
        "stp    x6, x7, [x3], #16\n"
        "subs   x5, x5, #1\n"
        "b.ne   1b\n"
    "2:\n"
        "and    x4, x4, #15\n"
        "cbz    x4, 4f\n"
    "3:\n"
        "ldrb   w6, [x2], #1\n"
        "strb   w6, [x3], #1\n"
        "subs   x4, x4, #1\n"
        "b.ne   3b\n"
    "4:\n"
        "ret\n"

    ".Luart_puts:\n"
        "cbz    x21, 9f\n"
    "5:\n"
        "ldrb   w6, [x0], #1\n"
        "cbz    w6, 9f\n"
        "mov    w7, #0x8000\n"
    "6:\n"
        "ldr    w5, [x21, #0x10]\n"
        "tbnz   w5, #1, 7f\n"
        "subs   w7, w7, #1\n"
        "b.ne   6b\n"
    "7:\n"
        "str    w6, [x21, #0x20]\n"
        "b      5b\n"
    "9:\n"
        "ret\n"

    ".Lmsg_quiesce:\n"
        ".asciz \"\\r\\n[kexec] Core reset MMU=0! Settling & quiescing HW...\\r\\n\"\n"
    ".Lmsg_copy:\n"
        ".asciz \"[kexec] copying kernel...\\r\\n\"\n"
    ".Lmsg_boot:\n"
        ".asciz \"[kexec] jumping to XNU _start!\\r\\n\"\n"
        ".align 3\n"
        ".globl kexec_trampoline_end\n"
    "kexec_trampoline_end:\n"
    );
}

/*
 * Secondary CPU xcall callback: mask IRQs, disable local timers, signal parked,
 * and power down the core cleanly via Apple's arm64_prepare_for_sleep(0).
 */
void kexec_park_cpu(void *param) {
    volatile uint32_t *parked = (volatile uint32_t *)param;
    __asm__ volatile(
        "msr    daifset, #0xf\n"
        "msr    cntp_ctl_el0, xzr\n"
        "msr    cntv_ctl_el0, xzr\n"
        "isb\n"
        ::: "memory"
    );
    if (parked) {
        __atomic_add_fetch(parked, 1u, __ATOMIC_SEQ_CST);
    }
    k_arm64_prepare_for_sleep(0ULL);
    for (;;) {
        __asm__ volatile("wfi" ::: "memory");
    }
}

static inline uint64_t read_cntvct(void) {
    uint64_t v = 0;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(v));
    return v;
}

/*
 * Select a non-boot target CPU (different from current CPU, with AppleARMCPU
 * isBootCPU == 0 so AppleARMCPU::startCPU -> ApplePMGR::enableCPUCore wakes it).
 * Returns cpu_number (0..15) or -1 if none found; writes its MPIDR to *out_mpidr.
 */
int kexec_pick_target_cpu(uint64_t *out_mpidr) {
    uint64_t tpidr = 0;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(tpidr));
    uint32_t cur_cpu = *(const volatile uint16_t *)(uintptr_t)(tpidr + 0x198ULL);

    const volatile uint64_t *entries = (const volatile uint64_t *)(uintptr_t)k_cpu_data_entries;
    for (int i = 0; i < 16; i++) {
        if ((uint32_t)i == cur_cpu) continue;
        uint64_t cdp = entries[i * 2 + 1];
        if (!cdp) continue;
        uint64_t cpu_obj = *(const volatile uint64_t *)(uintptr_t)(cdp + 0x40ULL);
        if (!cpu_obj) continue;
        uint8_t is_boot = *(const volatile uint8_t *)(uintptr_t)(cpu_obj + 0xEAULL);
        if (is_boot != 0) continue;
        uint32_t phys_id = *(const volatile uint32_t *)(uintptr_t)(cdp + 0x1C8ULL);
        if (out_mpidr) *out_mpidr = (uint64_t)(phys_id & 0xFFFFU);
        return i;
    }
    return -1;
}

/*
 * Entry 4: kexec_trigger_from_xnu — called from hotreload_cave.c OP_KEXEC_GO
 * AFTER hotreload_cave.c has armed carveout + 0x180 = { KEXEC_MAGIC, target_mpidr, use_region_b }.
 * Argument target_cpu is the cpu_number returned by kexec_pick_target_cpu().
 */
int kexec_trigger_from_xnu(uint64_t target_cpu_arg) {
    int target_cpu = (int)target_cpu_arg;
    if (target_cpu < 0 || target_cpu >= 16) return -1;

    uint64_t tpidr = 0;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(tpidr));
    uint32_t cur_cpu = *(const volatile uint16_t *)(uintptr_t)(tpidr + 0x198ULL);

    const volatile uint64_t *entries = (const volatile uint64_t *)(uintptr_t)k_cpu_data_entries;
    uint64_t target_cdp = entries[target_cpu * 2 + 1];
    if (!target_cdp) return -1;
    void *target_obj = (void *)(uintptr_t)(*(const volatile uint64_t *)(uintptr_t)(target_cdp + 0x40ULL));
    if (!target_obj) return -1;

    /* PACIA-sign kexec_park_cpu with XNU's cpu_xcall discriminator 0x2abe */
    uint64_t park_fn = (uint64_t)(uintptr_t)&kexec_park_cpu;
    __asm__ volatile(
        "mov    x17, #0x2abe\n"
        "pacia  %0, x17\n"
        : "+r"(park_fn)
        :
        : "x17"
    );

    volatile uint32_t park_count = 0;
    uint32_t expected = 0;
    for (int i = 0; i < 16; i++) {
        if ((uint32_t)i == cur_cpu) continue;
        if (!entries[i * 2 + 1]) continue;
        if (k_cpu_xcall(i, (void *)(uintptr_t)park_fn, (void *)&park_count) == 0) {
            expected++;
        }
    }

    /* Wait up to 25 ms for all other CPUs to enter kexec_park_cpu, then 10 ms settle */
    uint64_t deadline = read_cntvct() + 600000ULL;
    while (__atomic_load_n(&park_count, __ATOMIC_ACQUIRE) < expected && read_cntvct() < deadline) {
        __asm__ volatile("yield" ::: "memory");
    }
    uint64_t settle = read_cntvct() + 240000ULL;
    while (read_cntvct() < settle) {
        __asm__ volatile("yield" ::: "memory");
    }

    /* First clear target_cpu's PMGR enable state via AppleARMCPU::quiesceCPU (which calls
     * ApplePMGR::enableCPUCore(target, 0)), then hardware-power-up target_cpu via
     * AppleARMCPU::startCPU -> ApplePMGR::enableCPUCore(target, 1).
     * Target boots at ResetHandler with SCTLR_EL1.M == 0, hits kexec_reset_hook, and
     * waits 25 ms in kexec_trampoline_phys while we immediately power down this core. */
    k_apple_arm_cpu_quiesce(target_obj);
    uint64_t pd_wait = read_cntvct() + 120000ULL;
    while (read_cntvct() < pd_wait) {
        __asm__ volatile("yield" ::: "memory");
    }
    k_apple_arm_cpu_start(target_obj, 0ULL, 0ULL);

    __asm__ volatile(
        "msr    daifset, #0xf\n"
        "msr    cntp_ctl_el0, xzr\n"
        "msr    cntv_ctl_el0, xzr\n"
        "isb\n"
        ::: "memory"
    );
    k_arm64_prepare_for_sleep(0ULL);
    for (;;) {
        __asm__ volatile("wfi" ::: "memory");
    }
}

/*
 * Entry 5: kexec_pe_halt_hook — chains cleanly to PEHaltRestart.
 */
__attribute__((naked)) void kexec_pe_halt_hook(void) {
    __asm__ volatile(
        "mov    w1, #0\n"
        "b      k_pe_halt_resume\n"
    );
}
