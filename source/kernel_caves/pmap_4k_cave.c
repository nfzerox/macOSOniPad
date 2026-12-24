/*
 * pmap_4k_cave.c — Real 4 KiB hardware TTBR0_EL1 page tables for Rosetta 2
 *
 * Placed in the trailing executable slack of com.apple.kernel.__PPLTEXT so all
 * page-table writes execute inside PPL (full APRR_EL1 PPL privileges).
 *
 * Strict isolation invariant:
 *   - Native ARM64 / kernel / nested pmaps have pmap->is_4k == 0 (unused zero
 *     padding byte at struct pmap + 0xca) and bypass every 4 KiB path in 2
 *     instructions with zero behavioral change or overhead.
 *   - Rosetta x86_64 pmaps are created with PMAP_CREATE_FORCE_4K_PAGES (0x10),
 *     setting pmap->is_4k = 1 and vm_map->hdr.page_shift = 12.
 *   - Hardware granule switching uses TCR_EL1.TG0 = 0b00 (4 KiB, T0SZ=17,
 *     47-bit VA 0..0x7fffffffffff, 4-level L0->L1->L2->L3, 512 entries / 4 KiB
 *     per table) vs TCR_EL1.TG0 = 0b10 (16 KiB, T0SZ=17, 3-level L1->L2->L3),
 *     performing Apple XNU's break-before-make sequence (invalid_ttep + local
 *     TLBI + TCR_EL1 toggle) ONLY on 4K <-> 16K transitions.
 *   - All L1/L2/L3 tables are allocated via stock PPL pmap_tt_allocate() and
 *     registered via pmap_tt_init() (real pt_desc_t in pv_head_table), so
 *     pmap_enter_options_internal's stock PV, APRR, pp_attr, ledger, and
 *     pmap_remove_range_options machinery work natively with zero duplication.
 *
 * Compiled with -mgeneral-regs-only -Oz via patcher/kcc.py (0 bytes of .bss).
 */

#include <stdint.h>

#define PMAP_OFF_TTE          0x00u
#define PMAP_OFF_TTEP         0x08u
#define PMAP_OFF_MIN          0x10u
#define PMAP_OFF_MAX          0x18u
#define PMAP_OFF_RWLOCK       0x28u
#define PMAP_OFF_REFCOUNT     0xb0u
#define PMAP_OFF_SW_ASID      0xbcu
#define PMAP_OFF_TYPE         0xc9u
#define PMAP_OFF_IS_4K        0xcau

#define ARM_TTE_VALID         0x1ULL
#define ARM_TTE_TYPE_TABLE    0x2ULL
#define ARM_TTE_TABLE_MASK    0x3ULL
#define ARM_PTE_VALID         0x3ULL
#define ARM_PTE_ADDR_MASK     0x0000fffffffff000ULL
#define ARM_PTE_AP_MASK       0xc0ULL
#define ARM_PTE_AP_RW         0x40ULL   /* AP_RWRW (EL0 RW) */
#define ARM_PTE_AP_RO         0xc0ULL   /* AP_RORO (EL0 RO) */
#define ARM_PTE_AF            0x400ULL
#define ARM_PTE_NG            0x800ULL
#define ARM_PTE_PNX           (1ULL << 53)
#define ARM_PTE_NX            (1ULL << 54)
#define ARM_PTE_WIRED         (1ULL << 58)
#define ARM_PTE_WRITEABLE     (1ULL << 59)

#define VM_PROT_READ          1u
#define VM_PROT_WRITE         2u
#define VM_PROT_EXECUTE       4u

#define PMAP_QUERY_PAGE_PRESENT       0x01u
#define PMAP_QUERY_PAGE_REUSABLE      0x02u
#define PMAP_QUERY_PAGE_INTERNAL      0x04u
#define PMAP_QUERY_PAGE_ALTACCT       0x08u
#define PMAP_QUERY_PAGE_COMPRESSED    0x10u

#define KERN_SUCCESS          0
#define KERN_FAILURE          5
#define KERN_RESOURCE_SHORTAGE 6

#define ARM64_COMMPAGE_VA     0x0000000fffffc000ULL
#define X86_64_COMMPAGE_VA    0x00007fffffe00000ULL

/* External PPL / kernel helpers resolved at patch time */
extern uint64_t ml_static_ptovirt(uint64_t pa);
extern uint64_t kvtophys(uint64_t va);
extern void     lck_rw_lock_exclusive(void *lock);
extern void     lck_rw_lock_shared(void *lock);
extern int      lck_rw_done(void *lock);
extern int      pmap_tt_allocate(void *pmap, void **ttp_out, int level, uint32_t options);
extern void     pmap_tt_init(void *pmap, void *ttp, uint64_t va, int level, int alloc_ptd);
extern void     pmap_tt_deallocate(void *pmap, void *ttp, int level);
extern int      pmap_remove_range_options(void *pmap, uint64_t va, uint64_t *bpte, uint64_t *epte,
                                          uint64_t *rm_wired, uint64_t unused, uint32_t options);
extern int      pmap_enter_options_internal_orig(void *pmap, uint64_t v, uint64_t pa, int prot,
                                                 int fault_type, uint32_t flags, int wired, uint32_t options);
extern int      pmap_expand_orig(void *pmap, uint64_t v, uint32_t options, int level);
extern void     ppl_write_begin(void *addr, uint64_t size);
extern void     ppl_write_end(void *addr, uint64_t size);
extern void     set_ttbr0(uint64_t ttbr0);

/* Kernel globals */
extern uint8_t  k_invalid_ttep_ptr[];       /* *(uint64_t *)k_invalid_ttep_ptr */
extern uint8_t  k_arm64_commpage_ptr[];     /* *(uint8_t **)k_arm64_commpage_ptr */
extern uint8_t  k_vm_first_phys_ptr[];      /* *(uint64_t *)k_vm_first_phys_ptr */
extern uint8_t  k_vm_last_phys_ptr[];       /* *(uint64_t *)k_vm_last_phys_ptr */
extern uint8_t  k_pp_attr_table_ptr[];      /* *(uint16_t **)k_pp_attr_table_ptr */
extern uint8_t  k_pv_head_table_ptr[];      /* *(uint64_t **)k_pv_head_table_ptr */

/* Resume points for inline hooks */
extern void     pmap_create_set_4k_resume(void);
extern void     pmap_enter_offmask_resume(void);
extern void     pmap_enter_walk_resume(void);
extern void     pmap_enter_walk_found(void);
extern void     pmap_enter_walk_miss(void);
extern void     pmap_enter_l3idx_resume(void);
extern void     pmap_remove_range_tlbi_resume(void);
extern void     pmap_remove_range_tlbi_done(void);
extern void     pmap_page_protect_tlbi_resume(void);
extern void     pmap_page_protect_tlbi_done(void);
extern void     pmap_remove_orig_resume(void);
extern void     pmap_protect_orig_resume(void);
extern void     pmap_destroy_orig_resume(void);
extern void     pmap_insert_commpage_orig_resume(void);
extern void     pmap_is_empty_orig_resume(void);
extern void     pmap_query_page_info_orig_resume(void);
extern void     pmap_query_resident_orig_resume(void);
extern void     pmap_change_wiring_orig_resume(void);
extern void     arm_force_fast_fault_orig_resume(void);
extern void     pmap_nest_orig_resume(void);
extern void     pmap_unnest_orig_resume(void);
extern void     pmap_cs_cd_ver_ok(void);
extern void     pmap_cs_cd_ver_gt206(void);
extern void     pmap_cs_cd_too_short(void);
extern void     pmap_cs_cd_bad_ver(void);
extern void     pmap_cs_cd_team_resume(void);
extern void     pmap_cs_cd_team_skip(void);
extern void     pmap_cs_cd_limit64_resume(void);
extern void     pmap_cs_cd_limit64_skip(void);
extern void     pmap_cs_cd_execseg_resume(void);
extern void     pmap_cs_cd_execseg_skip(void);

/* ============================================================================
 * Helpers: 4-level L0->L1->L2->L3 walk, TLB flush, pt_desc lookup
 * ============================================================================ */

static inline uint8_t pmap_is_4k(const void *pmap) {
    return pmap ? *(const uint8_t *)((const uint8_t *)pmap + PMAP_OFF_IS_4K) : 0u;
}

static inline void pmap4k_flush_asid(const void *pmap) {
    uint64_t asid = *(const uint16_t *)((const uint8_t *)pmap + PMAP_OFF_SW_ASID);
    uint64_t arg = asid << 48;
    __asm__ volatile(
        "dsb ishst\n"
        "tlbi aside1is, %0\n"
        "dsb ish\n"
        "isb\n"
        :: "r"(arg) : "memory"
    );
}

static inline void pmap4k_flush_va(const void *pmap, uint64_t va) {
    uint64_t asid = *(const uint16_t *)((const uint8_t *)pmap + PMAP_OFF_SW_ASID);
    uint64_t arg = (asid << 48) | ((va >> 12) & 0x00000fffffffffffULL);
    __asm__ volatile(
        "dsb ishst\n"
        "tlbi vale1is, %0\n"
        "dsb ish\n"
        "isb\n"
        :: "r"(arg) : "memory"
    );
}

/* Walk 4-level 4 KiB page tables to L3 table VA for `va`.
 * On a miss at L0/L1/L2, writes the next aligned VA past the empty subtree into *next_va_out
 * (512 GiB / 1 GiB / 2 MiB skip) so 128 TiB range scans finish in microseconds instead of
 * 67 million 2 MiB steps! */
static uint64_t *pmap4k_walk_or_skip(const void *pmap, uint64_t va, uint64_t *next_va_out) {
    if (va >= 0x0000800000000000ULL) {
        *next_va_out = 0x0000800000000000ULL;
        return (uint64_t *)0;
    }
    uint64_t *l0 = *(uint64_t * const *)((const uint8_t *)pmap + PMAP_OFF_TTE);
    if (!l0) {
        *next_va_out = 0x0000800000000000ULL;
        return (uint64_t *)0;
    }

    uint64_t e0 = l0[(va >> 39) & 0x1ffu];
    if ((e0 & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) {
        *next_va_out = (va + 0x8000000000ULL) & ~0x7fffffffffULL;
        return (uint64_t *)0;
    }
    uint64_t *l1 = (uint64_t *)ml_static_ptovirt(e0 & ARM_PTE_ADDR_MASK);

    uint64_t e1 = l1[(va >> 30) & 0x1ffu];
    if ((e1 & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) {
        *next_va_out = (va + 0x40000000ULL) & ~0x3fffffffULL;
        return (uint64_t *)0;
    }
    uint64_t *l2 = (uint64_t *)ml_static_ptovirt(e1 & ARM_PTE_ADDR_MASK);

    uint64_t e2 = l2[(va >> 21) & 0x1ffu];
    *next_va_out = (va + 0x200000ULL) & ~0x1fffffULL;
    if ((e2 & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) {
        return (uint64_t *)0;
    }
    return (uint64_t *)ml_static_ptovirt(e2 & ARM_PTE_ADDR_MASK);
}

/* Walk 4-level 4 KiB page tables to the L3 table VA for `va`. Returns NULL if any level is missing. */
uint64_t *pmap4k_walk_to_l3(const void *pmap, uint64_t va) {
    uint64_t unused_next;
    return pmap4k_walk_or_skip(pmap, va, &unused_next);
}

static uint64_t *pmap4k_walk_to_pte(const void *pmap, uint64_t va) {
    uint64_t *l3 = pmap4k_walk_to_l3(pmap, va);
    if (!l3) return (uint64_t *)0;
    return &l3[(va >> 12) & 0x1ffu];
}

/* Ensure L1, L2, and L3 tables exist for `va`. Called with pmap->rwlock UNLOCKED!
 * Returns KERN_SUCCESS (0), KERN_RESOURCE_SHORTAGE (6), or PMAP_ENTER_ABORT (14). */
int pmap4k_expand(void *pmap, uint64_t va, uint32_t options) {
    if (va >= 0x0000800000000000ULL) return KERN_FAILURE;
    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    uint32_t alloc_opts = options & 1u;

    /* 3 child levels: depth 0 -> L1 (under L0), depth 1 -> L2 (under L1), depth 2 -> L3 (under L2) */
    for (int depth = 0; depth < 3; depth++) {
        int tt_level = (depth < 2) ? 2 : 3;
        uint64_t va_base = (depth == 0) ? (va & ~0x7fffffffffULL)
                         : (depth == 1) ? (va & ~0x3fffffffULL)
                         :                (va & ~0x1fffffULL);

        /* Fast check under shared lock if this level already exists */
        lck_rw_lock_shared(rwlock);
        uint64_t *cur = *(uint64_t **)((uint8_t *)pmap + PMAP_OFF_TTE);
        int present = 1;
        for (int d = 0; d <= depth; d++) {
            unsigned shift = 39u - (unsigned)d * 9u;
            uint64_t ent = cur[(va >> shift) & 0x1ffu];
            if ((ent & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) {
                present = 0;
                break;
            }
            cur = (uint64_t *)ml_static_ptovirt(ent & ARM_PTE_ADDR_MASK);
        }
        (void)lck_rw_done(rwlock);
        if (present) continue;

        /* Allocate new PPL page table while unlocked (may return KERN_RESOURCE_SHORTAGE = 6) */
        void *new_tt = (void *)0;
        int kr = pmap_tt_allocate(pmap, &new_tt, tt_level, alloc_opts);
        if (kr != KERN_SUCCESS || !new_tt) {
            return kr ? kr : KERN_RESOURCE_SHORTAGE;
        }

        /* Zero first 4 KiB (512 entries) */
        uint64_t *p = (uint64_t *)new_tt;
        for (int i = 0; i < 512; i++) p[i] = 0ULL;

        /* Re-lock exclusively and install if still empty */
        lck_rw_lock_exclusive(rwlock);
        cur = *(uint64_t **)((uint8_t *)pmap + PMAP_OFF_TTE);
        int ok = 1;
        for (int d = 0; d < depth; d++) {
            unsigned shift = 39u - (unsigned)d * 9u;
            uint64_t ent = cur[(va >> shift) & 0x1ffu];
            if ((ent & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) {
                ok = 0;
                break;
            }
            cur = (uint64_t *)ml_static_ptovirt(ent & ARM_PTE_ADDR_MASK);
        }
        unsigned idx = (unsigned)((va >> (39u - (unsigned)depth * 9u)) & 0x1ffu);
        int raced = (!ok) || ((cur[idx] & ARM_TTE_TABLE_MASK) == ARM_TTE_TABLE_MASK);
        if (!raced) {
            pmap_tt_init(pmap, new_tt, va_base, tt_level, 0);
            uint64_t tt_pa = kvtophys((uint64_t)(uintptr_t)new_tt);
            __asm__ volatile("dmb ishst" ::: "memory");
            cur[idx] = (tt_pa & ARM_PTE_ADDR_MASK) | ARM_TTE_TABLE_MASK;
            __asm__ volatile("dmb ishst" ::: "memory");
        }
        (void)lck_rw_done(rwlock);

        if (raced) {
            /* Free unused page table (pmap_tt_deallocate takes pmap unlocked) */
            pmap_tt_deallocate(pmap, new_tt, tt_level);
        }
    }
    return KERN_SUCCESS;
}

/* ============================================================================
 * 1. pmap_create_options_internal: store pmap->is_4k = (flags >> 4) & 1
 * ============================================================================ */

__attribute__((naked)) void cave_pmap_create_set_4k(void) {
    __asm__ volatile(
        "strb w8, [x19, #0xc9]\n"
        "ubfx w9, w22, #4, #1\n"
        "strb w9, [x19, #0xca]\n"
        "b    pmap_create_set_4k_resume\n"
    );
}

/* ============================================================================
 * 2. pmap_switch_user_ttb: hardware TCR_EL1.TG0 switching (4 KiB <-> 16 KiB)
 *    Hooked at 0xfffffff00aaab360 (pmap != kernel_pmap, x0 = pmap).
 *    Fast path (16K -> 16K): single mrs + cmp -> zero overhead!
 *    Granule switch (4K <-> 16K): break-before-make invalid_ttep + local TLBI
 *    + toggle TCR_EL1 bit 15 (TG0 0b10 <-> 0b00, T0SZ=17) + set_ttbr0.
 * ============================================================================ */

__attribute__((naked)) void cave_pmap_switch_user_ttb(void) {
    __asm__ volatile(
        "ldrb w11, [x0, #0xca]\n"               /* w11 = pmap->is_4k (0 or 1) */
        "ldr  x8, [x0, #8]\n"                   /* x8  = pmap->ttep */
        "and  x8, x8, #0xfffffffffffffffe\n"
        "ldrh w9, [x0, #0xbc]\n"                /* w9  = pmap->sw_asid */
        "orr  x12, x8, x9, lsl #48\n"           /* x12 = new TTBR0_EL1 */
        "mrs  x10, tcr_el1\n"
        "ubfx x13, x10, #15, #1\n"              /* x13 = current TG0[1] (1=16K, 0=4K) */
        "cmp  w13, w11\n"                       /* mismatch iff TG0[1] == is_4k */
        "b.ne 1f\n"
        /* Granule switch: break-before-make! */
        "adrp x14, k_invalid_ttep_ptr\n"
        "add  x14, x14, :lo12:k_invalid_ttep_ptr\n"
        "ldr  x14, [x14]\n"
        "and  x14, x14, #0xfffffffffffffffe\n"
        "dsb  ish\n"
        "msr  ttbr0_el1, x14\n"
        "isb\n"
        "tlbi vmalle1\n"
        "dsb  nsh\n"
        "isb\n"
        "eor  x10, x10, #0x8000\n"              /* flip bit 15: TG0 0b10 <-> 0b00 */
        "msr  tcr_el1, x10\n"
        "isb\n"
        "1:\n"
        "mov  x0, x12\n"
        "b    set_ttbr0\n"
    );
}

/* ============================================================================
 * 3. pmap_enter_options_internal inline hooks (reuses 100% of stock PV/APRR!)
 * ============================================================================ */

__attribute__((naked)) void cave_pmap_enter_offmask(void) {
    __asm__ volatile(
        "ldrb w16, [x20, #0xca]\n"
        "cbnz w16, 1f\n"
        "ldr  x8, [x8, #0xb0]\n"
        "b    pmap_enter_offmask_resume\n"
        "1:\n"
        "mov  x8, #0xfff\n"
        "b    pmap_enter_offmask_resume\n"
    );
}

__attribute__((naked)) void cave_pmap_enter_walk(void) {
    __asm__ volatile(
        "ldrb w16, [x20, #0xca]\n"
        "cbnz w16, 1f\n"
        "ldrb w8, [x20, #0xc9]\n"
        "b    pmap_enter_walk_resume\n"
        "1:\n"
        "mov  x0, x20\n"
        "mov  x1, x19\n"
        "bl   pmap4k_walk_to_l3\n"
        "cbnz x0, 2f\n"
        "b    pmap_enter_walk_miss\n"
        "2:\n"
        "b    pmap_enter_walk_found\n"
    );
}

__attribute__((naked)) void cave_pmap_enter_expand(void) {
    __asm__ volatile(
        "ldrb w16, [x0, #0xca]\n"
        "cbnz w16, 1f\n"
        "b    pmap_expand_orig\n"
        "1:\n"
        "b    pmap4k_expand\n"
    );
}

__attribute__((naked)) void cave_pmap_enter_l3idx(void) {
    __asm__ volatile(
        "ldrb w16, [x20, #0xca]\n"
        "cbnz w16, 1f\n"
        "ubfx x8, x19, #0xe, #0xb\n"
        "b    pmap_enter_l3idx_resume\n"
        "1:\n"
        "ubfx x8, x19, #0xc, #0x9\n"
        "b    pmap_enter_l3idx_resume\n"
    );
}

/* ============================================================================
 * 4. TLBI precision fixes for 4 KiB in pmap_remove_range & pmap_page_protect
 * ============================================================================ */

__attribute__((naked)) void cave_pmap_remove_range_tlbi(void) {
    __asm__ volatile(
        "ldrb w16, [x21, #0xca]\n"
        "cbnz w16, 1f\n"
        "ldrb w11, [x21, #0xc9]\n"
        "b    pmap_remove_range_tlbi_resume\n"
        "1:\n"
        "ldrh w10, [x21, #0xbc]\n"
        "lsl  x8, x10, #0x30\n"
        "tlbi aside1is, x8\n"
        "dsb  ish\n"
        "isb\n"
        "b    pmap_remove_range_tlbi_done\n"
    );
}

__attribute__((naked)) void cave_pmap_page_protect_tlbi(void) {
    __asm__ volatile(
        "ldrb w16, [x8, #0xca]\n"
        "cbnz w16, 1f\n"
        "ldrb w12, [x8, #0xc9]\n"
        "b    pmap_page_protect_tlbi_resume\n"
        "1:\n"
        "ldrh w13, [x8, #0xbc]\n"
        "lsl  x8, x13, #0x30\n"
        "tlbi aside1is, x8\n"
        "mov  x0, x21\n"
        "b    pmap_page_protect_tlbi_done\n"
    );
}

/* ============================================================================
 * 5. pmap_remove_options_internal (PPL[23]) for 4 KiB pmaps
 * ============================================================================ */

uint64_t pmap4k_remove_options(void *pmap, uint64_t start, uint64_t end, uint32_t options) {
    if (end <= start) return end;
    uint64_t orig_end = end;
    if (end > 0x0000800000000000ULL) end = 0x0000800000000000ULL;
    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    int total_removed = 0;

    lck_rw_lock_exclusive(rwlock);
    uint64_t cur = start & ~0xfffULL;
    while (cur < end) {
        uint64_t next_va = 0;
        uint64_t *l3 = pmap4k_walk_or_skip(pmap, cur, &next_va);
        if (next_va > end) next_va = end;
        if (l3) {
            unsigned s_idx = (unsigned)((cur >> 12) & 0x1ffu);
            unsigned e_idx = (unsigned)(((next_va - cur) >> 12) + s_idx);
            if (e_idx > 512u) e_idx = 512u;
            int n = pmap_remove_range_options(pmap, cur, &l3[s_idx], &l3[e_idx],
                                              (uint64_t *)0, 0ULL, options);
            total_removed += n;
        }
        cur = next_va;
    }
    if (total_removed > 0) {
        pmap4k_flush_asid(pmap);
    }
    (void)lck_rw_done(rwlock);
    return orig_end;
}

/* ============================================================================
 * 6. pmap_protect_options_internal (PPL[19]) for 4 KiB pmaps
 * ============================================================================ */

uint64_t pmap4k_protect_options(void *pmap, uint64_t start, uint64_t end,
                                uint32_t prot, uint32_t options, void *arg) {
    (void)arg;
    if (end <= start) return end;
    if ((prot & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) == 0u) {
        return pmap4k_remove_options(pmap, start, end, options);
    }
    uint64_t orig_end = end;
    if (end > 0x0000800000000000ULL) end = 0x0000800000000000ULL;

    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    int any_changed = 0;

    lck_rw_lock_exclusive(rwlock);
    uint64_t cur = start & ~0xfffULL;
    while (cur < end) {
        uint64_t next_va = 0;
        uint64_t *l3 = pmap4k_walk_or_skip(pmap, cur, &next_va);
        if (next_va > end) next_va = end;
        if (l3) {
            unsigned s_idx = (unsigned)((cur >> 12) & 0x1ffu);
            unsigned e_idx = (unsigned)(((next_va - cur) >> 12) + s_idx);
            if (e_idx > 512u) e_idx = 512u;
            for (unsigned i = s_idx; i < e_idx; i++) {
                uint64_t pte = l3[i];
                if ((pte & ARM_PTE_VALID) != ARM_PTE_VALID) continue;
                uint64_t npte = pte & ~(ARM_PTE_AP_MASK | ARM_PTE_NX | ARM_PTE_PNX | ARM_PTE_WRITEABLE);
                if (prot & VM_PROT_WRITE) {
                    npte |= ARM_PTE_AP_RW | ARM_PTE_WRITEABLE;
                } else {
                    npte |= ARM_PTE_AP_RO;
                }
                if (prot & VM_PROT_EXECUTE) {
                    npte |= ARM_PTE_PNX;
                } else {
                    npte |= ARM_PTE_PNX | ARM_PTE_NX;
                }
                if (npte != pte) {
                    l3[i] = npte;
                    any_changed = 1;
                }
            }
        }
        cur = next_va;
    }
    if (any_changed) {
        pmap4k_flush_asid(pmap);
    }
    (void)lck_rw_done(rwlock);
    return orig_end;
}

/* ============================================================================
 * 7. pmap_destroy_internal (PPL[9]): tear down all 4-level L1/L2/L3 tables
 *    on final ref_count == 1, then fall through to stock pmap_destroy_internal
 *    which frees the empty L0 root page, ASID, and struct pmap.
 * ============================================================================ */

void pmap4k_destroy_pre(void *pmap) {
    /* Hooked AFTER atomic ref_count 1 -> 0 in pmap_destroy_internal, so we are
     * guaranteed sole ownership with no CPUs active on this pmap. */
    uint64_t *l0 = *(uint64_t **)((uint8_t *)pmap + PMAP_OFF_TTE);
    if (!l0) return;

    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    for (unsigned i0 = 0; i0 < 512u; i0++) {
        uint64_t e0 = l0[i0];
        if ((e0 & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) continue;
        uint64_t *l1 = (uint64_t *)ml_static_ptovirt(e0 & ARM_PTE_ADDR_MASK);
        for (unsigned i1 = 0; i1 < 512u; i1++) {
            uint64_t e1 = l1[i1];
            if ((e1 & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) continue;
            uint64_t *l2 = (uint64_t *)ml_static_ptovirt(e1 & ARM_PTE_ADDR_MASK);
            for (unsigned i2 = 0; i2 < 512u; i2++) {
                uint64_t e2 = l2[i2];
                if ((e2 & ARM_TTE_TABLE_MASK) != ARM_TTE_TABLE_MASK) continue;
                uint64_t *l3 = (uint64_t *)ml_static_ptovirt(e2 & ARM_PTE_ADDR_MASK);
                uint64_t base_va = ((uint64_t)i0 << 39) | ((uint64_t)i1 << 30) | ((uint64_t)i2 << 21);
                lck_rw_lock_exclusive(rwlock);
                (void)pmap_remove_range_options(pmap, base_va, &l3[0], &l3[512],
                                                (uint64_t *)0, 0ULL, 0x100u);
                l2[i2] = 0ULL;
                __asm__ volatile("dmb ishst" ::: "memory");
                (void)lck_rw_done(rwlock);
                pmap_tt_deallocate(pmap, l3, 3);
            }
            l1[i1] = 0ULL;
            __asm__ volatile("dmb ishst" ::: "memory");
            pmap_tt_deallocate(pmap, l2, 2);
        }
        l0[i0] = 0ULL;
        __asm__ volatile("dmb ishst" ::: "memory");
        pmap_tt_deallocate(pmap, l1, 2);
    }
    pmap4k_flush_asid(pmap);
}

/* ============================================================================
 * 8. pmap_insert_commpage_internal (PPL[13]): map 4x4 KiB arm64 commpage pages
 *    into a 4 KiB pmap at 0x0000000fffffc000 (x86_64 commpage is mapped in
 *    rosetta_cave.c at 0x00007fffffe00000).
 * ============================================================================ */

int pmap4k_insert_commpage(void *pmap) {
    const uint8_t *arm_cp = *(const uint8_t * const *)(void *)k_arm64_commpage_ptr;
    if (!arm_cp) return KERN_SUCCESS;
    uint64_t base_pa = kvtophys((uint64_t)(uintptr_t)arm_cp);
    if (!base_pa) return KERN_SUCCESS;
    for (uint64_t off = 0; off < 0x4000ULL; off += 0x1000ULL) {
        int kr = pmap_enter_options_internal_orig(pmap, ARM64_COMMPAGE_VA + off,
                                                  base_pa + off, VM_PROT_READ,
                                                  0, 0, 0, 1u);
        if (kr != KERN_SUCCESS) return kr;
    }
    return KERN_SUCCESS;
}

/* ============================================================================
 * 9. pmap_is_empty_internal (PPL[14]), pmap_query_page_info (PPL[20]),
 *    pmap_query_resident (PPL[21]), pmap_change_wiring (PPL[7]),
 *    arm_force_fast_fault (PPL[0]), pmap_nest (PPL[17]), pmap_unnest (PPL[32])
 * ============================================================================ */

int pmap4k_is_empty(void *pmap, uint64_t start, uint64_t end) {
    if (end <= start) return 1;
    if (end > 0x0000800000000000ULL) end = 0x0000800000000000ULL;
    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    int empty = 1;
    lck_rw_lock_shared(rwlock);
    uint64_t cur = start & ~0xfffULL;
    while (cur < end && empty) {
        uint64_t next_va = 0;
        uint64_t *l3 = pmap4k_walk_or_skip(pmap, cur, &next_va);
        if (next_va > end) next_va = end;
        if (l3) {
            unsigned s_idx = (unsigned)((cur >> 12) & 0x1ffu);
            unsigned e_idx = (unsigned)(((next_va - cur) >> 12) + s_idx);
            if (e_idx > 512u) e_idx = 512u;
            for (unsigned i = s_idx; i < e_idx; i++) {
                if ((l3[i] & ARM_PTE_VALID) == ARM_PTE_VALID) {
                    empty = 0;
                    break;
                }
            }
        }
        cur = next_va;
    }
    (void)lck_rw_done(rwlock);
    return empty;
}

int pmap4k_query_page_info(void *pmap, uint64_t va, int *disp_p) {
    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    int disp = 0;
    lck_rw_lock_shared(rwlock);
    uint64_t *pte_p = pmap4k_walk_to_pte(pmap, va);
    if (pte_p) {
        uint64_t pte = *pte_p;
        if ((pte & ARM_PTE_VALID) == ARM_PTE_VALID) {
            disp = PMAP_QUERY_PAGE_PRESENT;
        } else if (pte & (1ULL << 63)) {
            disp = PMAP_QUERY_PAGE_COMPRESSED;
        }
    }
    (void)lck_rw_done(rwlock);
    if (disp_p) {
        ppl_write_begin(disp_p, 4ULL);
        *disp_p = disp;
        ppl_write_end(disp_p, 4ULL);
    }
    return KERN_SUCCESS;
}

uint64_t pmap4k_query_resident(void *pmap, uint64_t start, uint64_t end, uint64_t *compressed_p) {
    uint64_t resident = 0;
    uint64_t compressed = 0;
    if (end > start) {
        if (end > 0x0000800000000000ULL) end = 0x0000800000000000ULL;
        void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
        lck_rw_lock_shared(rwlock);
        uint64_t cur = start & ~0xfffULL;
        while (cur < end) {
            uint64_t next_va = 0;
            uint64_t *l3 = pmap4k_walk_or_skip(pmap, cur, &next_va);
            if (next_va > end) next_va = end;
            if (l3) {
                unsigned s_idx = (unsigned)((cur >> 12) & 0x1ffu);
                unsigned e_idx = (unsigned)(((next_va - cur) >> 12) + s_idx);
                if (e_idx > 512u) e_idx = 512u;
                for (unsigned i = s_idx; i < e_idx; i++) {
                    uint64_t pte = l3[i];
                    if ((pte & ARM_PTE_VALID) == ARM_PTE_VALID) {
                        resident += 0x1000ULL;
                    } else if (pte & (1ULL << 63)) {
                        compressed += 0x1000ULL;
                    }
                }
            }
            cur = next_va;
        }
        (void)lck_rw_done(rwlock);
    }
    if (compressed_p) {
        ppl_write_begin(compressed_p, 8ULL);
        *compressed_p = compressed;
        ppl_write_end(compressed_p, 8ULL);
    }
    return resident;
}

void pmap4k_change_wiring(void *pmap, uint64_t v, int wired) {
    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    lck_rw_lock_exclusive(rwlock);
    uint64_t *pte_p = pmap4k_walk_to_pte(pmap, v);
    if (pte_p && ((*pte_p & ARM_PTE_VALID) == ARM_PTE_VALID)) {
        uint64_t pte = *pte_p;
        int was_wired = (pte & ARM_PTE_WIRED) != 0ULL;
        if (!!wired != was_wired) {
            *pte_p = wired ? (pte | ARM_PTE_WIRED) : (pte & ~ARM_PTE_WIRED);
            /* Update pt_desc_t->ptd_info->wiredcnt (+2) to stay consistent with pmap_remove_range_options */
            uint64_t pt_pa = kvtophys((uint64_t)(uintptr_t)pte_p);
            uint64_t first_phys = *(const uint64_t *)(const void *)k_vm_first_phys_ptr;
            uint64_t pai = (pt_pa - first_phys) >> 14;
            uint64_t *pvh_tbl = *(uint64_t * const *)(const void *)k_pv_head_table_ptr;
            uint64_t pvh = pvh_tbl[pai];
            if ((pvh & 3ULL) == 3ULL) {
                uint64_t ptdp = (pvh & 0x803ffffffffffffcULL) | 0x7fc0000000000000ULL;
                uint16_t *info = *(uint16_t **)(ptdp + 0x20ULL);
                if (info) {
                    if (wired) __atomic_fetch_add(&info[1], 1u, __ATOMIC_RELAXED);
                    else if (info[1] > 0u) __atomic_fetch_sub(&info[1], 1u, __ATOMIC_RELAXED);
                }
            }
        }
    }
    (void)lck_rw_done(rwlock);
}

int pmap4k_arm_force_fast_fault(void *pmap, uint64_t va, uint32_t fault_type, uint32_t options) {
    (void)options;
    void *rwlock = (uint8_t *)pmap + PMAP_OFF_RWLOCK;
    int kr = KERN_FAILURE;
    lck_rw_lock_exclusive(rwlock);
    uint64_t *pte_p = pmap4k_walk_to_pte(pmap, va);
    if (pte_p) {
        uint64_t pte = *pte_p;
        if ((pte & ARM_PTE_VALID) == ARM_PTE_VALID) {
            uint64_t ap = pte & ARM_PTE_AP_MASK;
            uint64_t npte = pte | ARM_PTE_AF;
            int updated = 0;
            if ((fault_type & VM_PROT_WRITE) && (pte & ARM_PTE_WRITEABLE)) {
                npte = (npte & ~ARM_PTE_AP_MASK) | ARM_PTE_AP_RW;
                uint64_t pa = pte & ARM_PTE_ADDR_MASK;
                uint64_t first_phys = *(const uint64_t *)(const void *)k_vm_first_phys_ptr;
                uint64_t last_phys  = *(const uint64_t *)(const void *)k_vm_last_phys_ptr;
                if (pa >= first_phys && pa < last_phys) {
                    uint64_t pai = (pa - first_phys) >> 14;
                    uint16_t *pp_attr = *(uint16_t * const *)(const void *)k_pp_attr_table_ptr;
                    __atomic_fetch_or(&pp_attr[pai], 0x00c0u, __ATOMIC_RELAXED);
                }
                updated = 1;
                kr = KERN_SUCCESS;
            } else if (!(fault_type & VM_PROT_WRITE) && !(pte & ARM_PTE_AF) &&
                       (!(fault_type & VM_PROT_EXECUTE) || !(pte & ARM_PTE_NX))) {
                uint64_t pa = pte & ARM_PTE_ADDR_MASK;
                uint64_t first_phys = *(const uint64_t *)(const void *)k_vm_first_phys_ptr;
                uint64_t last_phys  = *(const uint64_t *)(const void *)k_vm_last_phys_ptr;
                if (pa >= first_phys && pa < last_phys) {
                    uint64_t pai = (pa - first_phys) >> 14;
                    uint16_t *pp_attr = *(uint16_t * const *)(const void *)k_pp_attr_table_ptr;
                    __atomic_fetch_or(&pp_attr[pai], 0x0040u, __ATOMIC_RELAXED);
                }
                updated = 1;
                kr = KERN_SUCCESS;
            } else if (pte & ARM_PTE_AF) {
                /* Spurious/raced fault where PTE already permits requested access:
                 * flush any stale TLB entry for this 4 KiB VA before returning KERN_SUCCESS. */
                int ok = (fault_type & VM_PROT_WRITE)
                    ? (ap == ARM_PTE_AP_RW)
                    : (ap == ARM_PTE_AP_RW || ap == ARM_PTE_AP_RO);
                if (ok && (!(fault_type & VM_PROT_EXECUTE) || !(pte & ARM_PTE_NX))) {
                    pmap4k_flush_va(pmap, va);
                    kr = KERN_SUCCESS;
                }
            }
            if (updated && npte != pte) {
                *pte_p = npte;
                pmap4k_flush_va(pmap, va);
            }
        }
    }
    (void)lck_rw_done(rwlock);
    return kr;
}

/* ============================================================================
 * 10. Naked prologue dispatchers (2-instruction fast path for native 16K pmaps!)
 * ============================================================================ */

#define DEFINE_4K_DISPATCH(tramp_name, target_fn, orig_resume) \
__attribute__((naked)) void tramp_name(void) {                 \
    __asm__ volatile(                                          \
        "cbz  x0, 1f\n"                                        \
        "ldrb w16, [x0, #0xca]\n"                              \
        "cbnz w16, " #target_fn "\n"                           \
        "1:\n"                                                 \
        "pacibsp\n"                                            \
        "b    " #orig_resume "\n"                              \
    );                                                         \
}

DEFINE_4K_DISPATCH(cave_pmap_remove_tramp,           pmap4k_remove_options,        pmap_remove_orig_resume)
DEFINE_4K_DISPATCH(cave_pmap_protect_tramp,          pmap4k_protect_options,       pmap_protect_orig_resume)
DEFINE_4K_DISPATCH(cave_pmap_insert_commpage_tramp,  pmap4k_insert_commpage,       pmap_insert_commpage_orig_resume)
DEFINE_4K_DISPATCH(cave_pmap_is_empty_tramp,         pmap4k_is_empty,              pmap_is_empty_orig_resume)
DEFINE_4K_DISPATCH(cave_pmap_query_page_info_tramp,  pmap4k_query_page_info,       pmap_query_page_info_orig_resume)
DEFINE_4K_DISPATCH(cave_pmap_query_resident_tramp,   pmap4k_query_resident,        pmap_query_resident_orig_resume)
DEFINE_4K_DISPATCH(cave_pmap_change_wiring_tramp,    pmap4k_change_wiring,         pmap_change_wiring_orig_resume)
DEFINE_4K_DISPATCH(cave_arm_force_fast_fault_tramp,  pmap4k_arm_force_fast_fault,  arm_force_fast_fault_orig_resume)

__attribute__((naked)) void cave_pmap_destroy_tramp(void) {
    __asm__ volatile(
        "ldrb w16, [x19, #0xca]\n"
        "cbz  w16, 1f\n"
        "mov  x0, x19\n"
        "bl   pmap4k_destroy_pre\n"
        "1:\n"
        "ldrb w8, [x19, #0xc4]\n"
        "b    pmap_destroy_orig_resume\n"
    );
}

__attribute__((naked)) void cave_pmap_nest_tramp(void) {
    __asm__ volatile(
        "cbz  x0, 1f\n"
        "ldrb w16, [x0, #0xca]\n"
        "cbnz w16, 2f\n"
        "1:\n"
        "cbz  x1, 3f\n"
        "ldrb w16, [x1, #0xca]\n"
        "cbnz w16, 2f\n"
        "3:\n"
        "pacibsp\n"
        "b    pmap_nest_orig_resume\n"
        "2:\n"
        "mov  w0, #5\n"
        "ret\n"
    );
}

__attribute__((naked)) void cave_pmap_unnest_tramp(void) {
    __asm__ volatile(
        "cbz  x0, 1f\n"
        "ldrb w16, [x0, #0xca]\n"
        "cbnz w16, 2f\n"
        "1:\n"
        "pacibsp\n"
        "b    pmap_unnest_orig_resume\n"
        "2:\n"
        "mov  w0, #0\n"
        "ret\n"
    );
}

/* ============================================================================
 * 11. pmap_cs_authorize_cd_entry: support legacy macOS CodeDirectory versions
 *     0x20000..0x20300 (e.g. /Library/Apple/usr/libexec/oah/libRosettaRuntime
 *     at v=0x20100) without out-of-bounds reads of v>=0x20200/0x20300/0x20400
 *     header fields (teamOffset, codeLimit64, execSegBase/Limit/Flags).
 * ============================================================================ */

__attribute__((naked)) void cave_pmap_cs_cd_version(void) {
    __asm__ volatile(
        "mov  w8, #0x0000\n"
        "movk w8, #2, lsl #16\n"          /* 0x20000 */
        "cmp  w28, w8\n"
        "b.lo 3f\n"
        "mov  w8, #0x0400\n"
        "movk w8, #2, lsl #16\n"          /* 0x20400 */
        "cmp  w28, w8\n"
        "b.hs 2f\n"
        /* Legacy 0x20000..0x203ff: compute exact header min_size in w27 */
        "mov  w27, #0x2c\n"
        "mov  w8, #0x0100\n"
        "movk w8, #2, lsl #16\n"
        "cmp  w28, w8\n"
        "b.lo 1f\n"
        "mov  w27, #0x30\n"
        "mov  w8, #0x0200\n"
        "movk w8, #2, lsl #16\n"
        "cmp  w28, w8\n"
        "b.lo 1f\n"
        "mov  w27, #0x34\n"
        "mov  w8, #0x0300\n"
        "movk w8, #2, lsl #16\n"
        "cmp  w28, w8\n"
        "b.lo 1f\n"
        "mov  w27, #0x40\n"
        "1:\n"
        "cmp  w26, w27\n"
        "b.lo 4f\n"
        "b    pmap_cs_cd_ver_ok\n"
        "2:\n"
        "mov  w8, #0x0600\n"
        "movk w8, #2, lsl #16\n"
        "cmp  w28, w8\n"
        "b.hi 5f\n"
        "3:\n"
        "b    pmap_cs_cd_bad_ver\n"
        "4:\n"
        "b    pmap_cs_cd_too_short\n"
        "5:\n"
        "b    pmap_cs_cd_ver_gt206\n"
    );
}

__attribute__((naked)) void cave_pmap_cs_cd_team(void) {
    __asm__ volatile(
        "mov  w8, #0x0200\n"
        "movk w8, #2, lsl #16\n"
        "cmp  w28, w8\n"
        "b.lo 1f\n"
        "ldr  w8, [x25, #0x30]\n"
        "b    pmap_cs_cd_team_resume\n"
        "1:\n"
        "b    pmap_cs_cd_team_skip\n"
    );
}

__attribute__((naked)) void cave_pmap_cs_cd_limit64(void) {
    __asm__ volatile(
        "mov  w9, #0x0300\n"
        "movk w9, #2, lsl #16\n"
        "cmp  w28, w9\n"
        "b.lo 1f\n"
        "ldr  x9, [x25, #0x38]\n"
        "b    pmap_cs_cd_limit64_resume\n"
        "1:\n"
        "mov  x9, #0\n"
        "mov  w10, #0\n"
        "mov  w12, #0\n"
        "b    pmap_cs_cd_limit64_skip\n"
    );
}

__attribute__((naked)) void cave_pmap_cs_cd_execseg(void) {
    __asm__ volatile(
        "mov  w10, #0x0400\n"
        "movk w10, #2, lsl #16\n"
        "cmp  w28, w10\n"
        "b.lo 1f\n"
        "ldp  x10, x11, [x25, #0x40]\n"
        "b    pmap_cs_cd_execseg_resume\n"
        "1:\n"
        "strb wzr, [x21, #0x1a0]\n"
        "b    pmap_cs_cd_execseg_skip\n"
    );
}
