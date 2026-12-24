/*
 * pmap_vtophys_4k_cave.c — 4-level 4 KiB page-table walk for pmap_vtophys()
 *
 * pmap_vtophys() is called from BOTH normal EL1 kernel code (e.g. AppleARMPlatform /
 * kvtophys) and PPL mode (PPL[12] pmap_find_pa_internal). Under Apple Silicon APRR:
 *   - com.apple.kernel.__TEXT_EXEC (w6=0): executable in BOTH normal kernel & PPL
 *   - segPLKTEXTEXEC / kexts (w6=1):       executable in normal kernel ONLY (PXN in PPL)
 *   - com.apple.kernel.__PPLTEXT (w6=3):   executable in PPL ONLY (PXN in normal kernel)
 *
 * Therefore this tiny cave MUST reside in com.apple.kernel.__TEXT_EXEC (w6=0).
 * Compiled with -mgeneral-regs-only -Oz via patcher/kcc.py (0 bytes of .bss).
 */

#include <stdint.h>

extern uint64_t ml_static_ptovirt(uint64_t pa);
extern void     pmap_vtophys_resume(void);
extern void     write_pte_tlbi_resume(void);
extern void     write_pte_tlbi_done(void);

uint64_t pmap4k_vtophys_impl(const void *pmap, uint64_t va) {
    if (va >= 0x0000800000000000ULL) return 0ULL;
    uint64_t *l0 = *(uint64_t * const *)((const uint8_t *)pmap + 0x00u);
    if (!l0) return 0ULL;
    uint64_t e0 = l0[(va >> 39) & 0x1ffu];
    if ((e0 & 3ULL) != 3ULL) return 0ULL;
    uint64_t *l1 = (uint64_t *)ml_static_ptovirt(e0 & 0x0000fffffffff000ULL);
    uint64_t e1 = l1[(va >> 30) & 0x1ffu];
    if ((e1 & 3ULL) != 3ULL) return 0ULL;
    uint64_t *l2 = (uint64_t *)ml_static_ptovirt(e1 & 0x0000fffffffff000ULL);
    uint64_t e2 = l2[(va >> 21) & 0x1ffu];
    if ((e2 & 3ULL) != 3ULL) return 0ULL;
    uint64_t *l3 = (uint64_t *)ml_static_ptovirt(e2 & 0x0000fffffffff000ULL);
    uint64_t pte = l3[(va >> 12) & 0x1ffu];
    if ((pte & 3ULL) != 3ULL) return 0ULL;
    return (pte & 0x0000fffffffff000ULL) | (va & 0xfffULL);
}

__attribute__((naked)) void cave_pmap4k_vtophys_tramp(void) {
    __asm__ volatile(
        "cbz  x0, 1f\n"
        "ldrb w16, [x0, #0xca]\n"
        "cbnz w16, pmap4k_vtophys_impl\n"
        "1:\n"
        "ldr  x8, [x0, #0x10]\n"
        "b    pmap_vtophys_resume\n"
    );
}

/*
 * write_pte() TLBI hook (in com.apple.kernel.__TEXT_EXEC for dual kernel+PPL RX):
 * Stock write_pte masks (va >> 12) & ~3 (16 KiB aligned) and steps by +4, leaving
 * 4 KiB subpages (+0x1000/+0x2000/+0x3000) stale in the TLB. Flush the exact 4 KiB
 * VA + ASID for pmap->is_4k maps.
 */
__attribute__((naked)) void cave_write_pte_tlbi_tramp(void) {
    __asm__ volatile(
        "ldrb w16, [x0, #0xca]\n"
        "cbnz w16, 1f\n"
        "ldrb w13, [x0, #0xc9]\n"
        "b    write_pte_tlbi_resume\n"
        "1:\n"
        "ldrh w14, [x0, #0xbc]\n"
        "ubfx x9, x4, #12, #44\n"
        "orr  x9, x9, x14, lsl #48\n"
        "tlbi vale1is, x9\n"
        "b    write_pte_tlbi_done\n"
    );
}
