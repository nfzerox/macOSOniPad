/*
 * hotreload_cave.c - Opt-in debug kernel hot-reload & live patch syscall (#437).
 *
 * ONLY compiled and linked into the kernelcache when MACOSONIPAD_DEBUG_HOTRELOAD=1
 * (disabled by default in release/public builds).
 *
 * Paired with the KTRR/AMCC lockdown bypasses in kernel_patches.py, this syscall
 * enables fast (~2 s) SSH iteration of kernel caves and hook branches without DFU
 * reboots:
 *   op = 0 (INFO):       return live slide, scratch exec slot, KTRR_LOCK_EL1, APRR_EL1
 *   op = 1 (KREAD):      page-validated kernel memory read
 *   op = 2 (KWRITE):     1-page PPL-PTE window kernel write (works on __TEXT_EXEC,
 *                        __DATA_CONST, __PPLDATA, and __DATA using Apple's exact PPL
 *                        APRR_EL1 value + `at s1e1w` pre-write validation)
 *   op = 3 (MULTI_INSN): atomic batch patch of up to 32 aligned 32-bit instructions
 *   op = 4 (PAC_WRITE):  PAC-sign (IA/IB/DA/DB, addr_div 0/1, 16-bit div) & write u64
 *
 * Security: gated by suser(kauth_cred_get(), NULL) == 0 (root-only).
 */

#include <stdint.h>
#include <stddef.h>

extern void *kauth_cred_get(void);
extern int suser(void *cred, uint16_t *acflag);
extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern uint64_t ml_static_ptovirt(uint64_t pa);
extern void *IOMallocAligned(uint64_t size, uint64_t alignment);
#if defined(HOTRELOAD_HAS_SOFTREBOOT) && HOTRELOAD_HAS_SOFTREBOOT
extern char k_PE_state[];
extern int kexec_pick_target_cpu(uint64_t *out_mpidr);
extern int kexec_trigger_from_xnu(uint64_t target_cpu);
#ifndef KEXEC_PE_BOOTARGS_OFF
#define KEXEC_PE_BOOTARGS_OFF 0xA0ULL
#endif
#define KEXEC_MAGIC           0x534F465452454254ULL
#define KEXEC_REGION_B_OFF    0x05000000ULL
#define KEXEC_REGION_B_MAX    (80ULL * 1024ULL * 1024ULL)
struct kexec_info_out {
    uint64_t magic;
    uint64_t carveout_base;
    uint64_t boot_args_phys;
    uint64_t kernel_phys_base;
    uint64_t top_of_kdata;
    uint64_t xnu_start_phys;
    uint64_t kc_size;
    uint64_t region_a_phys;
    uint64_t region_b_phys;
    uint64_t region_b_len;
    uint64_t region_b_ready;
    uint64_t boot_count;
};
#endif

#define EPERM   1
#define ENOMEM  12
#define EACCES  13
#define EFAULT  14
#define EINVAL  22

#define HOTRELOAD_MAGIC 0x484F54524C443031ULL /* "HOTRLD01" */
#define MAX_RW_LEN      (128U * 1024U)
#define MAX_MULTI_INSNS 32U

/* Official XNU normal & PPL APRR_EL1 values on Apple Silicon (verified from kernelcache).
 * Using ONLY Apple's exact PPL value guarantees the exception vector APRR check
 * never rejects us, while making PPL page-table pages (nibble 2) RW- and keeping
 * normal kernel RW- pages (nibble 3) RW-. */
#define APRR_NORMAL_VAL 0x4455405464666477ULL
#define APRR_PPL_VAL    0x4455405564666677ULL

#define PA_PAGE_MASK    0x0000FFFFFFFFC000ULL
#define PTE_CONTIG_BIT  (1ULL << 52)

#ifndef HOTRELOAD_UNSLID_VA
#define HOTRELOAD_UNSLID_VA 0ULL
#endif

#ifndef HOTRELOAD_SCRATCH_UNSLID_VA
#define HOTRELOAD_SCRATCH_UNSLID_VA 0ULL
#endif

#ifndef HOTRELOAD_SCRATCH_SIZE
#define HOTRELOAD_SCRATCH_SIZE 0ULL
#endif

struct hotreload_args {
    uint64_t op;
    uint64_t a1;
    uint64_t a2;
    uint64_t a3;
};

struct hotreload_info {
    uint64_t magic;
    uint64_t live_fn_va;
    uint64_t unslid_fn_va;
    uint64_t kernel_slide;
    uint64_t scratch_va;
    uint64_t scratch_size;
    uint64_t ktrr_lock_el1;
    uint64_t aprr_el1;
};

struct multi_insn_entry {
    uint64_t kva;
    uint32_t insn;
    uint32_t pad;
};

/* Cached 1-page wired RW- mapping and its L3 PTE address (allocated lazily once). */
static uint64_t g_hr_win_va;
static uint64_t g_hr_win_pte_va;
static uint64_t g_hr_win_orig_pte;
static uint32_t g_hr_lock;

static inline void hr_lock_acquire(void) {
    while (__atomic_exchange_n(&g_hr_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("yield" ::: "memory");
    }
}

static inline void hr_lock_release(void) {
    __atomic_store_n(&g_hr_lock, 0u, __ATOMIC_RELEASE);
}

static inline uint64_t kvtop_inline(uint64_t va) {
    uint64_t daif, par;
    __asm__ volatile(
        "mrs %0, daif\n"
        "msr daifset, #7\n"
        "at s1e1r, %2\n"
        "isb\n"
        "mrs %1, par_el1\n"
        "msr daif, %0\n"
        : "=&r"(daif), "=&r"(par)
        : "r"(va)
        : "memory"
    );
    if (par & 1ULL) {
        return 0;
    }
    return (par & 0x0000FFFFFFFFF000ULL) | (va & 0xFFFULL);
}

static inline uint64_t at_s1e1w_noirq(uint64_t va) {
    uint64_t par;
    __asm__ volatile(
        "at s1e1w, %1\n"
        "isb\n"
        "mrs %0, par_el1\n"
        : "=r"(par)
        : "r"(va)
        : "memory"
    );
    return par;
}

static inline uint64_t aprr_to_ppl(uint64_t saved) {
    if (saved == APRR_NORMAL_VAL) {
        return APRR_PPL_VAL;
    }
    /* Flip nibble 2 (PPL data) to 6 (RW-) and nibble 8 (PPL text) to 5 (R-X). */
    return (saved & ~0x0000000F00000F00ULL) | 0x0000000500000600ULL;
}

static inline void clean_dcache_range(uint64_t start, uint64_t len) {
    uint64_t p = start & ~63ULL;
    uint64_t end = start + len;
    while (p < end) {
        __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
        p += 64ULL;
    }
}

static inline void tlbi_vaale1is_page(uint64_t va) {
    uint64_t arg = (va >> 12) & 0x00000FFFFFFFFFFCULL;
    __asm__ volatile(
        "dsb ish\n"
        "tlbi vaale1is, %0\n"
        "dsb ish\n"
        "isb\n"
        :: "r"(arg) : "memory"
    );
}

static int ensure_ppl_window(void) {
    if (__atomic_load_n(&g_hr_win_pte_va, __ATOMIC_ACQUIRE) != 0ULL) {
        return 0;
    }

    void *p = IOMallocAligned(0x4000ULL, 0x4000ULL);
    if (!p) {
        return ENOMEM;
    }
    /* Touch the page so it is faulted and mapped in TTBR1. */
    *(volatile uint8_t *)p = 0;

    uint64_t win_va = (uint64_t)(uintptr_t)p;
    if ((win_va & 0x3FFFULL) != 0ULL) {
        return EFAULT;
    }
    uint64_t win_pa = kvtop_inline(win_va);
    if (!win_pa) {
        return EFAULT;
    }

    /* Walk TTBR1 16 KiB 3-level tables (exact shifts from ml_static_protect):
     *   L1: bits [38:36] (3 bits)
     *   L2: bits [35:25] (11 bits)
     *   L3: bits [24:14] (11 bits)
     */
    uint64_t ttbr1 = 0;
    __asm__ volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    uint64_t l1_pa = ttbr1 & PA_PAGE_MASK;
    uint64_t l1_va = ml_static_ptovirt(l1_pa);
    if (!l1_va || kvtop_inline(l1_va) != l1_pa) {
        return EFAULT;
    }

    uint64_t l1e = ((const volatile uint64_t *)(uintptr_t)l1_va)[(win_va >> 36) & 0x7ULL];
    if ((l1e & 3ULL) != 3ULL) {
        return EFAULT;
    }
    uint64_t l2_pa = l1e & PA_PAGE_MASK;
    uint64_t l2_va = ml_static_ptovirt(l2_pa);
    if (!l2_va || kvtop_inline(l2_va) != l2_pa) {
        return EFAULT;
    }

    uint64_t l2e = ((const volatile uint64_t *)(uintptr_t)l2_va)[(win_va >> 25) & 0x7FFULL];
    if ((l2e & 3ULL) != 3ULL) {
        /* L2 block instead of L3 table: refuse to touch. */
        return EFAULT;
    }
    uint64_t l3_pa = l2e & PA_PAGE_MASK;
    uint64_t l3_va = ml_static_ptovirt(l3_pa);
    if (!l3_va || kvtop_inline(l3_va) != l3_pa) {
        return EFAULT;
    }

    uint64_t pte_va = l3_va + (((win_va >> 14) & 0x7FFULL) << 3);
    uint64_t orig_pte = *(const volatile uint64_t *)(uintptr_t)pte_va;
    if ((orig_pte & 3ULL) != 3ULL) {
        return EFAULT;
    }
    if ((orig_pte & PA_PAGE_MASK) != (win_pa & PA_PAGE_MASK)) {
        return EFAULT;
    }

    hr_lock_acquire();
    if (g_hr_win_pte_va == 0ULL) {
        g_hr_win_va = win_va;
        g_hr_win_orig_pte = orig_pte;
        __atomic_store_n(&g_hr_win_pte_va, pte_va, __ATOMIC_RELEASE);
    }
    hr_lock_release();
    return 0;
}

static int write_via_ppl_window(uint64_t orig_va, uint64_t target_pa, const uint8_t *src, uint64_t n) {
    int err = ensure_ppl_window();
    if (err) {
        return err;
    }

    uint64_t win_va = g_hr_win_va;
    volatile uint64_t *win_pte = (volatile uint64_t *)(uintptr_t)g_hr_win_pte_va;
    uint64_t orig_pte = g_hr_win_orig_pte;
    uint64_t target_page_pa = target_pa & PA_PAGE_MASK;
    uint64_t win_dst = win_va + (target_pa & 0x3FFFULL);
    uint64_t new_pte = (orig_pte & ~(PA_PAGE_MASK | PTE_CONTIG_BIT)) | target_page_pa;

    hr_lock_acquire();

    uint64_t daif, saved_aprr;
    __asm__ volatile("mrs %0, daif\nmsr daifset, #0xf" : "=r"(daif) :: "memory");
    __asm__ volatile("mrs %0, s3_4_c15_c2_1" : "=r"(saved_aprr));
    uint64_t ppl_aprr = aprr_to_ppl(saved_aprr);
    __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(ppl_aprr) : "memory");

    /* Verify PTE page is writable under PPL APRR BEFORE touching it. */
    if (at_s1e1w_noirq((uint64_t)(uintptr_t)win_pte) & 1ULL) {
        __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(saved_aprr) : "memory");
        __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
        hr_lock_release();
        return EACCES;
    }

    *win_pte = new_pte;
    tlbi_vaale1is_page(win_va);

    /* Verify remapped window page translates RW- to exact target physical page. */
    uint64_t par = at_s1e1w_noirq(win_dst);
    if ((par & 1ULL) != 0ULL || (par & PA_PAGE_MASK) != target_page_pa) {
        *win_pte = orig_pte;
        tlbi_vaale1is_page(win_va);
        __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(saved_aprr) : "memory");
        __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
        hr_lock_release();
        return EFAULT;
    }

    if (n == 4ULL && (win_dst & 3ULL) == 0ULL) {
        uint32_t v = (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
                     ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
        *(volatile uint32_t *)(uintptr_t)win_dst = v;
    } else if (n == 8ULL && (win_dst & 7ULL) == 0ULL) {
        uint64_t v = 0;
        for (uint64_t i = 0; i < 8; i++) {
            v |= ((uint64_t)src[i]) << (i * 8);
        }
        *(volatile uint64_t *)(uintptr_t)win_dst = v;
    } else {
        volatile uint8_t *dst = (volatile uint8_t *)(uintptr_t)win_dst;
        for (uint64_t i = 0; i < n; i++) {
            dst[i] = src[i];
        }
    }

    __asm__ volatile("dsb ish" ::: "memory");
    clean_dcache_range(win_dst, n);
    if (orig_va != 0ULL) {
        clean_dcache_range(orig_va, n);
    }
    __asm__ volatile("dsb ish" ::: "memory");

    *win_pte = orig_pte;
    tlbi_vaale1is_page(win_va);

    __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(saved_aprr) : "memory");
    __asm__ volatile("ic ialluis\ndsb ish\nisb" ::: "memory");
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");

    hr_lock_release();
    return 0;
}

#if defined(HOTRELOAD_HAS_SOFTREBOOT) && HOTRELOAD_HAS_SOFTREBOOT
static uint64_t get_kexec_carveout_pa(void) {
    uint64_t ba = *(const volatile uint64_t *)(k_PE_state + KEXEC_PE_BOOTARGS_OFF);
    if (!ba) return 0ULL;
    uint64_t phys_base = *(const volatile uint64_t *)(uintptr_t)(ba + 0x10ULL);
    uint64_t mem_size  = *(const volatile uint64_t *)(uintptr_t)(ba + 0x18ULL);
    uint64_t c = phys_base + mem_size;
    if (c < 0x800000000ULL || c > 0x1000000000ULL || (c & 0xFFFFFULL) != 0ULL) {
        return 0ULL;
    }
    return c;
}

static int read_phys_via_ppl_window(uint64_t target_pa, uint8_t *dst, uint64_t n) {
    int err = ensure_ppl_window();
    if (err) return err;
    uint64_t win_va = g_hr_win_va;
    volatile uint64_t *win_pte = (volatile uint64_t *)(uintptr_t)g_hr_win_pte_va;
    uint64_t orig_pte = g_hr_win_orig_pte;
    uint64_t target_page_pa = target_pa & PA_PAGE_MASK;
    uint64_t win_src = win_va + (target_pa & 0x3FFFULL);
    uint64_t new_pte = (orig_pte & ~(PA_PAGE_MASK | PTE_CONTIG_BIT)) | target_page_pa;

    hr_lock_acquire();
    uint64_t daif, saved_aprr;
    __asm__ volatile("mrs %0, daif\nmsr daifset, #0xf" : "=r"(daif) :: "memory");
    __asm__ volatile("mrs %0, s3_4_c15_c2_1" : "=r"(saved_aprr));
    uint64_t ppl_aprr = aprr_to_ppl(saved_aprr);
    __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(ppl_aprr) : "memory");
    if (at_s1e1w_noirq((uint64_t)(uintptr_t)win_pte) & 1ULL) {
        __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(saved_aprr) : "memory");
        __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
        hr_lock_release();
        return EACCES;
    }
    *win_pte = new_pte;
    tlbi_vaale1is_page(win_va);
    clean_dcache_range(win_src, n);
    const volatile uint8_t *src = (const volatile uint8_t *)(uintptr_t)win_src;
    for (uint64_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
    *win_pte = orig_pte;
    tlbi_vaale1is_page(win_va);
    __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(saved_aprr) : "memory");
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
    hr_lock_release();
    return 0;
}
#endif

static inline uint64_t sign_pac_ptr(uint64_t ptr, uint64_t slot_va, uint64_t flags) {
    uint64_t key = flags & 3ULL;
    uint64_t addr_div = (flags >> 2) & 1ULL;
    uint64_t div = (flags >> 16) & 0xFFFFULL;
    uint64_t ctx = addr_div
        ? ((slot_va & 0x0000FFFFFFFFFFFFULL) | (div << 48))
        : div;
    if (key == 0ULL) {
        __asm__ volatile("pacia %0, %1" : "+r"(ptr) : "r"(ctx));
    } else if (key == 1ULL) {
        __asm__ volatile("pacib %0, %1" : "+r"(ptr) : "r"(ctx));
    } else if (key == 2ULL) {
        __asm__ volatile("pacda %0, %1" : "+r"(ptr) : "r"(ctx));
    } else {
        __asm__ volatile("pacdb %0, %1" : "+r"(ptr) : "r"(ctx));
    }
    return ptr;
}

int cave_hotreload(void *p, struct hotreload_args *uap, int32_t *retval) {
    (void)p;
    if (suser(kauth_cred_get(), (void *)0) != 0) {
        return EPERM;
    }
    if (retval) {
        *retval = 0;
    }

    uint64_t op = uap->op;

    if (op == 0ULL) {
        /* INFO */
        struct hotreload_info info;
        uint64_t live_fn = (uint64_t)(uintptr_t)&cave_hotreload;
        uint64_t unslid_fn = (uint64_t)HOTRELOAD_UNSLID_VA;
        uint64_t slide = live_fn - unslid_fn;
        uint64_t ktrr_lock = 0, aprr = 0;
        __asm__ volatile("mrs %0, s3_4_c15_c2_2" : "=r"(ktrr_lock));
        __asm__ volatile("mrs %0, s3_4_c15_c2_1" : "=r"(aprr));

        info.magic = HOTRELOAD_MAGIC;
        info.live_fn_va = live_fn;
        info.unslid_fn_va = unslid_fn;
        info.kernel_slide = slide;
        info.scratch_va = ((uint64_t)HOTRELOAD_SCRATCH_UNSLID_VA != 0ULL)
            ? ((uint64_t)HOTRELOAD_SCRATCH_UNSLID_VA + slide)
            : 0ULL;
        info.scratch_size = (uint64_t)HOTRELOAD_SCRATCH_SIZE;
        info.ktrr_lock_el1 = ktrr_lock;
        info.aprr_el1 = aprr;
        return copyout(&info, uap->a1, sizeof(info));
    }

    if (op == 1ULL) {
        /* KREAD: a1=kva, a2=ubuf, a3=len */
        uint64_t kva = uap->a1;
        uint64_t ubuf = uap->a2;
        uint64_t len = uap->a3;
        if (len == 0ULL || len > MAX_RW_LEN) {
            return EINVAL;
        }
        uint8_t tmp[256];
        uint64_t off = 0;
        while (off < len) {
            uint64_t cur = kva + off;
            uint64_t page_rem = 0x4000ULL - (cur & 0x3FFFULL);
            uint64_t chunk = len - off;
            if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
            if (chunk > page_rem) chunk = page_rem;
            if (!kvtop_inline(cur)) {
                return EFAULT;
            }
            const volatile uint8_t *src = (const volatile uint8_t *)(uintptr_t)cur;
            for (uint64_t i = 0; i < chunk; i++) {
                tmp[i] = src[i];
            }
            int err = copyout(tmp, ubuf + off, chunk);
            if (err) {
                return err;
            }
            off += chunk;
        }
        return 0;
    }

    if (op == 2ULL) {
        /* KWRITE: a1=kva, a2=ubuf, a3=len */
        uint64_t kva = uap->a1;
        uint64_t ubuf = uap->a2;
        uint64_t len = uap->a3;
        if (len == 0ULL || len > MAX_RW_LEN) {
            return EINVAL;
        }
        uint8_t tmp[256];
        uint64_t off = 0;
        while (off < len) {
            uint64_t cur = kva + off;
            uint64_t page_rem = 0x4000ULL - (cur & 0x3FFFULL);
            uint64_t chunk = len - off;
            if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
            if (chunk > page_rem) chunk = page_rem;
            int err = copyin(ubuf + off, tmp, chunk);
            if (err) {
                return err;
            }
            uint64_t pa = kvtop_inline(cur);
            if (!pa) {
                return EFAULT;
            }
            err = write_via_ppl_window(cur, pa, tmp, chunk);
            if (err) {
                return err;
            }
            off += chunk;
        }
        return 0;
    }

    if (op == 3ULL) {
        /* MULTI_INSN: a1=ubuf (array of multi_insn_entry), a2=count */
        uint64_t ubuf = uap->a1;
        uint64_t count = uap->a2;
        if (count == 0ULL || count > MAX_MULTI_INSNS) {
            return EINVAL;
        }
        struct multi_insn_entry ents[MAX_MULTI_INSNS];
        uint64_t pas[MAX_MULTI_INSNS];
        int err = copyin(ubuf, ents, count * sizeof(ents[0]));
        if (err) {
            return err;
        }
        for (uint64_t i = 0; i < count; i++) {
            if ((ents[i].kva & 3ULL) != 0ULL) {
                return EINVAL;
            }
            pas[i] = kvtop_inline(ents[i].kva);
            if (!pas[i]) {
                return EFAULT;
            }
        }
        err = ensure_ppl_window();
        if (err) {
            return err;
        }

        uint64_t win_va = g_hr_win_va;
        volatile uint64_t *win_pte = (volatile uint64_t *)(uintptr_t)g_hr_win_pte_va;
        uint64_t orig_pte = g_hr_win_orig_pte;
        uint64_t cur_mapped_pa = ~0ULL;

        hr_lock_acquire();

        uint64_t daif, saved_aprr;
        __asm__ volatile("mrs %0, daif\nmsr daifset, #0xf" : "=r"(daif) :: "memory");
        __asm__ volatile("mrs %0, s3_4_c15_c2_1" : "=r"(saved_aprr));
        uint64_t ppl_aprr = aprr_to_ppl(saved_aprr);
        __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(ppl_aprr) : "memory");

        if (at_s1e1w_noirq((uint64_t)(uintptr_t)win_pte) & 1ULL) {
            __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(saved_aprr) : "memory");
            __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
            hr_lock_release();
            return EACCES;
        }

        int rc = 0;
        for (uint64_t i = 0; i < count; i++) {
            uint64_t page_pa = pas[i] & PA_PAGE_MASK;
            uint64_t win_dst = win_va + (pas[i] & 0x3FFFULL);
            if (page_pa != cur_mapped_pa) {
                *win_pte = (orig_pte & ~(PA_PAGE_MASK | PTE_CONTIG_BIT)) | page_pa;
                tlbi_vaale1is_page(win_va);
                cur_mapped_pa = page_pa;
            }
            uint64_t par = at_s1e1w_noirq(win_dst);
            if ((par & 1ULL) != 0ULL || (par & PA_PAGE_MASK) != page_pa) {
                rc = EFAULT;
                break;
            }
            *(volatile uint32_t *)(uintptr_t)win_dst = ents[i].insn;
            __asm__ volatile("dsb ish" ::: "memory");
            clean_dcache_range(win_dst, 4ULL);
            clean_dcache_range(ents[i].kva, 4ULL);
        }
        __asm__ volatile("dsb ish" ::: "memory");

        *win_pte = orig_pte;
        tlbi_vaale1is_page(win_va);

        __asm__ volatile("msr s3_4_c15_c2_1, %0\nisb" :: "r"(saved_aprr) : "memory");
        __asm__ volatile("ic ialluis\ndsb ish\nisb" ::: "memory");
        __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");

        hr_lock_release();
        return rc;
    }

    if (op == 4ULL) {
        /* PAC_WRITE: a1=slot_va, a2=raw_target_ptr, a3=pac_flags */
        uint64_t slot_va = uap->a1;
        uint64_t raw_ptr = uap->a2;
        uint64_t flags = uap->a3;
        if ((slot_va & 7ULL) != 0ULL) {
            return EINVAL;
        }
        uint64_t pa = kvtop_inline(slot_va);
        if (!pa) {
            return EFAULT;
        }
        uint64_t signed_ptr = sign_pac_ptr(raw_ptr, slot_va, flags);
        uint8_t bytes[8];
        for (int i = 0; i < 8; i++) {
            bytes[i] = (uint8_t)((signed_ptr >> (i * 8)) & 0xFFULL);
        }
        return write_via_ppl_window(slot_va, pa, bytes, 8ULL);
    }

#if defined(HOTRELOAD_HAS_SOFTREBOOT) && HOTRELOAD_HAS_SOFTREBOOT
    if (op == 5ULL) {
        /* KEXEC_INFO: a1=ubuf (struct kexec_info_out) */
        uint64_t carveout = get_kexec_carveout_pa();
        if (!carveout) return EFAULT;
        uint64_t raw[12];
        int err = read_phys_via_ppl_window(carveout, (uint8_t *)raw, sizeof(raw));
        if (err) return err;
        struct kexec_info_out ki;
        ki.magic            = raw[0];
        ki.carveout_base    = carveout;
        ki.boot_args_phys   = raw[1];
        ki.kernel_phys_base = raw[2];
        ki.top_of_kdata     = raw[3];
        ki.xnu_start_phys   = raw[4];
        ki.kc_size          = raw[5];
        ki.region_a_phys    = raw[6];
        ki.region_b_phys    = raw[7];
        ki.region_b_len     = raw[8];
        ki.region_b_ready   = raw[9];
        ki.boot_count       = raw[10];
        return copyout(&ki, uap->a1, sizeof(ki));
    }

    if (op == 6ULL) {
        /* KEXEC_STAGE: a1=offset_in_region_b, a2=ubuf, a3=len */
        uint64_t reg_off = uap->a1;
        uint64_t ubuf = uap->a2;
        uint64_t len = uap->a3;
        if (len == 0ULL || len > MAX_RW_LEN || reg_off + len > KEXEC_REGION_B_MAX) {
            return EINVAL;
        }
        uint64_t carveout = get_kexec_carveout_pa();
        if (!carveout) return EFAULT;
        uint64_t magic = 0;
        int err = read_phys_via_ppl_window(carveout, (uint8_t *)&magic, 8ULL);
        if (err || magic != KEXEC_MAGIC) return EFAULT;

        uint8_t tmp[512];
        uint64_t off = 0;
        while (off < len) {
            uint64_t cur_pa = carveout + KEXEC_REGION_B_OFF + reg_off + off;
            uint64_t page_rem = 0x4000ULL - (cur_pa & 0x3FFFULL);
            uint64_t chunk = len - off;
            if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
            if (chunk > page_rem) chunk = page_rem;
            err = copyin(ubuf + off, tmp, chunk);
            if (err) return err;
            err = write_via_ppl_window(0ULL, cur_pa, tmp, chunk);
            if (err) return err;
            off += chunk;
        }
        return 0;
    }

    if (op == 7ULL) {
        /* KEXEC_GO: a1=region_b_len (0 = Region A fallback, >0 = boot Region B) */
        uint64_t rb_len = uap->a1;
        if (rb_len > KEXEC_REGION_B_MAX) return EINVAL;
        uint64_t carveout = get_kexec_carveout_pa();
        if (!carveout) return EFAULT;
        uint64_t magic = 0;
        int err = read_phys_via_ppl_window(carveout, (uint8_t *)&magic, 8ULL);
        if (err || magic != KEXEC_MAGIC) return EFAULT;
        if (rb_len > 0ULL) {
            uint64_t meta[2] = { rb_len, 1ULL };
            err = write_via_ppl_window(0ULL, carveout + 0x40ULL, (const uint8_t *)meta, sizeof(meta));
            if (err) return err;
        }
        uint64_t target_mpidr = 0;
        int target_cpu = kexec_pick_target_cpu(&target_mpidr);
        if (target_cpu < 0) return EFAULT;
        uint64_t arm[3] = { KEXEC_MAGIC, target_mpidr, rb_len > 0ULL ? 1ULL : 0ULL };
        err = write_via_ppl_window(0ULL, carveout + 0x180ULL, (const uint8_t *)arm, sizeof(arm));
        if (err) return err;
        return kexec_trigger_from_xnu((uint64_t)target_cpu) ? EFAULT : 0;
    }

    if (op == 8ULL) {
        /* PHYS_READ: a1=phys_addr (>= DRAM base 0x800000000), a2=ubuf, a3=len (up to 4096 B) */
        uint64_t pa = uap->a1;
        uint64_t ubuf = uap->a2;
        uint64_t len = uap->a3;
        if (pa < 0x800000000ULL || len == 0ULL || len > 4096ULL) return EINVAL;
        uint8_t tmp[512];
        uint64_t off = 0;
        while (off < len) {
            uint64_t chunk = len - off;
            if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
            uint64_t page_rem = 0x4000ULL - ((pa + off) & 0x3FFFULL);
            if (chunk > page_rem) chunk = page_rem;
            int err = read_phys_via_ppl_window(pa + off, tmp, chunk);
            if (err) return err;
            err = copyout(tmp, ubuf + off, chunk);
            if (err) return err;
            off += chunk;
        }
        return 0;
    }

    if (op == 9ULL) {
        /* PHYS_WRITE: a1=phys_addr (>= DRAM base 0x800000000), a2=ubuf, a3=len (up to 4096 B) */
        uint64_t pa = uap->a1;
        uint64_t ubuf = uap->a2;
        uint64_t len = uap->a3;
        if (pa < 0x800000000ULL || len == 0ULL || len > 4096ULL) return EINVAL;
        uint8_t tmp[512];
        uint64_t off = 0;
        while (off < len) {
            uint64_t chunk = len - off;
            if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
            uint64_t page_rem = 0x4000ULL - ((pa + off) & 0x3FFFULL);
            if (chunk > page_rem) chunk = page_rem;
            int err = copyin(ubuf + off, tmp, chunk);
            if (err) return err;
            err = write_via_ppl_window(0ULL, pa + off, tmp, chunk);
            if (err) return err;
            off += chunk;
        }
        return 0;
    }
#endif

    return EINVAL;
}
