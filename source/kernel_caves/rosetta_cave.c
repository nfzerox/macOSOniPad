/*
 * rosetta_cave.c — Rosetta 2 (x86_64) kernel exec & runtime support
 *
 * Works on top of patch_vm_47bit_va (T0SZ=17, 16 KiB user L1 tables, 47-bit user VA):
 *   1. _ml_grade_binary: accept CPU_TYPE_X86_64 (0x01000007) with grade 1 (below native arm64/arm64e).
 *   2. _exec_mach_imgact: treat CPU_TYPE_X86_64 as 64-bit addr/data identically to arm64.
 *   3. _load_machfile (vm_map_create_with_page_shift):
 *      - Register `sysctl.proc_translated` once on PID 1 exec.
 *      - For CPU_TYPE_X86_64: set vm_map max_offset = 0x7fffffe00000 (47-bit x86_64 VA ceiling)
 *        and map a 16 KiB RO x86_64 commpage at 0x7fffffe00000 with ARMv8.3-A APRR_EL0 RW/RX values
 *        (variant 1 -> msr S3_4_C15_C2_7, x8), CPU capabilities, and user_timebase_type.
 *   4. _load_unixthread: accept x86_THREAD_STATE64 (flavor 4, count 42) for x86_64 /usr/lib/dyld.
 *   5. _load_dylinker + _parse_machfile:
 *      - Allow "/usr/libexec/rosetta/runtime" alongside "/usr/lib/dyld".
 *      - After loading x86_64 /usr/lib/dyld at depth==1, load arm64 /usr/libexec/rosetta/runtime
 *        below SHARED_REGION_BASE_X86_64 (0x7ff800000000), preserve dyld's all_image_info_addr
 *        (dynlinker_mach_header), set result->is_rosetta (0x400) and IMGPF_NOJOP (0x80000000).
 *   6. _exec_mach_imgact (post task_set_dyld_info, before vm_map_switch_back):
 *      - Set/clear P_LTRANSLATED (0x20000) on proc->p_lflag (+0x444).
 *      - For Rosetta: open read-only fds for main_binary (imgp->ip_vp) and /usr/lib/dyld,
 *        decrement user sp by 24 bytes, and copyout [dyld_fd, dyld_mh, main_binary_fd] right
 *        below main_mh ([sp+0x18]) and argc ([sp+0x20]), matching /usr/libexec/rosetta/runtime _start.
 *   7. Mach trap #-108 (thread_set_x86_64_compat_trap): return KERN_SUCCESS (0) no-op on ARMv8.3-A
 *      (stock macOS libRosettaRuntime uses built-in translator_use_t8027_codegen software TSO).
 *   8. AMFI _policy_syscall cases 0x5c & 0x5d (oahd supplemental signing key hash + oahd-helper
 *      AOT CodeDirectory signature): supply a deterministic 32-byte key hash (0x5c) and 0x51-byte
 *      signature (0x5d) so /usr/libexec/rosetta/oahd & oahd-helper run cleanly instead of aborting
 *      on iPadOS AMFI's ENOSYS (which otherwise wedges PackageKit/system_installd behind universal
 *      packages like MRTConfigData and blocks Command Line Tools installs).
 *   9. Register hw.optional.x86_64 = 1 alongside sysctl.proc_translated.
 *  10. Real 4 KiB hardware TTBR0_EL1 page tables (paired with pmap_4k_cave.c in __PPLTEXT):
 *      - Pass PMAP_CREATE_FORCE_4K_PAGES (0x10) on x86_64 exec (_load_machfile) and fork()
 *        (_vm_map_fork), create x86_64 vm_maps with page_shift=12, provide 4-level
 *        pmap_vtophys(), and enable CPU_TYPE_X86_64 (0x7ff800000000, 32 GiB) in
 *        _vm_shared_region_enter with dynamic target_page_shift.
 *
 * Compiled with -mgeneral-regs-only -Oz via patcher/kcc.py.
 */

#include <stdint.h>

#define CPU_TYPE_X86_64             0x01000007u
#define CPU_TYPE_ARM64              0x0100000cu
#define X86_64_COMMPAGE_VA          0x00007fffffe00000ULL
#define ROSETTA_LOAD_ADDR           0x00007ff7fff00000ULL  /* 1 MiB below SHARED_REGION_BASE_X86_64 */
#define LOAD_RESULT_IS_ROSETTA      0x0400u
#define IMGPF_NOJOP                 0x80000000u
#define P_LTRANSLATED               0x00020000u
#define FREAD                       1
#define VM_PROT_READ                1
#define Z_WAITOK_ZERO               4

/* External kernel functions resolved at patch time */
extern void    *pmap_create_options(void *ledger, uint64_t size, uint32_t flags);
extern void     pmap_set_jit_entitled(void *pmap);
extern void    *vm_map_create_with_page_shift(void *pmap, uint64_t min, uint64_t max, int page_shift, uint32_t flags);
extern int      pmap_enter_options_addr(void *pmap, uint64_t v, uint64_t pa, int prot, int fault_type,
                                        uint32_t flags, int wired, uint32_t options);
extern uint64_t pmap_remove_options_internal(void *pmap, uint64_t start, uint64_t end, uint32_t options);
extern int      pmap_destroy_internal(void *pmap);
extern uint64_t sptm_kvtophys(uint64_t va);
extern void    *kalloc_data(uint64_t size, int flags);
extern void     kfree_data(void *ptr, uint64_t size);
extern int      k_strcmp(const char *a, const char *b);
extern int      load_dylinker(void *dlp, uint32_t cputype, void *map, void *thread,
                              int depth, uint64_t slide, void *result, void *imgp);
extern int      load_segment_orig(void *lcp, uint32_t filetype, void *control, int64_t pager_offset,
                                  int64_t macho_size, void *vp, void *map, int64_t slide,
                                  void *result, void *imgp);
extern void     exec_prefault_data(void *arg);
extern int      falloc_withinit(void *p, void *cred, void *ctx, void **fpp, int *fdp, void *init_fn, void *init_arg);
extern int      vnop_open(void *vp, int mode, void *ctx);
extern int      vnode_ref_ext(void *vp, int fmode, int flags);
extern int      vnode_lookup(const char *path, int flags, void **vpp, void *ctx);
extern void     vnode_put(void *vp);
extern int      vn_rdwr_64(int rw, void *vp, uint64_t base, int64_t len, int64_t offset,
                           int segflg, int ioflg, void *cred, int64_t *aresid, void *p);
extern void    *kauth_cred_get(void);
extern int      fp_getfvp(void *p, int fd, void **resultfp, void **resultvp);
extern int      file_drop(int fd);
extern void    *current_task(void);
extern void    *get_task_map(void *task);
extern int      mach_vm_allocate(void *map, uint64_t *addr, uint64_t size, int flags);
extern int      mach_vm_protect(void *map, uint64_t start, uint64_t size, int set_max, int new_prot);
extern int      vm_map_region_orig(void *map, uint64_t *address, uint64_t *size, int flavor,
                                   void *info, uint32_t *count, void *object_name);
extern int      vm_map_region_recurse_64_orig(void *map, uint64_t *address, uint64_t *size,
                                              uint32_t *depth, void *info, uint32_t *count);
extern int      mach_make_memory_entry_orig(void *map, uint64_t *size, uint64_t offset,
                                            int perm, uint64_t a4, void **obj, void *parent);
extern int      mach_vm_map_kernel_orig(void *map, uint64_t *address, uint64_t size, uint64_t mask,
                                        uint64_t vmk_flags, void *object, uint64_t offset, int copy,
                                        uint64_t prots, uint64_t inheritance, uint64_t extra0, uint64_t extra1);
extern int      mach_vm_remap_orig(void *target_map, uint64_t *address, uint64_t size, uint64_t mask,
                                   int flags, void *src_map, uint64_t memory_address, int copy,
                                   uint32_t *cur_prot, uint32_t *max_prot, int inheritance);
extern int      mach_vm_remap_new_orig(void *target_map, uint64_t *address, uint64_t size, uint64_t mask,
                                       int flags, void *src_map, uint64_t memory_address, int copy,
                                       uint32_t *cur_prot, uint32_t *max_prot, int inheritance);
struct vm_map_switch_ctx {
    void    *old_map;
    void    *sec_ptr;
    uint64_t sec_flags;
};
extern struct vm_map_switch_ctx vm_map_switch_with_sec_override(void *map, int sec);
extern void     vm_map_switch_back(struct vm_map_switch_ctx *ctx);
extern int      cdevsw_add(int index, const void *csw);
extern void    *devfs_make_node(uint32_t dev, int chrblk, uint32_t uid, uint32_t gid, int perms, const char *fmt);
extern void     cave_auditsdev_init(void);
extern int      dev_add_entry(const char *name, void *parent, int type, void *typeinfo, void *dnp, void *fs, void **dpp);
extern int      devfs_propogate(void *parent_dnp, void *de, void *vnode_arr);
extern void    *current_thread(void);
extern int      orig_mmap(void *p, void *uap, uint64_t *retval);
extern int      orig_mprotect(void *p, void *uap, int32_t *retval);
extern int      orig_munmap(void *p, void *uap, int32_t *retval);
extern int      orig_madvise(void *p, void *uap, int32_t *retval);
extern int      orig_bsdthread_terminate(void *p, void *uap, int32_t *retval);
extern int      orig_mach_vm_allocate_trap(void *args);
extern int      orig_mach_vm_deallocate_trap(void *args);
extern int      mach_vm_deallocate_kernel(void *map, uint64_t start, uint64_t size);
extern void     lck_mtx_lock(void *mtx);
extern void     lck_mtx_unlock(void *mtx);
extern void     procfdtbl_releasefd(void *p, int fd, void *fp);
extern int      fp_drop(void *p, int fd, void *fp, int locked);
extern int      copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int      copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern void    *current_proc(void);
extern int      proc_is_translated(void *p);
extern void     nanoseconds_to_absolutetime(uint64_t ns, uint64_t *result);
extern void     absolutetime_to_nanoseconds(uint64_t ticks, uint64_t *result);
extern void     sysctl_register_oid(void *oidp);
extern void     sysctl_register_oid_locked(void *oidp, void *oidp2);
extern int      sysctl_handle_int(void *oidp, void *arg1, int arg2, void *req);
extern int      sysctl_handle_quad(void *oidp, void *arg1, int arg2, void *req);
extern int      sysctl_handle_string(void *oidp, void *arg1, int arg2, void *req);
extern int      k_printf(const char *fmt, ...);
extern int      vm_fault_internal_orig(void *map, uint64_t vaddr, uint32_t fault_type,
                                       uint32_t change_wiring, int interruptible,
                                       uint64_t caller_pmap, uint64_t caller_pmap_addr,
                                       void *info, uint64_t stack_arg0);
extern uint64_t pmap_vtophys_fn(void *pmap, uint64_t va);

/* External kernel data addresses resolved as symbols */
extern uint8_t  k_arm64_commpage_ptr[];     /* pointer slot: *(uint8_t **)k_arm64_commpage_ptr */
extern uint8_t  k_vnops[];                  /* &vnops (DTYPE_VNODE = 1) */
extern uint8_t  k_sysctl_sysctl_children[]; /* &_sysctl__sysctl_children */
extern uint8_t  k_sysctl_kern_children[];   /* &_sysctl__kern_children */
extern uint8_t  k_sysctl_hw_children[];     /* &_sysctl__hw_children */
extern uint8_t  k_sysctl_hw_opt_children[]; /* &_sysctl__hw_optional_children */
extern uint8_t  k_max_mem[];                /* &_max_mem (hw.memsize_usable backing uint64_t) */
extern uint8_t  k_random_cdevsw[];          /* &_random_cdevsw (0x70 bytes PAC template) */
extern uint8_t  k_dev_root_ptr[];           /* &_dev_root */
extern uint8_t  k_devfs_mutex[];            /* &devfs_mutex */
extern uint8_t  k_cave_base_sym[];          /* code_va */
extern uint8_t  k_uu_dupfd_off_sym[];       /* code_va + uu_dupfd_off */

/* Externals for thread_raise_exception (MIG 3629) & x86_64 IOSurface/IOGPU ABI bridge */
extern void    *convert_port_to_thread(void *port);
extern void    *get_threadtask(void *thread);
extern int      exception_deliver(void *thread, int exception, int64_t *code, uint32_t codeCnt,
                                  void *exc_actions, void *lock);
extern int      thread_resume(void *thread);
extern void     thread_deallocate(void *thread);
extern uint8_t  k_NDR_record[];
extern uint8_t  k_realhost[];
extern uint8_t  k_iosurface_table_page[];
extern char     k_iosurface_ext_resume[];
extern char     k_iogpu_ext_resume[];
extern char     k_iogpu_nuc_resume[];

/* Resume points for inline assembly hooks */
extern void     ml_grade_binary_resume(void);
extern void     exec_imgact_cputype_resume(void);
extern void     vm_map_entry_cs_associate_resume(void);
extern void     load_unixthread_arm_resume(void);
extern void     load_unixthread_next_resume(void);
extern void     load_unixthread_pc_arm_resume(void);
extern void     load_unixthread_pc_next_resume(void);
extern void     amfi_policy_syscall_resume(void);
extern void     sysctl_register_oid_early_resume(void);
extern void     sr_enter_arm64_resume(void);
extern void     sr_enter_x86_64_create(void);
extern void     sr_enter_x86_64_reject(void);
extern void     load_segment_align_resume(void);
extern void     map_segment_resume(void);
extern void     ipc_validate_kmsg_resume(void);
extern void     ipc_validate_kmsg_dest_check(void);
extern void     parse_machfile_hdr_size_resume(void);
extern void     fatfile_getarch_match_resume(void);
extern void     vm_map_protect_resume(void);
extern void     mach_vm_behavior_set_resume(void);
extern void     mach_wait_until_trap_resume(void);
extern void     mk_timer_arm_internal_resume(void);
extern void     filt_timervalidate_resume(void);
extern void     gettimeofday_resume(void);

static const char k_rosetta_path[] = "/usr/libexec/rosetta/runtime";
static const char k_dyld_path[]    = "/usr/lib/dyld";
static const char k_oid_name[]     = "proc_translated";
static const char k_fmt_I[]        = "I";
static const char k_fmt_IU[]       = "IU";
static const char k_fmt_Q[]        = "Q";
static const char k_fmt_N[]        = "N";
static const char k_fmt_A[]        = "A";
static const char k_nm_sysv[]      = "sysv";
static const char k_nm_shm[]       = "shmmax\0shmmin\0shmmni\0shmseg\0shmall";
static const char k_nm_sem[]       = "semmni\0semmns\0semmnu\0semmsl\0semume";
static const char k_nm_memusable[] = "memsize_usable";
static const char k_nm_hvsup[]     = "hv_support";
static const char k_nm_opt_x86[]   = "x86_64";
static const char k_nm_anc_hw[]    = "__anchor__(_hw)";
static const char k_nm_anc_hwopt[] = "__anchor__(_hw_optional)";
static const char k_mach_arm64[]   = "arm64";
static const char k_mach_x86_64[]  = "x86_64";
static const uint8_t k_oah_key_hash[32] = {
    0x6d, 0x61, 0x63, 0x4f, 0x53, 0x4f, 0x6e, 0x69,
    0x50, 0x61, 0x64, 0x2d, 0x52, 0x6f, 0x73, 0x65,
    0x74, 0x74, 0x61, 0x2d, 0x4f, 0x41, 0x48, 0x2d,
    0x4b, 0x65, 0x79, 0x2d, 0x32, 0x37, 0x33, 0x31,
};
static const char k_nm_kern_rw_ints[] =
    "ds_supgroups_supported\0"
    "progressmeterenable\0"
    "progressmeter\0"
    "system_version_compat\0"
    "hibernategraphicsready\0"
    "hibernatewakenotification\0"
    "hibernatelockscreenready\0"
    "hibernatehidready\0";
static const char k_nm_kern_ro_zeros[] =
    "netboot\0"
    "hibernatemode\0"
    "hibernatecount\0";
static const char k_nm_kern_rw_strs[] =
    "hibernatefile\0"
    "osproductversioncompat\0"
    "bootsignature\0";
static const char k_log_ro_err[]   = "[ro] ld %llu:%llu\n";
static const char k_log_hw4k[]     = "[ro] mmfr0=%llx 4k=%llu\n";
static const char k_fd_links[]     = "stdin\0stdout\0stderr\0fd/0\0fd/1\0fd/2";

/* Darwin arm64 passes variadic args on the stack (not in x1..x7 like AAPCS64). */
__attribute__((naked)) static void darwin_printf2(const char *fmt, uint64_t a, uint64_t b) {
    __asm__ volatile(
        "stp x29, x30, [sp, #-32]!\n"
        "mov x29, sp\n"
        "sub sp, sp, #16\n"
        "stp x1, x2, [sp]\n"
        "bl  k_printf\n"
        "add sp, sp, #16\n"
        "ldp x29, x30, [sp], #32\n"
        "ret\n"
    );
}

/* BSS state */
static uint8_t *g_commpage_x86_64;
static uint64_t g_commpage_x86_64_pa;
static uint32_t g_sysctl_inited;
static uint32_t g_hw_anchors_inited;
static uint32_t g_4k_fault_logs;
static uint32_t g_has_hw_4k;          /* 1 iff ID_AA64MMFR0_EL1.TGran4 == 0; 0 on 16 KiB-only silicon */
static void    *g_hw_mutable_list;
static void    *g_hw_opt_mutable_list;
static uint64_t g_sysctl_oid_buf[12]; /* struct sysctl_oid (0x58 bytes) */
static uint64_t g_hw_anchor_buf[10];  /* struct sysctl_oid (0x50 bytes) */
static uint64_t g_hw_opt_anchor_buf[10];
static uint64_t g_fdesc_cdevsw[14];   /* struct cdevsw (0x70 bytes) */
struct map_vp_slot {
    void *map;
    void *vp;
};
static struct map_vp_slot g_load_vp_slots[8];
struct imgp_dyld_slot {
    void    *imgp;
    uint64_t dyld_mh;
};
static struct imgp_dyld_slot g_dyld_mh_ring[16];
static uint32_t g_dyld_mh_idx;
struct x86_exec_range_slot {
    void    *map;
    uint64_t start;
    uint64_t end;
};
#define X86_EXEC_RANGE_SLOTS 1024u
static struct x86_exec_range_slot *g_x86_exec_pages;
static uint32_t g_x86_exec_page_idx;
#define X86_RO_RANGE_SLOTS 512u

/* ============================================================================
 * PAC helpers (matching arm64e kernel schema diversifiers)
 * ============================================================================ */

static inline void *autda_disc(void *ptr, uint64_t addr, uint16_t disc) {
    uint64_t ctx = (addr & 0x0000ffffffffffffULL) | ((uint64_t)disc << 48);
    void *res = ptr;
    __asm__ volatile("autda %0, %1" : "+r"(res) : "r"(ctx));
    return res;
}

static inline void *pacda_disc(void *ptr, uint64_t addr, uint16_t disc) {
    uint64_t ctx = (addr & 0x0000ffffffffffffULL) | ((uint64_t)disc << 48);
    void *res = ptr;
    __asm__ volatile("pacda %0, %1" : "+r"(res) : "r"(ctx));
    return res;
}

static inline uint64_t pacia_const(uint64_t ptr, uint16_t disc) {
    uint64_t ctx = (uint64_t)disc;
    uint64_t res = ptr;
    __asm__ volatile("pacia %0, %1" : "+r"(res) : "r"(ctx));
    return res;
}

/* ============================================================================
 * 1. _ml_grade_binary: accept CPU_TYPE_X86_64 (0x01000007):
 *    - grade 1 natively (below arm64/arm64e)
 *    - grade 10 when parent process is already Rosetta-translated (matching
 *      macOS so x86_64 shells/tools stay x86_64 across exec of universal bins)
 * ============================================================================ */

int cave_grade_x86_64_for_current(void) {
    void *p = current_proc();
    return (p && proc_is_translated(p)) ? 100 : 1;
}

__attribute__((naked)) void cave_ml_grade_binary(void) {
    __asm__ volatile(
        "mov  w8, #7\n"
        "movk w8, #0x100, lsl #16\n"
        "cmp  w0, w8\n"
        "b.ne 1f\n"
        "b    cave_grade_x86_64_for_current\n"
        "1:\n"
        "mov  w8, #0xc\n"
        "b    ml_grade_binary_resume\n"
    );
}

/* Allow CPU_TYPE_X86_64 slices to reach _ml_grade_binary during unconstrained
 * fatfile_getbestarch (w25 == ~CPU_ARCH_MASK == 0x00ffffff), and treat exact
 * CPU_SUBTYPE_X86_64_ALL (3) requests (e.g. `open --arch x86_64`) as matching
 * x86_64h (8) slices too (matching macOS XNU). */
__attribute__((naked)) void cave_fatfile_getarch_match(void) {
    __asm__ volatile(
        "and  w10, w10, w25\n"
        "cbz  w10, 2f\n"
        "mov  w11, #0xffff\n"
        "movk w11, #0x00ff, lsl #16\n"
        "cmp  w25, w11\n"
        "b.ne 1f\n"
        "mov  w11, #7\n"
        "movk w11, #0x100, lsl #16\n"
        "cmp  w0, w11\n"
        "csel w10, wzr, w10, eq\n"
        "b    1f\n"
        "2:\n"
        "cbz  w9, 1f\n"
        "mov  w11, #7\n"
        "movk w11, #0x100, lsl #16\n"
        "cmp  w0, w11\n"
        "b.ne 1f\n"
        "cmp  w26, #3\n"
        "csel w9, wzr, w9, eq\n"
        "1:\n"
        "b    fatfile_getarch_match_resume\n"
    );
}

/* ============================================================================
 * 2. _exec_mach_imgact: treat CPU_TYPE_X86_64 as 64-bit identically to arm64
 * ============================================================================ */

__attribute__((naked)) void cave_exec_imgact_cputype_check(void) {
    __asm__ volatile(
        "mov  w9, #7\n"
        "movk w9, #0x100, lsl #16\n"
        "cmp  w8, w9\n"
        "b.eq 1f\n"
        "cmp  w8, w20\n"
        "b    exec_imgact_cputype_resume\n"
        "1:\n"
        "cmp  w8, w8\n"
        "b    exec_imgact_cputype_resume\n"
    );
}

/* ============================================================================
 * 3. sysctl.proc_translated + lazy x86_64 commpage + 47-bit x86_64 vm_map
 * ============================================================================ */

int cave_sysctl_proc_translated(void *oidp, void *arg1, int arg2, void *req) {
    (void)arg1;
    (void)arg2;
    int val = proc_is_translated(current_proc()) ? 1 : 0;
    return sysctl_handle_int(oidp, (void *)0, val, req);
}

/* macOS parity for hw.machine / uname -m: iPadOS XNU returns the device model
 * ("iPad8,9"), breaking Homebrew, rustup, pip wheel tags, Go/Node/CMake, and
 * Rosetta detection. Real macOS returns "arm64" natively and "x86_64" for
 * Rosetta-translated processes (while hw.model / hw.product keep "iPad8,9"). */
int cave_sysctl_hw_machine(void *oidp, void *arg1, int arg2, void *req) {
    (void)arg1;
    (void)arg2;
    const char *m = proc_is_translated(current_proc()) ? k_mach_x86_64 : k_mach_arm64;
    return sysctl_handle_string(oidp, (void *)(uintptr_t)m, 0, req);
}

/* macOS parity for hw.pagesize / hw.pagesize_compat (getpagesize / sysconf(_SC_PAGESIZE)):
 * Real Apple Silicon macOS returns 4096 for Rosetta 2 (P_LTRANSLATED) processes and 16384
 * natively. On 16 KiB-only silicon (!g_has_hw_4k), the x86_64 vm_map has hardware page_shift=14,
 * so stock _sysctl_pagesize returns 16384 — breaking Chromium PartitionAlloc PA_CHECK and
 * PLCrashReporter vm_size calculations. */
int cave_sysctl_hw_pagesize(void *oidp, void *arg1, int arg2, void *req) {
    (void)arg1;
    (void)arg2;
    int val = (proc_is_translated(current_proc())) ? 4096 : 16384;
    if (req && *(void **)((uint8_t *)req + 0x10u) != (void *)0 &&
        *(uint64_t *)((uint8_t *)req + 0x18u) == 4ULL) {
        return sysctl_handle_int(oidp, (void *)0, val, req);
    }
    int64_t qval = (int64_t)val;
    return sysctl_handle_quad(oidp, &qval, 0, req);
}

int cave_sysctl_hw_pagesize_compat(void *oidp, void *arg1, int arg2, void *req) {
    (void)arg1;
    (void)arg2;
    int val = (proc_is_translated(current_proc())) ? 4096 : 16384;
    return sysctl_handle_int(oidp, (void *)0, val, req);
}

struct desktop_sysctls_block {
    void    *sysv_children;       /* struct sysctl_oid_list { slh_first = NULL } */
    uint64_t shm_vals[5];         /* shmmax, shmmin, shmmni, shmseg, shmall */
    int32_t  sem_vals[5];         /* semmni, semmns, semmnu, semmsl, semume */
    int32_t  misc_ints[10];       /* [0]=ds_supgroups_supported, [1]=coredump, [2]=sugid_coredump,
                                   * [3]=progressmeterenable, [4]=progressmeter,
                                   * [5]=system_version_compat, [6]=hibernategraphicsready,
                                   * [7]=hibernatewakenotification, [8]=hibernatelockscreenready,
                                   * [9]=hibernatehidready */
    char     osver_compat[48];    /* kern.osproductversioncompat */
    char     hibernate_file[256]; /* kern.hibernatefile */
    char     boot_sig[256];       /* kern.bootsignature */
    uint8_t  oids[30][0x58];      /* [0]=kern.sysv, [1..5]=shm*, [6..10]=sem*, [11]=hw.memsize_usable,
                                   * [12]=kern.hv_support,
                                   * [13..22]=10 RW kern.* ints (ds_supgroups_supported..hibernatehidready),
                                   * [23..25]=3 RO-zero kern.* ints (netboot, hibernatemode, hibernatecount),
                                   * [26..28]=3 RW kern.* strings (hibernatefile, osproductversioncompat, bootsignature),
                                   * [29]=hw.optional.x86_64 */
};

static void register_hw_anchor(uint8_t *oid, void *parent_list, void *mutable_list, const char *name) {
    for (int i = 0; i < 0x50; i++) oid[i] = 0;
    *(void **)(oid + 0x00)       = pacda_disc(parent_list, (uint64_t)(uintptr_t)(oid + 0x00), 0xdb49u);
    *(int32_t *)(oid + 0x10)     = (int32_t)0x80000000u; /* INT32_MIN: OID_MUTABLE_ANCHOR */
    *(uint32_t *)(oid + 0x14)    = 0x00600000u;          /* CTLFLAG_LOCKED | CTLFLAG_NOAUTO */
    *(void **)(oid + 0x18)       = mutable_list;
    *(const char **)(oid + 0x28) = name;
    *(int32_t *)(oid + 0x48)     = 1;                    /* SYSCTL_OID_VERSION */
    sysctl_register_oid_locked(oid, oid);
}

/* Called once during STARTUP_SUB_SYSCTL rank=STARTUP_RANK_LAST (0xffffffff), right after all
 * static __DATA_CONST hw.* / hw.optional.* OIDs have been linked and BEFORE STARTUP_SUB_LOCKDOWN
 * marks __DATA_CONST read-only. Matches XNU's own 14 __anchor__(*) extensible-node sentinels so
 * runtime sysctl_register_oid() under hw.* and hw.optional.* links into writable __DATA lists. */
void rosetta_init_hw_anchors(void) {
    if (g_hw_anchors_inited) return;
    g_hw_anchors_inited = 1;
    register_hw_anchor((uint8_t *)g_hw_anchor_buf, (void *)k_sysctl_hw_children,
                       (void *)&g_hw_mutable_list, k_nm_anc_hw);
    register_hw_anchor((uint8_t *)g_hw_opt_anchor_buf, (void *)k_sysctl_hw_opt_children,
                       (void *)&g_hw_opt_mutable_list, k_nm_anc_hwopt);
}

__attribute__((naked)) void cave_sysctl_register_oid_early_tramp(void) {
    __asm__ volatile(
        "ldr  w8, [x0, #0x10]\n"
        "movz w9, #0x8000, lsl #16\n"
        "cmp  w8, w9\n"
        "b.ne 1f\n"
        "stp  x0, x30, [sp, #-16]!\n"
        "bl   rosetta_init_hw_anchors\n"
        "ldp  x0, x30, [sp], #16\n"
        "1:\n"
        "ldr  w8, [x0, #0x14]\n"
        "b    sysctl_register_oid_early_resume\n"
    );
}

static __attribute__((noinline)) void register_one_oid(
    uint8_t *oid, void *parent_list, int32_t number, uint32_t kind,
    void *arg1, int64_t arg2, const char *name, void *handler, const char *fmt) {
    for (int i = 0; i < 0x58; i++) oid[i] = 0;
    *(void **)(oid + 0x00)       = pacda_disc(parent_list, (uint64_t)(uintptr_t)(oid + 0x00), 0xdb49u);
    *(int32_t *)(oid + 0x10)     = number;
    *(uint32_t *)(oid + 0x14)    = kind;
    *(void **)(oid + 0x18)       = arg1;
    *(int64_t *)(oid + 0x20)     = arg2;
    *(const char **)(oid + 0x28) = name;
    if (handler) {
        *(uint64_t *)(oid + 0x30) = pacia_const((uint64_t)(uintptr_t)handler, 0x0e2eu);
    }
    *(const char **)(oid + 0x38) = fmt;
    *(const char **)(oid + 0x40) = name;
    *(int32_t *)(oid + 0x48)     = 1; /* SYSCTL_OID_VERSION */
    sysctl_register_oid(oid);
}

int cave_fdesc_cdev_open(uint32_t dev, int flags, int devtype, void *p) {
    (void)flags; (void)devtype; (void)p;
    void *th = current_thread();
    if (!th) return 19; /* ENODEV */
    uint64_t off = (uint64_t)(k_uu_dupfd_off_sym - k_cave_base_sym);
    *(int32_t *)((uint8_t *)th + off) = (int32_t)(dev & 0x00ffffffu);
    return 19; /* ENODEV -> _open1 reads thread+uu_dupfd_off and calls _dupfdopen */
}

static void init_devfs_fdesc_once(void) {
    const uint64_t *tmpl = (const uint64_t *)(const void *)k_random_cdevsw;
    for (int i = 0; i < 14; i++) g_fdesc_cdevsw[i] = tmpl[i];
    g_fdesc_cdevsw[0] = pacia_const((uint64_t)(uintptr_t)&cave_fdesc_cdev_open, 0x0f59u);
    g_fdesc_cdevsw[7] = 0ULL; /* d_ttys = NULL */
    int maj = cdevsw_add(-1, (const void *)g_fdesc_cdevsw);
    if (maj < 0) return;

    char nm[12];
    nm[0] = 'f'; nm[1] = 'd'; nm[2] = '/';
    for (uint32_t i = 0; i < 64u; i++) {
        if (i < 10u) {
            nm[3] = (char)('0' + i);
            nm[4] = '\0';
        } else {
            nm[3] = (char)('0' + (i / 10u));
            nm[4] = (char)('0' + (i % 10u));
            nm[5] = '\0';
        }
        (void)devfs_make_node(((uint32_t)maj << 24) | i, 0 /* DEVFS_CHAR */, 0u, 0u, 0666, nm);
    }

    /* Create /dev/stdin -> fd/0, /dev/stdout -> fd/1, /dev/stderr -> fd/2 */
    void *dev_root = *(void * const *)(const void *)k_dev_root_ptr;
    if (dev_root) {
        void *root_dnp = *(void **)((uint8_t *)dev_root + 0x20u);
        if (root_dnp) {
            struct { const char *name; uint64_t namelen; } slnk;
            struct { uint64_t cap; uint64_t cnt; void *arr; } varr;
            uint64_t vbuf[16];
            static const uint8_t l_off[3] = { 0u, 6u, 13u };
            static const uint8_t t_off[3] = { 20u, 25u, 30u };
            lck_mtx_lock((void *)k_devfs_mutex);
            for (int i = 0; i < 3; i++) {
                void *out_de = (void *)0;
                slnk.name = k_fd_links + t_off[i];
                slnk.namelen = 4ULL;
                if (dev_add_entry(k_fd_links + l_off[i], root_dnp, 3 /* DEV_SLNK */,
                                  &slnk, (void *)0, (void *)0, &out_de) == 0 && out_de) {
                    uint8_t *new_dnp = *(uint8_t **)((uint8_t *)out_de + 0x20u);
                    if (new_dnp) {
                        *(uint16_t *)(new_dnp + 0x08u) |= 0777u;
                        *(uint32_t *)(new_dnp + 0x0cu) = 0u;
                        *(uint32_t *)(new_dnp + 0x10u) = 0u;
                    }
                    varr.cap = 8ULL;
                    varr.cnt = 0ULL;
                    varr.arr = (void *)vbuf;
                    (void)devfs_propogate(root_dnp, out_de, &varr);
                }
            }
            lck_mtx_unlock((void *)k_devfs_mutex);
        }
    }
}

static void rosetta_init_sysctl_once(void) {
    if (__atomic_exchange_n(&g_sysctl_inited, 1u, __ATOMIC_ACQ_REL)) return;

    /* Probe hardware 4 KiB translation granule support (ID_AA64MMFR0_EL1.TGran4[31:28] == 0).
     * Hardware-4K silicon uses pmap_4k_cave; 16 KiB-only silicon uses stock 16 KiB pmap
     * paired with software 4 KiB segment/mmap backing. */
    uint64_t mmfr0 = 0ULL;
    __asm__ volatile("mrs %0, id_aa64mmfr0_el1" : "=r"(mmfr0));
    g_has_hw_4k = (((mmfr0 >> 28) & 0xFu) == 0u) ? 1u : 0u;
    darwin_printf2(k_log_hw4k, mmfr0, (uint64_t)g_has_hw_4k);

    /* Bring up /dev/fd/0..63 + /dev/stdin, /dev/stdout, /dev/stderr (fdesc parity)
     * and /dev/auditsessions (real BSM audit session notification device). */
    init_devfs_fdesc_once();
    cave_auditsdev_init();

    /* 1. sysctl.proc_translated */
    register_one_oid((uint8_t *)g_sysctl_oid_buf, (void *)k_sysctl_sysctl_children,
                     -1, 0x80c00002u, (void *)0, 0, k_oid_name,
                     (void *)&cave_sysctl_proc_translated, k_fmt_I);

    /* 2. Desktop macOS sysctls missing on iPadOS XNU (allocated once on kernel heap, 0 B static BSS):
     *    - kern.sysv (node #42) + kern.sysv.{shmmax,shmmin,shmmni,shmseg,shmall} (Q, RW)
     *                           + kern.sysv.{semmni,semmns,semmnu,semmsl,semume} (I, RW)
     *    - hw.memsize_usable (Q, RD -> &_max_mem)
     *    - kern.hv_support (I, RD -> 0)
     */
    struct desktop_sysctls_block *blk =
        (struct desktop_sysctls_block *)kalloc_data(sizeof(*blk), Z_WAITOK_ZERO);
    if (!blk) return;

    blk->shm_vals[0] = 67108864ULL; /* shmmax: 64 MiB (sysv_shm_cave accepts up to 256 MiB) */
    blk->shm_vals[1] = 1ULL;        /* shmmin */
    blk->shm_vals[2] = 16ULL;       /* shmmni (matches SHM_MAX_SEGS) */
    blk->shm_vals[3] = 16ULL;       /* shmseg */
    blk->shm_vals[4] = 16384ULL;    /* shmall (16384 pages) */

    blk->sem_vals[0] = 16;          /* semmni (matches SEM_MAX_SETS) */
    blk->sem_vals[1] = 256;         /* semmns (16 * 16) */
    blk->sem_vals[2] = 32;          /* semmnu */
    blk->sem_vals[3] = 16;          /* semmsl (matches SEM_MAX_PER_SET) */
    blk->sem_vals[4] = 16;          /* semume */

    /* Register kern.sysv node (KERN_SYSV = 42, CTLTYPE_NODE=1, CTLFLAG_RW|ANYBODY|KERN|LOCKED) */
    register_one_oid(blk->oids[0], (void *)k_sysctl_kern_children,
                     42, 0xd0c00001u, (void *)&blk->sysv_children, 0,
                     k_nm_sysv, (void *)0, k_fmt_N);

    for (int i = 0; i < 5; i++) {
        register_one_oid(blk->oids[1 + i], (void *)&blk->sysv_children,
                         -1, 0xc0c00004u, (void *)&blk->shm_vals[i], 0,
                         k_nm_shm + i * 7, (void *)&sysctl_handle_quad, k_fmt_Q);
    }
    for (int i = 0; i < 5; i++) {
        register_one_oid(blk->oids[6 + i], (void *)&blk->sysv_children,
                         -1, 0xc0c00002u, (void *)&blk->sem_vals[i], 0,
                         k_nm_sem + i * 7, (void *)&sysctl_handle_int, k_fmt_I);
    }

    /* hw.memsize_usable (CTLTYPE_QUAD=4, CTLFLAG_RD|KERN|LOCKED) -> &_max_mem */
    register_one_oid(blk->oids[11], (void *)k_sysctl_hw_children,
                     -1, 0x80c00004u, (void *)k_max_mem, 0,
                     k_nm_memusable, (void *)&sysctl_handle_quad, k_fmt_Q);

    /* kern.hv_support (CTLTYPE_INT=2, CTLFLAG_RD|KERN|LOCKED) -> 0 */
    register_one_oid(blk->oids[12], (void *)k_sysctl_kern_children,
                     -1, 0x80c00002u, (void *)0, 0,
                     k_nm_hvsup, (void *)&sysctl_handle_int, k_fmt_I);

    /* 8 RW kern.* int/uint parity sysctls (ds_supgroups_supported=1, rest=0).
     * (kern.coredump #51 and kern.sugid_coredump #52 already exist statically in stock iPadOS;
     * kern.apfsprebootuuid and kern.targetsystemvolgroupuuid are handled natively by XNU
     * once devicetree_patch.py populates /chosen/apfs-preboot-uuid.) */
    blk->misc_ints[0] = 1;
    const char *p = k_nm_kern_rw_ints;
    for (int i = 0; i < 8; i++) {
        register_one_oid(blk->oids[13 + i], (void *)k_sysctl_kern_children,
                         -1, 0xc0c00002u, (void *)&blk->misc_ints[i], 0,
                         p, (void *)&sysctl_handle_int, (i >= 4) ? k_fmt_IU : k_fmt_I);
        while (*p) p++;
        p++;
    }

    /* 3 RO-zero kern.* sysctls: netboot (#40), hibernatemode, hibernatecount. */
    p = k_nm_kern_ro_zeros;
    for (int i = 0; i < 3; i++) {
        register_one_oid(blk->oids[23 + i], (void *)k_sysctl_kern_children,
                         (i == 0) ? 40 : -1, 0x80c00002u, (void *)0, 0,
                         p, (void *)&sysctl_handle_int, (i == 0) ? k_fmt_I : k_fmt_IU);
        while (*p) p++;
        p++;
    }

    /* 3 RW kern.* string sysctls: hibernatefile, osproductversioncompat, bootsignature. */
    char *str_ptrs[3] = { blk->hibernate_file, blk->osver_compat, blk->boot_sig };
    uint32_t str_lens[3] = { sizeof(blk->hibernate_file), sizeof(blk->osver_compat), sizeof(blk->boot_sig) };
    p = k_nm_kern_rw_strs;
    for (int i = 0; i < 3; i++) {
        register_one_oid(blk->oids[26 + i], (void *)k_sysctl_kern_children,
                         -1, 0xc0c00003u, (void *)str_ptrs[i], str_lens[i],
                         p, (void *)&sysctl_handle_string, k_fmt_A);
        while (*p) p++;
        p++;
    }

    /* hw.optional.x86_64 (CTLTYPE_INT=2, CTLFLAG_RD|KERN|LOCKED) -> 1 */
    register_one_oid(blk->oids[29], (void *)k_sysctl_hw_opt_children,
                     -1, 0x80c00002u, (void *)0, 1,
                     k_nm_opt_x86, (void *)&sysctl_handle_int, k_fmt_I);
}

static void rosetta_init_commpage_once(void) {
    if (g_commpage_x86_64) return;
    uint8_t *pg = (uint8_t *)kalloc_data(16384, Z_WAITOK_ZERO);
    if (!pg) return;
    /* Standard x86_64 commpage header & guest capability fields (matching real macOS Rosetta) */
    *(uint64_t *)(pg + 0x000u) = 0x656761706d6d6f63ULL; /* "commpage" */
    *(uint64_t *)(pg + 0x008u) = 0x007469622d343620ULL; /* " 64-bit\0" */
    *(uint64_t *)(pg + 0x010u) = 0x40000000000c1fafULL; /* _COMM_PAGE_CPU_CAPABILITIES64 (x86_64) */
    *(uint16_t *)(pg + 0x01eu) = 14u;                   /* _COMM_PAGE_VERSION */
    *(uint32_t *)(pg + 0x020u) = 0x000c1fafu;           /* _COMM_PAGE_CPU_CAPABILITIES (x86_64) */
    *(uint16_t *)(pg + 0x026u) = 64u;                   /* _COMM_PAGE_CACHE_LINESIZE */
    *(uint8_t  *)(pg + 0x048u) = 1u;                    /* _COMM_PAGE_USER_TIMEBASE */
    *(uint8_t  *)(pg + 0x04du) = 14u;                   /* _COMM_PAGE_KERNEL_PAGE_SHIFT */
    *(uint8_t  *)(pg + 0x04eu) = 12u;                   /* _COMM_PAGE_USER_PAGE_SHIFT_64 */
    /* _COMM_PAGE_NEWTIMEBASE (+0x50..+0x6b): matches real Apple Silicon Rosetta commpage
     * so x86_64 _mach_absolute_time() computes ((rdtsc << 1) * 0x80000000 >> 32) == rdtsc
     * without spinning forever on _COMM_PAGE_NT_GENERATION == 0. */
    *(uint64_t *)(pg + 0x050u) = 0ULL;                  /* _COMM_PAGE_NT_TSC_BASE */
    *(uint32_t *)(pg + 0x058u) = 0x80000000u;           /* _COMM_PAGE_NT_SCALE */
    *(uint32_t *)(pg + 0x05cu) = 1u;                    /* _COMM_PAGE_NT_SHIFT */
    *(uint64_t *)(pg + 0x060u) = 0ULL;                  /* _COMM_PAGE_NT_NS_BASE */
    *(uint32_t *)(pg + 0x068u) = 1u;                    /* _COMM_PAGE_NT_GENERATION */
    *(uint32_t *)(pg + 0x0f0u) = 1000000000u;           /* timebase scale (1e9 ns/s) */

    const uint8_t *arm_cp = *(const uint8_t * const *)(void *)k_arm64_commpage_ptr;
    if (arm_cp) {
        pg[0x022u] = arm_cp[0x022u];                                         /* ncpus */
        pg[0x034u] = arm_cp[0x034u];                                         /* active_cpus */
        pg[0x035u] = arm_cp[0x035u];                                         /* physical_cpus */
        pg[0x036u] = arm_cp[0x036u];                                         /* logical_cpus */
        *(uint64_t *)(pg + 0x038u) = *(const uint64_t *)(arm_cp + 0x038u);   /* memory_size */
        *(uint32_t *)(pg + 0x044u) = *(const uint32_t *)(arm_cp + 0x100u);   /* runtime cap32 */
        /* _COMM_PAGE_ROSETTA_CPU_CAPABILITIES64: advertise kHasFEAT_FRINTTS (bit 34),
         * emulated bit-exact by arm64_emu_fhm_cave.c on ARMv8.3-A silicon, so Rosetta
         * selects FRINTTS floating-point mode (leaving AFP bit 38 clear). */
        *(uint64_t *)(pg + 0xfd8u) = *(const uint64_t *)(arm_cp + 0x010u) | (1ULL << 34);
        *(uint8_t  *)(pg + 0xfe1u) = *(const uint8_t  *)(arm_cp + 0x090u);   /* user_timebase_type */
    }
    *(uint8_t  *)(pg + 0xfe0u) = 1u;                    /* APRR variant 1 -> msr S3_4_C15_C2_7, x8 */
    *(uint64_t *)(pg + 0xfe8u) = 0x3232777711107776ULL; /* ARMv8.3-A APRR_EL0 JIT RW */
    *(uint64_t *)(pg + 0xff0u) = 0x3232777712107776ULL; /* ARMv8.3-A APRR_EL0 JIT RX */
    g_commpage_x86_64_pa = sptm_kvtophys((uint64_t)(uintptr_t)pg);
    g_commpage_x86_64 = pg;
}

static struct x86_exec_range_slot *g_x86_ro_pages __attribute__((section(".bss.ro")));
static uint32_t g_x86_ro_page_idx __attribute__((section(".bss.ro")));

__attribute__((noinline))
static void clear_x86_range_map(struct x86_exec_range_slot **tblp, uint32_t cap, void *map) {
    struct x86_exec_range_slot *tbl = __atomic_load_n(tblp, __ATOMIC_ACQUIRE);
    if (!tbl) return;
    for (uint32_t i = 0; i < cap; i++) {
        if (__atomic_load_n(&tbl[i].map, __ATOMIC_ACQUIRE) == map) {
            __atomic_store_n(&tbl[i].map, (void *)0, __ATOMIC_RELEASE);
        }
    }
}

static void clear_x86_exec_pages(void *map) {
    clear_x86_range_map(&g_x86_exec_pages, X86_EXEC_RANGE_SLOTS, map);
    clear_x86_range_map(&g_x86_ro_pages, X86_RO_RANGE_SLOTS, map);
}

__attribute__((noinline))
static void record_x86_range_tbl(struct x86_exec_range_slot **tblp, uint32_t *idxp,
                                 uint32_t cap, void *map, uint64_t start,
                                 uint64_t end, uint64_t mask) {
    if (!map || end <= start) return;
    uint64_t s = start & ~mask;
    uint64_t e = (end + mask) & ~mask;
    if (e <= s) return;
    struct x86_exec_range_slot *tbl = __atomic_load_n(tblp, __ATOMIC_ACQUIRE);
    if (!tbl) {
        tbl = (struct x86_exec_range_slot *)kalloc_data(cap * sizeof(*tbl), Z_WAITOK_ZERO);
        if (!tbl) return;
        struct x86_exec_range_slot *expected = (struct x86_exec_range_slot *)0;
        if (!__atomic_compare_exchange_n(tblp, &expected, tbl,
                                         0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            kfree_data(tbl, cap * sizeof(*tbl));
            tbl = expected;
        }
    }
    int empty_slot = -1;
    for (uint32_t i = 0; i < cap; i++) {
        void *m = __atomic_load_n(&tbl[i].map, __ATOMIC_ACQUIRE);
        if (m == map) {
            uint64_t rs = tbl[i].start, re = tbl[i].end;
            if (s <= re && e >= rs) {
                if (s < rs) tbl[i].start = s;
                if (e > re) tbl[i].end = e;
                return;
            }
        } else if (m == (void *)0 && empty_slot < 0) {
            empty_slot = (int)i;
        }
    }
    uint32_t idx = (empty_slot >= 0)
        ? (uint32_t)empty_slot
        : (__atomic_fetch_add(idxp, 1u, __ATOMIC_RELAXED) & (cap - 1u));
    tbl[idx].start = s;
    tbl[idx].end   = e;
    __atomic_store_n(&tbl[idx].map, map, __ATOMIC_RELEASE);
}

__attribute__((noinline))
static int is_x86_range_tbl(struct x86_exec_range_slot **tblp, uint32_t cap,
                            void *map, uint64_t va, uint64_t mask) {
    struct x86_exec_range_slot *tbl = __atomic_load_n(tblp, __ATOMIC_ACQUIRE);
    if (!tbl) return 0;
    uint64_t pg = va & ~mask;
    for (uint32_t i = 0; i < cap; i++) {
        if (__atomic_load_n(&tbl[i].map, __ATOMIC_ACQUIRE) == map) {
            if (pg >= tbl[i].start && pg < tbl[i].end) return 1;
        }
    }
    return 0;
}

static void record_x86_ro_range(void *map, uint64_t start, uint64_t end) {
    record_x86_range_tbl(&g_x86_ro_pages, &g_x86_ro_page_idx,
                         X86_RO_RANGE_SLOTS, map, start, end, 0xfffULL);
}

static void clear_x86_ro_range(void *map, uint64_t start, uint64_t end) {
    struct x86_exec_range_slot *tbl = __atomic_load_n(&g_x86_ro_pages, __ATOMIC_ACQUIRE);
    if (!tbl || !map || end <= start) return;
    uint64_t s4 = start & ~0xfffULL;
    uint64_t e4 = (end + 0xfffULL) & ~0xfffULL;
    for (uint32_t i = 0; i < X86_RO_RANGE_SLOTS; i++) {
        if (__atomic_load_n(&tbl[i].map, __ATOMIC_ACQUIRE) == map) {
            uint64_t rs = tbl[i].start, re = tbl[i].end;
            if (s4 < re && e4 > rs) {
                if (s4 <= rs && e4 >= re) {
                    __atomic_store_n(&tbl[i].map, (void *)0, __ATOMIC_RELEASE);
                } else if (s4 <= rs) {
                    tbl[i].start = e4;
                } else if (e4 >= re) {
                    tbl[i].end = s4;
                } else {
                    __atomic_store_n(&tbl[i].map, (void *)0, __ATOMIC_RELEASE);
                }
            }
        }
    }
}

static int is_x86_ro_page(void *map, uint64_t va) {
    return is_x86_range_tbl(&g_x86_ro_pages, X86_RO_RANGE_SLOTS, map, va, 0xfffULL);
}

static void record_x86_exec_range(void *map, uint64_t start, uint64_t end) {
    record_x86_range_tbl(&g_x86_exec_pages, &g_x86_exec_page_idx,
                         X86_EXEC_RANGE_SLOTS, map, start, end, 0x3fffULL);
}

static void record_x86_exec_page(void *map, uint64_t page_va) {
    uint64_t pg = page_va & ~0x3fffULL;
    record_x86_exec_range(map, pg, pg + 0x4000ULL);
}

static int is_x86_exec_page(void *map, uint64_t va) {
    return is_x86_range_tbl(&g_x86_exec_pages, X86_EXEC_RANGE_SLOTS, map, va, 0x3fffULL);
}

void *cave_rosetta_vm_map_create(void *pmap, uint64_t min, uint64_t max,
                                 int page_shift, uint32_t flags, void *imgp) {
    rosetta_init_sysctl_once();
    uint32_t orig_cpu = imgp ? *(const uint32_t *)((const uint8_t *)imgp + 0x38u) : 0u;
    if (orig_cpu == CPU_TYPE_X86_64) {
        max = X86_64_COMMPAGE_VA;
        /* Use real 4 KiB page shift when pmap was created with is_4k (pmap + 0xca) */
        if (pmap && *(const uint8_t *)((const uint8_t *)pmap + 0xcau)) {
            page_shift = 12;
        }
        void *map = vm_map_create_with_page_shift(pmap, min, max, page_shift, flags);
        if (map) {
            clear_x86_exec_pages(map);
            rosetta_init_commpage_once();
            if (g_commpage_x86_64_pa) {
                (void)pmap_enter_options_addr(pmap, X86_64_COMMPAGE_VA, g_commpage_x86_64_pa,
                                              VM_PROT_READ, 0, 0, 0, 0);
            }
        }
        return map;
    }
    return vm_map_create_with_page_shift(pmap, min, max, page_shift, flags);
}

int cave_pmap_destroy_internal(void *pmap) {
    /* Unmap the x86_64 commpage PTE before PPL tears down a 16K user pmap
     * (4 KiB pmaps tear down all tables cleanly inside pmap4k_destroy_pre). */
    if (g_commpage_x86_64_pa && pmap &&
        *(const uint8_t *)((const uint8_t *)pmap + 0xcau) == 0u &&
        *(const uint8_t *)((const uint8_t *)pmap + 0xc9u) == 0u &&
        *(const uint32_t *)((const uint8_t *)pmap + 0xb0u) == 1u) {
        (void)pmap_remove_options_internal(pmap, X86_64_COMMPAGE_VA,
                                           X86_64_COMMPAGE_VA + 0x4000ULL, 0x100u);
    }
    return pmap_destroy_internal(pmap);
}

/* ============================================================================
 * 3b. 4 KiB Rosetta helpers residing in __TEXT_EXEC (safe from non-PPL & PPL):
 *     - cave_load_machfile_pmap_create_tramp: add PMAP_CREATE_FORCE_4K_PAGES (0x10)
 *       when imgp->ip_origcputype == CPU_TYPE_X86_64 (x20 = imgp).
 *     - cave_vm_map_fork_pmap_create_tramp: propagate PMAP_CREATE_FORCE_4K_PAGES
 *       from parent pmap (x16) across fork().
 *     - cave_pmap4k_vtophys: 4-level L0->L1->L2->L3 walk for pmap_vtophys().
 *     - cave_sr_enter_x86_64: SHARED_REGION_BASE_X86_64 (0x7ff800000000, 32 GiB)
 *       in _vm_shared_region_enter.
 * ============================================================================ */

__attribute__((naked)) void cave_load_machfile_pmap_create_tramp(void) {
    __asm__ volatile(
        "adrp x9, g_has_hw_4k\n"
        "ldr  w9, [x9, :lo12:g_has_hw_4k]\n"
        "cbz  w9, 1f\n"
        "cbz  x20, 1f\n"
        "ldr  w8, [x20, #0x38]\n"
        "mov  w9, #7\n"
        "movk w9, #0x100, lsl #16\n"
        "cmp  w8, w9\n"
        "b.ne 1f\n"
        "orr  x2, x2, #0x10\n"
        "1:\n"
        "b    pmap_create_options\n"
    );
}

void *cave_vm_map_fork_pmap_create(void *ledger, uint64_t size, uint32_t flags,
                                   void *old_map, void *old_pmap) {
    if (old_pmap && *(const uint8_t *)((const uint8_t *)old_pmap + 0xcau)) {
        flags |= 0x10u; /* PMAP_CREATE_FORCE_4K_PAGES */
    }
    void *pmap = pmap_create_options(ledger, size, flags);
    if (pmap && old_map &&
        (*(const uint64_t *)((const uint8_t *)old_map + 0x18u) == X86_64_COMMPAGE_VA)) {
        pmap_set_jit_entitled(pmap);
        if (g_commpage_x86_64_pa) {
            (void)pmap_enter_options_addr(pmap, X86_64_COMMPAGE_VA, g_commpage_x86_64_pa,
                                          VM_PROT_READ, 0, 0, 0, 0);
        }
    }
    return pmap;
}

__attribute__((naked)) void cave_parse_machfile_hdr_size(void) {
    __asm__ volatile(
        "and  x21, x8, #0x3ffffc000\n"
        "ldur x8, [x29, #-0x70]\n"          /* macho_size */
        "cmp  x21, x8\n"
        "csel x21, x8, x21, hi\n"           /* min(round_page(hdr+cmds), macho_size) for <16 KiB thin x86_64 bins */
        "b    parse_machfile_hdr_size_resume\n"
    );
}

__attribute__((naked)) void cave_vm_map_fork_pmap_create_tramp(void) {
    __asm__ volatile(
        "mov x3, x19\n"
        "mov x4, x16\n"
        "b   cave_vm_map_fork_pmap_create\n"
    );
}

__attribute__((naked)) void cave_sr_enter_x86_64(void) {
    __asm__ volatile(
        "b.ne 3f\n"                         /* flags from cmp w20, CPU_TYPE_ARM64 */
        "b    sr_enter_arm64_resume\n"      /* native ARM64 -> resume stock create path */
        "3:\n"
        "mov  w8, #7\n"
        "movk w8, #0x100, lsl #16\n"
        "cmp  w20, w8\n"
        "b.eq 2f\n"
        "b    sr_enter_x86_64_reject\n"
        "2:\n"
        "movz x25, #0x7ff8, lsl #32\n"      /* SHARED_REGION_BASE_X86_64 = 0x7ff800000000 */
        "movz x24, #0x0007, lsl #32\n"      /* SHARED_REGION_SIZE_X86_64 = 0x0007fe000000 (32 GiB - 32 MiB) */
        "movk x24, #0xfe00, lsl #16\n"      /* ends at 0x7ffffe000000, strictly below X86_64_COMMPAGE_VA */
        "adrp x9, g_has_hw_4k\n"
        "ldr  w9, [x9, :lo12:g_has_hw_4k]\n"
        "mov  w22, #1\n"                    /* PMAP_CREATE_64BIT */
        "cbz  w9, 4f\n"
        "ldur x8, [x29, #-0xb0]\n"          /* target_page_shift */
        "cmp  w8, #12\n"
        "b.ne 1f\n"
        "orr  w22, w22, #0x10\n"            /* | PMAP_CREATE_FORCE_4K_PAGES */
        "b    1f\n"
        "4:\n"
        "mov  w8, #14\n"                    /* 16 KiB-only hardware: keep shared region submap 16 KiB */
        "stur w8, [x29, #-0xb0]\n"
        "1:\n"
        "b    sr_enter_x86_64_create\n"
    );
}

/* ============================================================================
 * 3c. Software 4 KiB segment / mmap / mprotect backing for 16 KiB-only silicon
 *     (g_has_hw_4k == 0). Zero overhead on native ARM64 or hardware-4K boards.
 * ============================================================================ */

static inline int is_x86_64_map(const void *map) {
    return map && (*(const uint64_t *)((const uint8_t *)map + 0x18u) == X86_64_COMMPAGE_VA);
}

static int ensure_16k_rw_range(void *map, uint64_t start, uint64_t end) {
    uint64_t p = start & ~0x3fffULL;
    uint64_t lim = (end + 0x3fffULL) & ~0x3fffULL;
    while (p < lim) {
        uint64_t addr = p;
        int kr = mach_vm_allocate(map, &addr, 0x4000ULL, 0 /* VM_FLAGS_FIXED */);
        if (kr != 0 && kr != 3 /* KERN_NO_SPACE (already mapped by neighbor 4K seg) */) {
            return kr;
        }
        /* Always keep vm_map_entry->protection strictly RW (3) to satisfy XNU's
         * prot_policy check1 invariant (never prot=7 on non-MAP_JIT entries).
         * Shared 16 KiB __TEXT+__DATA pages report VM_PROT_EXECUTE to Rosetta via
         * cave_rosetta_vm_map_region / cave_rosetta_vm_map_region_recurse_64. */
        (void)mach_vm_protect(map, p, 0x4000ULL, 0, 3 /* VM_PROT_READ | VM_PROT_WRITE */);
        p += 0x4000ULL;
    }
    return 0;
}

__attribute__((naked)) void cave_vm_map_entry_cs_associate_tramp(void) {
    __asm__ volatile(
        "cbz  x0, 1f\n"
        "ldr  x16, [x0, #0x18]\n"
        "movz x17, #0x7fff, lsl #32\n"
        "movk x17, #0xffe0, lsl #16\n"
        "cmp  x16, x17\n"
        "b.ne 1f\n"
        "mov  w0, #0\n"
        "ret\n"
        "1:\n"
        "ldr  x16, [x0, #0x58]!\n"
        "b    vm_map_entry_cs_associate_resume\n"
    );
}

static int write_kbuf_to_map(void *map, uint64_t dst_va, const void *kbuf, uint64_t len) {
    struct vm_map_switch_ctx ctx = vm_map_switch_with_sec_override(map, 0);
    int err = copyout(kbuf, dst_va, len);
    vm_map_switch_back(&ctx);
    return err;
}

int cave_load_segment_wrap(void *lcp, uint32_t filetype, void *control, int64_t pager_offset,
                           int64_t macho_size, void *vp, void *map, int64_t slide,
                           void *result, void *imgp) {
    int slot = -1;
    if (!g_has_hw_4k && is_x86_64_map(map) && vp) {
        for (int i = 0; i < 8; i++) {
            void *expected = (void *)0;
            if (__atomic_compare_exchange_n(&g_load_vp_slots[i].map, &expected, map,
                                            0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                g_load_vp_slots[i].vp = vp;
                slot = i;
                break;
            }
        }
    }
    /* On 16 KiB hardware (!g_has_hw_4k), non-16K-aligned segments in x86_64 binaries
     * (like dyld __TPRO_CONST @ +0xde000 and __LINKEDIT @ +0xdf000) share their leading
     * 16 KiB page (+0xdc000..+0xe0000) with preceding writable __DATA_DIRTY (+0xda000..+0xde000).
     * XNU's load_segment marks __TPRO_CONST with VM_PROT_TPRO (read-only in EL0) and
     * __LINKEDIT with initprot=1/maxprot=1, stripping VM_PROT_WRITE from __DATA_DIRTY!
     * Temporarily neutralize __TPRO_CONST name/flags and preserve RW on non-16K-aligned
     * non-exec segments around load_segment_orig, then restore lcp in-place. */
    uint32_t saved_maxprot = 0u, saved_initprot = 0u, saved_flags = 0u;
    uint8_t saved_ch2 = 0u;
    int patched_prot = 0, patched_tpro = 0, patched_vmsize = 0;
    uint64_t seg_vmaddr_local = 0ULL;
    uint64_t saved_vmsize = 0ULL, seg_fsize_local = 0ULL;
    uint32_t seg_initp_local = 0u;
    if (!g_has_hw_4k && is_x86_64_map(map) && lcp) {
        uint32_t cmd = *(const uint32_t *)((const uint8_t *)lcp + 0x00u);
        if (cmd == 0x19u /* LC_SEGMENT_64 */) {
            uint8_t *sn = (uint8_t *)lcp + 0x08u;
            seg_vmaddr_local = *(const uint64_t *)((const uint8_t *)lcp + 0x18u);
            uint64_t seg_vmsize_local = *(const uint64_t *)((const uint8_t *)lcp + 0x20u);
            seg_fsize_local  = *(const uint64_t *)((const uint8_t *)lcp + 0x30u);
            uint32_t seg_maxp   = *(const uint32_t *)((const uint8_t *)lcp + 0x38u);
            seg_initp_local     = *(const uint32_t *)((const uint8_t *)lcp + 0x3cu);
            if (sn[0] == '_' && sn[1] == '_' && sn[2] == 'T' && sn[3] == 'P' &&
                sn[4] == 'R' && sn[5] == 'O') {
                saved_ch2 = sn[2];
                saved_flags = *(const uint32_t *)((const uint8_t *)lcp + 0x44u);
                sn[2] = 'D';
                *(uint32_t *)((uint8_t *)lcp + 0x44u) = 0u;
                patched_tpro = 1;
            }
            if ((seg_vmaddr_local & 0x3fffULL) != 0ULL &&
                ((seg_initp_local & 2u) == 0u || (seg_maxp & 2u) == 0u)) {
                saved_maxprot  = seg_maxp;
                saved_initprot = seg_initp_local;
                *(uint32_t *)((uint8_t *)lcp + 0x38u) = seg_maxp | 2u;
                *(uint32_t *)((uint8_t *)lcp + 0x3cu) = seg_initp_local | 2u;
                patched_prot = 1;
            }
            if (seg_fsize_local > 0ULL && seg_vmsize_local > seg_fsize_local &&
                (((seg_vmaddr_local + seg_fsize_local) & 0x3fffULL) != 0ULL)) {
                saved_vmsize = seg_vmsize_local;
                *(uint64_t *)((uint8_t *)lcp + 0x20u) = (seg_fsize_local + 0xfffULL) & ~0xfffULL;
                patched_vmsize = 1;
            }
        }
    }

    uint64_t prev_mh = result ? *(const uint64_t *)result : 0ULL;
    int ret = load_segment_orig(lcp, filetype, control, pager_offset, macho_size,
                                vp, map, slide, result, imgp);
    if (patched_tpro) {
        ((uint8_t *)lcp)[0x08u + 2u] = saved_ch2;
        *(uint32_t *)((uint8_t *)lcp + 0x44u) = saved_flags;
    }
    if (patched_prot) {
        *(uint32_t *)((uint8_t *)lcp + 0x38u) = saved_maxprot;
        *(uint32_t *)((uint8_t *)lcp + 0x3cu) = saved_initprot;
    }
    if (patched_vmsize) {
        *(uint64_t *)((uint8_t *)lcp + 0x20u) = saved_vmsize;
    }
    if (ret == 0 && patched_vmsize) {
        uint64_t tail_start = seg_vmaddr_local + (uint64_t)slide + ((seg_fsize_local + 0xfffULL) & ~0xfffULL);
        uint64_t tail_end   = seg_vmaddr_local + (uint64_t)slide + saved_vmsize;
        if (tail_end > tail_start) {
            (void)ensure_16k_rw_range(map, tail_start, tail_end);
        }
    }
    if (ret == 0 && (patched_tpro || patched_prot) && (seg_initp_local & 4u) == 0u) {
        uint64_t head16 = (seg_vmaddr_local + (uint64_t)slide) & ~0x3fffULL;
        (void)mach_vm_protect(map, head16, 0x4000ULL, 0, 3 /* VM_PROT_READ | VM_PROT_WRITE */);
    }
    if (ret == 0 && filetype == 7u /* MH_DYLINKER */ && prev_mh == 0ULL &&
        is_x86_64_map(map) && result && imgp) {
        uint64_t mh = *(const uint64_t *)result;
        if (mh != 0ULL && mh != ROSETTA_LOAD_ADDR) {
            int updated = 0;
            for (int i = 0; i < 16; i++) {
                if (__atomic_load_n(&g_dyld_mh_ring[i].imgp, __ATOMIC_ACQUIRE) == imgp) {
                    g_dyld_mh_ring[i].dyld_mh = mh;
                    updated = 1;
                    break;
                }
            }
            if (!updated) {
                uint32_t idx = __atomic_fetch_add(&g_dyld_mh_idx, 1u, __ATOMIC_RELAXED) & 15u;
                g_dyld_mh_ring[idx].dyld_mh = mh;
                __atomic_store_n(&g_dyld_mh_ring[idx].imgp, imgp, __ATOMIC_RELEASE);
            }
        }
    }
    if (slot >= 0) {
        g_load_vp_slots[slot].vp = (void *)0;
        __atomic_store_n(&g_load_vp_slots[slot].map, (void *)0, __ATOMIC_RELEASE);
    }
    return ret;
}

__attribute__((naked)) void cave_load_segment_align_check(void) {
    __asm__ volatile(
        "cmp  w11, #0xc\n"
        "b.eq 1f\n"
        "cbz  x6, 2f\n"
        "ldr  x16, [x6, #0x18]\n"
        "movz x17, #0x7fff, lsl #32\n"
        "movk x17, #0xffe0, lsl #16\n"
        "cmp  x16, x17\n"
        "b.eq 1f\n"
        "2:\n"
        "cmp  w11, #0xc\n"
        "1:\n"
        "b    load_segment_align_resume\n"
    );
}

int cave_map_segment_4k(void *map, uint64_t vm_start, uint64_t vm_end, uint64_t tag,
                        void *control, uint64_t file_start, uint64_t file_end, uint32_t initprot) {
    (void)tag;
    if (vm_end < vm_start || file_end < file_start) return 2; /* LOAD_BADMACHO */
    if (vm_end == vm_start || file_end == file_start) return 0;
    /* Allow unaligned file_end at EOF (e.g. thin x86_64 __LINKEDIT filesize) */
    if (((vm_start | vm_end | file_start) & 0xfffULL) != 0ULL) return 2;

    uint64_t copy_len = file_end - file_start;
    if (copy_len > (vm_end - vm_start)) copy_len = vm_end - vm_start;
    int kr = ensure_16k_rw_range(map, vm_start, vm_start + copy_len);
    if (kr != 0) return 5; /* LOAD_NOSPACE */

    uint8_t *kbuf = (uint8_t *)kalloc_data(16384ULL, Z_WAITOK_ZERO);
    if (!kbuf) return 5;

    void *vp = (void *)0;
    if (control) {
        for (int i = 0; i < 8; i++) {
            if (__atomic_load_n(&g_load_vp_slots[i].map, __ATOMIC_ACQUIRE) == map) {
                vp = g_load_vp_slots[i].vp;
                break;
            }
        }
    }

    int err = 0;
    void *cred = kauth_cred_get();
    void *p = current_proc();
    uint64_t done = 0ULL;
    while (done < copy_len) {
        uint64_t chunk = copy_len - done;
        if (chunk > 16384ULL) chunk = 16384ULL;
        if (vp) {
            int64_t resid = 0;
            int rerr = vn_rdwr_64(0 /* UIO_READ */, vp, (uint64_t)(uintptr_t)kbuf,
                                  (int64_t)chunk, (int64_t)(file_start + done),
                                  2 /* UIO_SYSSPACE */, 0, cred, &resid, p);
            if (rerr != 0) {
                err = 5;
                break;
            }
            if (resid > 0 && (uint64_t)resid <= chunk) {
                uint64_t got = chunk - (uint64_t)resid;
                for (uint64_t z = got; z < chunk; z++) kbuf[z] = 0u;
            }
        }
        int werr = write_kbuf_to_map(map, vm_start + done, kbuf, chunk);
        if (werr != 0) {
            err = 5;
            break;
        }
        done += chunk;
    }

    kfree_data(kbuf, 16384ULL);
    if (err == 0 && (initprot & 4u)) {
        uint64_t s16 = vm_start & ~0x3fffULL;
        uint64_t e16 = (vm_end + 0x3fffULL) & ~0x3fffULL;
        (void)mach_vm_protect(map, s16, e16 - s16, 0, 5 /* VM_PROT_READ | VM_PROT_EXECUTE */);
        if ((vm_start & 0x3fffULL) != 0ULL) record_x86_exec_page(map, vm_start);
        if ((vm_end & 0x3fffULL) != 0ULL)   record_x86_exec_page(map, vm_end - 1ULL);
    }
    return err;
}

__attribute__((naked)) void cave_map_segment_tramp(void) {
    __asm__ volatile(
        "adrp x16, g_has_hw_4k\n"
        "ldr  w16, [x16, :lo12:g_has_hw_4k]\n"
        "cbnz w16, 1f\n"
        "orr  x16, x1, x2\n"
        "orr  x17, x5, x6\n"
        "orr  x16, x16, x17\n"
        "tst  x16, #0x3fff\n"
        "b.eq 1f\n"
        "cbz  x0, 1f\n"
        "ldr  x16, [x0, #0x18]\n"
        "movz x17, #0x7fff, lsl #32\n"
        "movk x17, #0xffe0, lsl #16\n"
        "cmp  x16, x17\n"
        "b.eq cave_map_segment_4k\n"
        "1:\n"
        "pacibsp\n"
        "b    map_segment_resume\n"
    );
}

struct bsd_mmap_args {
    uint64_t addr;
    uint64_t len;
    int32_t  prot;
    int32_t  pad1;
    int32_t  flags;
    int32_t  pad2;
    int32_t  fd;
    int32_t  pad3;
    int64_t  pos;
};

int cave_rosetta_mmap(void *p, void *uap_raw, uint64_t *retval) {
    if (!g_has_hw_4k && proc_is_translated(p)) {
        struct bsd_mmap_args *uap = (struct bsd_mmap_args *)uap_raw;
        uint64_t addr  = uap->addr;
        uint64_t len   = uap->len;
        int32_t  flags = uap->flags;
        int32_t  fd    = uap->fd;
        int64_t  pos   = uap->pos;
        /* Handle 4 KiB-aligned (non-16 KiB-aligned) MAP_PRIVATE mappings:
         *   (1) MAP_FIXED with any 4 KiB-unaligned addr/pos/len:
         *       - MAP_ANON: use orig_mmap on strictly interior 16 KiB pages (O(1) demand-zero,
         *         never dirtying multi-GiB reservations like PartitionAlloc/V8!) and only touch
         *         the <=2 partial 4 KiB edge slivers.
         *       - File-backed: copy via vn_rdwr_64 + copyout into 16 KiB-backed RAM so neighbor
         *         4 KiB segments sharing a 16 KiB page never fault past EOF.
         *   (2) Non-MAP_FIXED file-backed with 4 KiB-unaligned file offset `pos`:
         *       allocate 16 KiB-aligned anonymous RAM and copy file contents via vn_rdwr_64.
         *   (3) Non-MAP_FIXED with 4 KiB-unaligned hint `addr` (and 16 KiB-aligned `pos` or
         *       MAP_ANON): align hint down to 16 KiB and forward directly to orig_mmap in O(1). */
        int is_fixed = (flags & 0x0010 /* MAP_FIXED */) != 0;
        int is_anon  = ((flags & 0x1000 /* MAP_ANON */) != 0) || (fd < 0);
        /* x86_64 guest JIT buffers (JavaScriptCore/WebKit, SpiderMonkey, V8, etc.) are data to
         * the ARM64 CPU and get translated by Rosetta; never back guest MAP_JIT with ARM64 APRR
         * MAP_JIT pages (which fault infinitely when x86_64 code writes while APRR_EL0=RX).
         * Keep MAP_JIT strictly for Rosetta's own VM_MEMORY_ROSETTA_* tags (0xe6..0xef). */
        uint32_t vm_tag = (is_anon && fd != -1) ? ((uint32_t)fd >> 24) : 0u;
        int is_rosetta_tag = (vm_tag >= 0xe6u && vm_tag <= 0xefu);
        int is_guest_jit = ((flags & 0x0800 /* MAP_JIT */) != 0) && !is_rosetta_tag;
        if (is_guest_jit) {
            flags &= ~0x0800;
        }
        int is_rwx = ((flags & 0x0800 /* MAP_JIT */) == 0) && ((uap->prot & 6) == 6);
        if (!(flags & 0x0001 /* MAP_SHARED */) && len > 0ULL &&
            ((addr & 0xfffULL) == 0ULL) && (is_anon || (((uint64_t)pos & 0xfffULL) == 0ULL))) {
            int is_aot_exec = !is_anon && ((flags & 0x20000 /* MAP_TRANSLATED_ALLOW_EXECUTE */) != 0) &&
                              (((addr | (uint64_t)pos) & 0x3fffULL) == 0ULL);
            int need_4k_fixed = is_fixed && !is_aot_exec &&
                                ((((addr | len) & 0x3fffULL) != 0ULL) ||
                                 (!is_anon && (((uint64_t)pos & 0x3fffULL) != 0ULL)));
            int need_4k_file  = !is_fixed && !is_anon && (((uint64_t)pos & 0x3fffULL) != 0ULL);

            if (need_4k_fixed && is_anon) {
                void *map = get_task_map(current_task());
                uint64_t rlen = (len + 0xfffULL) & ~0xfffULL;
                uint64_t s16 = (addr + 0x3fffULL) & ~0x3fffULL;
                uint64_t e16 = (addr + rlen) & ~0x3fffULL;
                if (uap->prot == 0 /* PROT_NONE */) {
                    if (e16 > s16) {
                        struct bsd_mmap_args mid;
                        mid.addr  = s16;
                        mid.len   = e16 - s16;
                        mid.prot  = 0;
                        mid.pad1  = 0;
                        mid.flags = flags;
                        mid.pad2  = 0;
                        mid.fd    = fd;
                        mid.pad3  = 0;
                        mid.pos   = 0;
                        uint64_t dummy = 0ULL;
                        (void)orig_mmap(p, &mid, &dummy);
                    }
                    /* If a partial edge 16 KiB page is completely unmapped (e.g. Dobby
                     * NearMemoryArena reserving a 4 KiB PROT_NONE slot before mprotect(RW)),
                     * allocate it with VM_FLAGS_FIXED (no OVERWRITE so live neighbors stay
                     * untouched) and set cur_prot = PROT_NONE. */
                    uint64_t c_s16 = addr & ~0x3fffULL;
                    uint64_t c_e16 = (addr + rlen + 0x3fffULL) & ~0x3fffULL;
                    uint64_t edges[2] = { c_s16, c_e16 - 0x4000ULL };
                    for (int ei = 0; ei < ((edges[1] != edges[0]) ? 2 : 1); ei++) {
                        uint64_t a = edges[ei];
                        if (a >= s16 && a < e16) continue;
                        if (mach_vm_allocate(map, &a, 0x4000ULL, 0) == 0) {
                            (void)mach_vm_protect(map, a, 0x4000ULL, 0, 0);
                        }
                    }
                    *retval = addr;
                    return 0;
                }
                if (e16 > s16) {
                    struct bsd_mmap_args mid;
                    mid.addr  = s16;
                    mid.len   = e16 - s16;
                    mid.prot  = is_rwx ? (uap->prot & ~4) : uap->prot;
                    mid.pad1  = 0;
                    mid.flags = flags;
                    mid.pad2  = 0;
                    mid.fd    = fd;
                    mid.pad3  = 0;
                    mid.pos   = 0;
                    uint64_t dummy = 0ULL;
                    int merr = orig_mmap(p, &mid, &dummy);
                    if (merr != 0) return merr;
                }
                uint8_t *zbuf = (uint8_t *)kalloc_data(16384ULL, Z_WAITOK_ZERO);
                if (!zbuf) return 12; /* ENOMEM */
                int zerr = 0;
                if (e16 <= s16) {
                    if (ensure_16k_rw_range(map, addr, addr + rlen) != 0) {
                        zerr = 12;
                    } else if (copyout(zbuf, addr, rlen) != 0) {
                        zerr = 14;
                    }
                } else {
                    if (addr < s16) {
                        if (ensure_16k_rw_range(map, addr, s16) != 0) {
                            zerr = 12;
                        } else if (copyout(zbuf, addr, s16 - addr) != 0) {
                            zerr = 14;
                        }
                    }
                    if (zerr == 0 && (addr + rlen) > e16) {
                        if (ensure_16k_rw_range(map, e16, addr + rlen) != 0) {
                            zerr = 12;
                        } else if (copyout(zbuf, e16, (addr + rlen) - e16) != 0) {
                            zerr = 14;
                        }
                    }
                }
                kfree_data(zbuf, 16384ULL);
                if (zerr != 0) return zerr;
                if (is_rwx) {
                    record_x86_exec_range(map, addr, addr + rlen);
                } else if (uap->prot & 4 /* PROT_EXEC */) {
                    if ((addr & 0x3fffULL) != 0ULL)          record_x86_exec_page(map, addr);
                    if (((addr + rlen) & 0x3fffULL) != 0ULL) record_x86_exec_page(map, addr + rlen - 1ULL);
                }
                *retval = addr;
                return 0;
            }

            if (need_4k_fixed || need_4k_file) {
                void *map = get_task_map(current_task());
                uint64_t rlen = (len + 0xfffULL) & ~0xfffULL;
                if (!is_fixed) {
                    uint64_t alloc_sz = (rlen + 0x3fffULL) & ~0x3fffULL;
                    uint64_t alloc_addr = 0ULL;
                    if (mach_vm_allocate(map, &alloc_addr, alloc_sz, 1 /* VM_FLAGS_ANYWHERE */) != 0) {
                        return 12; /* ENOMEM */
                    }
                    addr = alloc_addr;
                } else {
                    if (ensure_16k_rw_range(map, addr, addr + rlen) != 0) {
                        return 12; /* ENOMEM */
                    }
                }

                uint8_t *kbuf = (uint8_t *)kalloc_data(16384ULL, Z_WAITOK_ZERO);
                if (!kbuf) return 12;

                void *fp = (void *)0, *vp = (void *)0;
                int has_fp = 0;
                if (!is_anon && fd >= 0) {
                    if (fp_getfvp(p, fd, &fp, &vp) != 0 || !vp) {
                        kfree_data(kbuf, 16384ULL);
                        return 9; /* EBADF */
                    }
                    has_fp = 1;
                }

                int err = 0;
                void *cred = kauth_cred_get();
                uint64_t done = 0ULL;
                while (done < rlen) {
                    uint64_t chunk = rlen - done;
                    if (chunk > 16384ULL) chunk = 16384ULL;
                    if (vp) {
                        int64_t resid = 0;
                        if (vn_rdwr_64(0 /* UIO_READ */, vp, (uint64_t)(uintptr_t)kbuf,
                                       (int64_t)chunk, pos + (int64_t)done,
                                       2 /* UIO_SYSSPACE */, 0, cred, &resid, p) != 0) {
                            err = 5; /* EIO */
                            break;
                        }
                        if (resid > 0 && (uint64_t)resid <= chunk) {
                            uint64_t got = chunk - (uint64_t)resid;
                            for (uint64_t z = got; z < chunk; z++) kbuf[z] = 0u;
                        }
                    }
                    if (copyout(kbuf, addr + done, chunk) != 0) {
                        err = 14; /* EFAULT */
                        break;
                    }
                    done += chunk;
                }
                if (has_fp) (void)file_drop(fd);
                kfree_data(kbuf, 16384ULL);
                if (err == 0) {
                    if (is_rwx) {
                        /* Keep kernel vm_map_entry strictly RW (never non-MAP_JIT prot=7, which
                         * panics vm_fault_enter_prepare !cs_bypass) and report EXEC to Rosetta. */
                        record_x86_exec_range(map, addr, addr + rlen);
                    } else if (uap->prot & 4 /* PROT_EXEC */) {
                        uint64_t s16 = addr & ~0x3fffULL;
                        uint64_t e16 = (addr + rlen + 0x3fffULL) & ~0x3fffULL;
                        (void)mach_vm_protect(map, s16, e16 - s16, 0, 5 /* VM_PROT_READ | VM_PROT_EXECUTE */);
                        if ((addr & 0x3fffULL) != 0ULL)          record_x86_exec_page(map, addr);
                        if (((addr + rlen) & 0x3fffULL) != 0ULL) record_x86_exec_page(map, addr + rlen - 1ULL);
                    }
                    *retval = addr;
                }
                return err;
            }
        }
        /* Non-MAP_FIXED with 4 KiB-aligned hint address, guest MAP_JIT, or non-MAP_JIT RWX mmap:
         * align hint to 16 KiB, strip guest MAP_JIT, map strictly RW in kernel + record EXEC. */
        if (len > 0ULL && (is_rwx || is_guest_jit || (!is_fixed && ((addr & 0x3fffULL) != 0ULL)))) {
            struct bsd_mmap_args rw_uap;
            rw_uap.addr  = is_fixed ? addr : (addr & ~0x3fffULL);
            rw_uap.len   = len;
            rw_uap.prot  = is_rwx ? (uap->prot & ~4) : uap->prot;
            rw_uap.pad1  = 0;
            rw_uap.flags = flags;
            rw_uap.pad2  = 0;
            rw_uap.fd    = fd;
            rw_uap.pad3  = 0;
            rw_uap.pos   = pos;
            int err = orig_mmap(p, &rw_uap, retval);
            if ((is_rwx || (is_guest_jit && (uap->prot & 4))) && err == 0 && *retval != (uint64_t)-1LL) {
                void *map = get_task_map(current_task());
                record_x86_exec_range(map, *retval, *retval + len);
            }
            return err;
        }
    }
    return orig_mmap(p, uap_raw, retval);
}

struct bsd_munmap_args {
    uint64_t addr;
    uint64_t len;
};

int cave_rosetta_munmap(void *p, void *uap_raw, int32_t *retval) {
    if (!g_has_hw_4k && proc_is_translated(p)) {
        struct bsd_munmap_args *uap = (struct bsd_munmap_args *)uap_raw;
        if (((uap->addr & 0x3fffULL) != 0ULL) || ((uap->len & 0x3fffULL) != 0ULL)) {
            uint64_t s16 = (uap->addr + 0x3fffULL) & ~0x3fffULL;
            uint64_t e16 = (uap->addr + uap->len) & ~0x3fffULL;
            if (e16 > s16) {
                struct bsd_munmap_args aligned = { s16, e16 - s16 };
                (void)orig_munmap(p, &aligned, retval);
            }
            return 0;
        }
    }
    return orig_munmap(p, uap_raw, retval);
}

struct bsd_mprotect_args {
    uint64_t addr;
    uint64_t len;
    int32_t  prot;
};

struct bsd_madvise_args {
    uint64_t addr;
    uint64_t len;
    int32_t  behav;
};

__attribute__((naked)) static int vm_map_protect_orig(void *map, uint64_t start, uint64_t end,
                                                      int set_max, uint32_t new_prot) {
    __asm__ volatile(
        "pacibsp\n"
        "b   vm_map_protect_resume\n"
    );
}

__attribute__((naked)) static int mach_vm_behavior_set_orig(void *map, uint64_t start,
                                                            uint64_t size, int behav) {
    __asm__ volatile(
        "mov w8, #4\n"
        "b   mach_vm_behavior_set_resume\n"
    );
}

static uint32_t query_page_prot(void *map, uint64_t pg) {
    uint64_t addr = pg, sz = 0ULL;
    uint32_t depth = 0u, cnt = 19u;
    uint32_t info[24];
    for (int i = 0; i < 24; i++) info[i] = 0u;
    if (vm_map_region_recurse_64_orig(map, &addr, &sz, &depth, info, &cnt) == 0 &&
        addr <= pg && pg < addr + sz) {
        return info[0];
    }
    return 0u;
}

int cave_rosetta_vm_map_protect(void *map, uint64_t start, uint64_t end,
                                int set_max, uint32_t new_prot) {
    if (!g_has_hw_4k && is_x86_64_map(map) && end > start) {
        uint32_t rwx = new_prot & 7u;
        if (((start | end) & 0x3fffULL) != 0ULL) {
            uint64_t s16 = (start + 0x3fffULL) & ~0x3fffULL;
            uint64_t e16 = end & ~0x3fffULL;
            uint64_t c_s16 = start & ~0x3fffULL;
            uint64_t c_e16 = (end + 0x3fffULL) & ~0x3fffULL;
            if (set_max != 0) {
                /* Never strip READ/WRITE max_prot from partial 16 KiB pages shared with live
                 * neighbor 4 KiB buffers (e.g. ImageIO guard page inside a 16 KiB allocation). */
                if ((rwx & 3u) != 3u) {
                    return (e16 > s16) ? vm_map_protect_orig(map, s16, e16, set_max, new_prot) : 0;
                }
                return vm_map_protect_orig(map, c_s16, c_e16, set_max, new_prot);
            }
            if (rwx == 0u) {
                /* VM_PROT_NONE (guard): only downgrade strictly interior 16K pages. */
                return (e16 > s16) ? vm_map_protect_orig(map, s16, e16, 0, new_prot) : 0;
            }
            uint64_t edges[2] = { c_s16, c_e16 - 0x4000ULL };
            int nedges = (edges[1] != edges[0]) ? 2 : 1;
            if (rwx == 1u) {
                /* Pure VM_PROT_READ:
                 * - On recorded RWX/executable pages (Rosetta's 4 KiB SMC write-protection
                 *   trap), apply real hardware RO so self-modifying writes fault into
                 *   com.apple.rosetta.exceptionserver and invalidate stale JIT blocks.
                 * - On non-exec data pages (Chrome/Electron ProtectedMemory sharing a 16K
                 *   page with __DATA), record software-RO without downgrading hardware RW. */
                record_x86_ro_range(map, start, end);
                if (e16 > s16) (void)vm_map_protect_orig(map, s16, e16, 0, new_prot);
                for (int ei = 0; ei < nedges; ei++) {
                    uint64_t pg = edges[ei];
                    if ((pg < s16 || pg >= e16) && is_x86_exec_page(map, pg)) {
                        (void)vm_map_protect_orig(map, pg, pg + 0x4000ULL, 0, 1u);
                    }
                }
                return 0;
            }
            if ((rwx & 6u) == 6u) {
                clear_x86_ro_range(map, start, end);
                record_x86_exec_range(map, c_s16, c_e16);
                return vm_map_protect_orig(map, c_s16, c_e16, 0, new_prot & ~4u);
            }
            if ((rwx & 2u) != 0u) {
                clear_x86_ro_range(map, start, end);
                for (int ei = 0; ei < nedges; ei++) {
                    uint64_t pg = edges[ei];
                    if ((pg < s16 || pg >= e16) && (query_page_prot(map, pg) & 4u)) {
                        record_x86_exec_page(map, pg);
                    }
                }
                return vm_map_protect_orig(map, c_s16, c_e16, 0, new_prot);
            }
            /* Pure RX on a sub-16K range: apply RX to strictly interior 16K pages; on partial edge
             * pages, record EXEC for Rosetta and downgrade to hardware RO (1) if it is a recorded
             * RWX/exec page (arming Rosetta SMC write-trap), or hardware RX if not currently RW. */
            if (e16 > s16) (void)vm_map_protect_orig(map, s16, e16, 0, new_prot);
            for (int ei = 0; ei < nedges; ei++) {
                uint64_t pg = edges[ei];
                if (pg >= s16 && pg < e16) continue;
                int was_exec = is_x86_exec_page(map, pg);
                record_x86_exec_page(map, pg);
                if ((query_page_prot(map, pg) & 2u) == 0u) {
                    (void)vm_map_protect_orig(map, pg, pg + 0x4000ULL, 0, new_prot);
                } else if (was_exec) {
                    record_x86_ro_range(map, start, end);
                    (void)vm_map_protect_orig(map, pg, pg + 0x4000ULL, 0, 1u);
                }
            }
            return 0;
        }
        /* 16 KiB-aligned RW/RWX: clear any software-RO tracking covering this range. */
        if (set_max == 0 && (rwx & 2u) != 0u) {
            clear_x86_ro_range(map, start, end);
        }
        /* 16 KiB-aligned RWX: NEVER set kernel prot=7 on non-MAP_JIT x86_64 mappings
         * (vm_fault_enter_prepare panics !cs_bypass on read faults like copyin/sample/CrashReporter).
         * Keep kernel RW (W^X clean) and report EXEC to Rosetta's translator. */
        if (set_max == 0 && (rwx & 6u) == 6u) {
            record_x86_exec_range(map, start, end);
            return vm_map_protect_orig(map, start, end, 0, new_prot & ~4u);
        }
    }
    return vm_map_protect_orig(map, start, end, set_max, new_prot);
}

__attribute__((naked)) void cave_rosetta_vm_map_protect_tramp(void) {
    __asm__ volatile(
        "adrp x16, g_has_hw_4k\n"
        "ldr  w16, [x16, :lo12:g_has_hw_4k]\n"
        "cbnz w16, 1f\n"
        "cbz  x0, 1f\n"
        "ldr  x16, [x0, #0x18]\n"
        "movz x17, #0x7fff, lsl #32\n"
        "movk x17, #0xffe0, lsl #16\n"
        "cmp  x16, x17\n"
        "b.eq cave_rosetta_vm_map_protect\n"
        "1:\n"
        "pacibsp\n"
        "b    vm_map_protect_resume\n"
    );
}

int cave_rosetta_mprotect(void *p, void *uap_raw, int32_t *retval) {
    if (!g_has_hw_4k && proc_is_translated(p)) {
        struct bsd_mprotect_args *uap = (struct bsd_mprotect_args *)uap_raw;
        if (((uap->addr & 0x3fffULL) != 0ULL) || ((uap->len & 0x3fffULL) != 0ULL)) {
            if (uap->len == 0ULL) return 0;
            void *map = get_task_map(current_task());
            int kr = cave_rosetta_vm_map_protect(map, uap->addr, uap->addr + uap->len,
                                                 0, (uint32_t)(uap->prot & 7));
            if (kr == 0) return 0;
            return (kr == 2) ? 13 /* EACCES */ : 12 /* ENOMEM */;
        }
    }
    return orig_mprotect(p, uap_raw, retval);
}

int cave_rosetta_madvise(void *p, void *uap_raw, int32_t *retval) {
    struct bsd_madvise_args *uap = (struct bsd_madvise_args *)uap_raw;
    int32_t b = uap->behav;
    if (!g_has_hw_4k && proc_is_translated(p)) {
        int destructive = (b == 4 || b == 5 || b == 6 || b == 7 || b == 10 || b == 11);
        if (destructive && uap->len > 0ULL && (((uap->addr | uap->len) & 0x3fffULL) != 0ULL)) {
            uint64_t s16 = (uap->addr + 0x3fffULL) & ~0x3fffULL;
            uint64_t e16 = (uap->addr + uap->len) & ~0x3fffULL;
            if (e16 > s16) {
                struct bsd_madvise_args aligned = { s16, e16 - s16, b };
                int err = orig_madvise(p, &aligned, retval);
                if (err == 1 /* EPERM */ && (b == 7 || b == 8)) return 0;
                return err;
            }
            return 0;
        }
    }
    int err = orig_madvise(p, uap_raw, retval);
    /* macOS allows MADV_FREE_REUSABLE(7)/MADV_FREE_REUSE(8) on PROT_NONE reservations
     * (Firefox SpiderMonkey ProcessExecutableMemory::init); iPadOS XNU returns EPERM. */
    if (err == 1 /* EPERM */ && (b == 7 || b == 8)) return 0;
    return err;
}

int cave_rosetta_mach_vm_behavior_set(void *map, uint64_t start, uint64_t size, int behav) {
    int destructive = (behav == 5 || behav == 6 || behav == 7 || behav == 8 || behav == 11 || behav == 12);
    if (!g_has_hw_4k && is_x86_64_map(map) && destructive && size > 0ULL &&
        (((start | size) & 0x3fffULL) != 0ULL)) {
        uint64_t s16 = (start + 0x3fffULL) & ~0x3fffULL;
        uint64_t e16 = (start + size) & ~0x3fffULL;
        if (e16 > s16) {
            return mach_vm_behavior_set_orig(map, s16, e16 - s16, behav);
        }
        return 0; /* KERN_SUCCESS */
    }
    return mach_vm_behavior_set_orig(map, start, size, behav);
}

__attribute__((naked)) void cave_rosetta_mach_vm_behavior_set_tramp(void) {
    __asm__ volatile(
        "adrp x16, g_has_hw_4k\n"
        "ldr  w16, [x16, :lo12:g_has_hw_4k]\n"
        "cbnz w16, 1f\n"
        "cbz  x0, 1f\n"
        "ldr  x16, [x0, #0x18]\n"
        "movz x17, #0x7fff, lsl #32\n"
        "movk x17, #0xffe0, lsl #16\n"
        "cmp  x16, x17\n"
        "b.eq cave_rosetta_mach_vm_behavior_set\n"
        "1:\n"
        "mov  w8, #4\n"
        "b    mach_vm_behavior_set_resume\n"
    );
}

int cave_rosetta_mach_vm_deallocate_ext(void *map, uint64_t start, uint64_t size) {
    if (!g_has_hw_4k && is_x86_64_map(map) && size > 0ULL &&
        (((start | size) & 0x3fffULL) != 0ULL)) {
        uint64_t s16 = (start + 0x3fffULL) & ~0x3fffULL;
        uint64_t e16 = (start + size) & ~0x3fffULL;
        if (e16 > s16) {
            return mach_vm_deallocate_kernel(map, s16, e16 - s16);
        }
        return 0; /* KERN_SUCCESS */
    }
    return mach_vm_deallocate_kernel(map, start, size);
}

int cave_rosetta_mach_make_memory_entry_64(void *map, uint64_t *size, uint64_t offset,
                                           int perm, uint64_t a4, void **obj, void *parent) {
    uint64_t req_size = size ? *size : 0ULL;
    int kr = mach_make_memory_entry_orig(map, size, offset, perm, a4, obj, parent);
    if (kr == 0 && !g_has_hw_4k && is_x86_64_map(map) && size &&
        req_size > 0ULL && *size > req_size) {
        /* Prevent 16 KiB outward rounding from inflating *size past caller's
         * mach_vm_allocate(req_size) buffer (fixes PLCrashReporter VM_FLAGS_OVERWRITE
         * & mach_vm_deallocate clobbering adjacent Rosetta slab pages in BBEdit/etc.). */
        *size = req_size;
    }
    return kr;
}

int cave_rosetta_mach_vm_map_ext(void *map, uint64_t *address, uint64_t size, uint64_t mask,
                                 uint64_t vmk_flags, void *object, uint64_t offset, int copy,
                                 uint64_t prots, uint64_t inheritance, uint64_t extra0, uint64_t extra1) {
    /* On 16 KiB-only silicon, sub-16K anonymous VM_FLAGS_FIXED|VM_FLAGS_OVERWRITE
     * (e.g. WebKit/JSC g_jscConfig sharing a 16 KiB dyld_shared_cache page with
     * pas_heap_ref) must NOT wipe adjacent 4 KiB subpages on the same 16 KiB page. */
    if (!g_has_hw_4k && is_x86_64_map(map) && object == (void *)0 && address && size > 0ULL &&
        (vmk_flags & 1ULL /* FIXED after eor #1 */) && (vmk_flags & 0x4000ULL /* VM_FLAGS_OVERWRITE */)) {
        uint64_t addr = *address;
        if ((((addr | size) & 0x3fffULL) != 0ULL) && ((addr & 0xfffULL) == 0ULL)) {
            uint64_t rlen = (size + 0xfffULL) & ~0xfffULL;
            uint64_t s16 = (addr + 0x3fffULL) & ~0x3fffULL;
            uint64_t e16 = (addr + rlen) & ~0x3fffULL;
            if (e16 > s16) {
                uint64_t mid_addr = s16;
                int kr = mach_vm_map_kernel_orig(map, &mid_addr, e16 - s16, mask, vmk_flags,
                                                 object, offset, copy, prots, inheritance, extra0, extra1);
                if (kr != 0) return kr;
            }
            uint32_t cur_prot = (uint32_t)(prots & 7ULL);
            if (cur_prot != 0u) {
                uint8_t *zbuf = (uint8_t *)kalloc_data(16384ULL, Z_WAITOK_ZERO);
                if (!zbuf) return 3; /* KERN_NO_SPACE */
                int zerr = 0;
                if (e16 <= s16) {
                    if (ensure_16k_rw_range(map, addr, addr + rlen) != 0 ||
                        write_kbuf_to_map(map, addr, zbuf, rlen) != 0) zerr = 3;
                } else {
                    if (addr < s16 && (ensure_16k_rw_range(map, addr, s16) != 0 ||
                                       write_kbuf_to_map(map, addr, zbuf, s16 - addr) != 0)) zerr = 3;
                    if (zerr == 0 && (addr + rlen) > e16 &&
                        (ensure_16k_rw_range(map, e16, addr + rlen) != 0 ||
                         write_kbuf_to_map(map, e16, zbuf, (addr + rlen) - e16) != 0)) zerr = 3;
                }
                kfree_data(zbuf, 16384ULL);
                if (zerr != 0) return zerr;
                if ((cur_prot & 6u) == 6u) {
                    record_x86_exec_range(map, addr, addr + rlen);
                }
            }
            return 0; /* KERN_SUCCESS */
        }
    }
    return mach_vm_map_kernel_orig(map, address, size, mask, vmk_flags, object, offset, copy,
                                   prots, inheritance, extra0, extra1);
}

static int rosetta_mach_vm_remap_common(void *target_map, uint64_t *address, uint64_t size,
                                        uint64_t mask, int flags, void *src_map,
                                        uint64_t memory_address, int copy,
                                        uint32_t *cur_prot, uint32_t *max_prot,
                                        int inheritance, int is_new) {
    /* On 16 KiB-only silicon, sub-16K copy=TRUE mach_vm_remap (e.g. WebKit/Safari
     * WebCore::SharedMemory::wrapMapWithZeroedEdges remapping a 4 KiB slice of
     * dyld_shared_cache_x86_64 SafariSharedUI into a writable SharedMemory buffer)
     * would otherwise round down to 16 KiB and overwrite leading/trailing writable
     * 4 KiB edge pages with a read-only mapping. Materialize the exact 4 KiB copy. */
    if (!g_has_hw_4k && is_x86_64_map(target_map) && target_map == src_map &&
        (flags & 1 /* VM_FLAGS_ANYWHERE */) == 0 && (flags & 0x4000 /* VM_FLAGS_OVERWRITE */) != 0 &&
        address && size > 0ULL &&
        (((((*address) | size | memory_address) & 0x3fffULL) != 0ULL) &&
         (((*address) & 0xfffULL) == 0ULL) && ((memory_address & 0xfffULL) == 0ULL))) {
        uint64_t rlen = (size + 0xfffULL) & ~0xfffULL;
        uint64_t dst = *address;
        int is_exec = ((query_page_prot(src_map, memory_address) & 4u) != 0u) ||
                      is_x86_exec_page(src_map, memory_address) ||
                      ((query_page_prot(target_map, dst & ~0x3fffULL) & 4u) != 0u) ||
                      is_x86_exec_page(target_map, dst);
        if (copy == 0 && !is_exec) goto fallback;
        int ekr = ensure_16k_rw_range(target_map, dst, dst + rlen);
        if (ekr != 0) return ekr;
        uint8_t *kbuf = (uint8_t *)kalloc_data(16384ULL, Z_WAITOK_ZERO);
        if (!kbuf) return 3; /* KERN_NO_SPACE */
        int cerr = 0;
        for (uint64_t done = 0ULL; done < rlen; ) {
            uint64_t chunk = rlen - done;
            if (chunk > 16384ULL) chunk = 16384ULL;
            if (copyin(memory_address + done, kbuf, chunk) != 0 ||
                write_kbuf_to_map(target_map, dst + done, kbuf, chunk) != 0) {
                cerr = 1; /* KERN_INVALID_ADDRESS */
                break;
            }
            done += chunk;
        }
        kfree_data(kbuf, 16384ULL);
        if (cerr != 0) return cerr;
        if (is_exec) record_x86_exec_range(target_map, dst, dst + rlen);
        *address = dst;
        if (cur_prot) *cur_prot = is_exec ? 5u : 3u;
        if (max_prot) *max_prot = is_exec ? 7u : 3u;
        return 0; /* KERN_SUCCESS */
    }
fallback:
    if (is_new) {
        return mach_vm_remap_new_orig(target_map, address, size, mask, flags, src_map,
                                      memory_address, copy, cur_prot, max_prot, inheritance);
    }
    return mach_vm_remap_orig(target_map, address, size, mask, flags, src_map,
                              memory_address, copy, cur_prot, max_prot, inheritance);
}

int cave_rosetta_mach_vm_remap(void *target_map, uint64_t *address, uint64_t size,
                               uint64_t mask, int flags, void *src_map,
                               uint64_t memory_address, int copy,
                               uint32_t *cur_prot, uint32_t *max_prot, int inheritance) {
    return rosetta_mach_vm_remap_common(target_map, address, size, mask, flags, src_map,
                                        memory_address, copy, cur_prot, max_prot, inheritance, 0);
}

int cave_rosetta_mach_vm_remap_new(void *target_map, uint64_t *address, uint64_t size,
                                   uint64_t mask, int flags, void *src_map,
                                   uint64_t memory_address, int copy,
                                   uint32_t *cur_prot, uint32_t *max_prot, int inheritance) {
    return rosetta_mach_vm_remap_common(target_map, address, size, mask, flags, src_map,
                                        memory_address, copy, cur_prot, max_prot, inheritance, 1);
}

/* ============================================================================
 * 3b. Rosetta 2 1/1 ns -> native 24 MHz mach_absolute_time timer conversions
 *
 * Rosetta 2 x86_64 processes run with mach_timebase_info = 1/1 (nanoseconds)
 * and mach_absolute_time()/mach_continuous_time() in nanoseconds. Without
 * CONFIG_ROSETTA compiled into iPadOS XNU, kernel traps taking mach time units
 * interpret those nanosecond deadlines as raw 24 MHz CNTVCT_EL0 ticks (41.67x
 * too far in the future!), hanging NSTimer/CFRunLoopTimer/NSAnimation/
 * dispatch_after/mach_wait_until for hours. Convert ns -> absolutetime here
 * strictly for P_TRANSLATED processes, matching macOS XNU CONFIG_ROSETTA.
 * ============================================================================ */

__attribute__((naked)) static int mach_wait_until_trap_orig(void *args) {
    __asm__ volatile(
        "pacibsp\n"
        "b   mach_wait_until_trap_resume\n"
    );
}

int cave_rosetta_mach_wait_until_trap(void *args_raw) {
    void *p = current_proc();
    if (p && proc_is_translated(p)) {
        uint64_t ns = *(const uint64_t *)args_raw;
        uint64_t ticks = ns;
        if (ns != 0ULL && ns != ~0ULL) {
            nanoseconds_to_absolutetime(ns, &ticks);
        }
        return mach_wait_until_trap_orig(&ticks);
    }
    return mach_wait_until_trap_orig(args_raw);
}

__attribute__((naked)) static int mk_timer_arm_internal_orig(uint32_t name, uint64_t expire_time,
                                                             uint64_t mk_leeway, uint64_t flags) {
    __asm__ volatile(
        "pacibsp\n"
        "b   mk_timer_arm_internal_resume\n"
    );
}

int cave_rosetta_mk_timer_arm_internal(uint32_t name, uint64_t expire_time,
                                       uint64_t mk_leeway, uint64_t flags) {
    void *p = current_proc();
    if (p && proc_is_translated(p)) {
        if (expire_time != 0ULL && expire_time != ~0ULL) {
            nanoseconds_to_absolutetime(expire_time, &expire_time);
        }
        if (mk_leeway != 0ULL && mk_leeway != ~0ULL) {
            nanoseconds_to_absolutetime(mk_leeway, &mk_leeway);
        }
    }
    return mk_timer_arm_internal_orig(name, expire_time, mk_leeway, flags);
}

__attribute__((naked)) static int filt_timervalidate_orig(const void *kev, void *params) {
    __asm__ volatile(
        "pacibsp\n"
        "b   filt_timervalidate_resume\n"
    );
}

int cave_rosetta_filt_timervalidate(const void *kev, void *params) {
    void *p = current_proc();
    if (p && proc_is_translated(p)) {
        uint32_t fflags = *(const uint32_t *)((const uint8_t *)kev + 0x18u);
        if ((fflags & 0x107u) == 0x100u /* NOTE_MACHTIME */) {
            uint64_t tmp[10];
            const uint64_t *src = (const uint64_t *)kev;
            for (int i = 0; i < 10; i++) tmp[i] = src[i];
            int64_t data = (int64_t)tmp[4];
            if (data > 0 && (uint64_t)data < 0x7fffffffffffffffULL) {
                nanoseconds_to_absolutetime((uint64_t)data, &tmp[4]);
            }
            if ((fflags & 0x10u /* NOTE_LEEWAY */) &&
                tmp[6] != 0ULL && tmp[6] < 0x7fffffffffffffffULL) {
                nanoseconds_to_absolutetime(tmp[6], &tmp[6]);
            }
            return filt_timervalidate_orig(tmp, params);
        }
    }
    return filt_timervalidate_orig(kev, params);
}

__attribute__((naked)) static int gettimeofday_orig(void *p, void *uap, int32_t *retval) {
    __asm__ volatile(
        "pacibsp\n"
        "b   gettimeofday_resume\n"
    );
}

int cave_rosetta_gettimeofday(void *p, void *uap_raw, int32_t *retval) {
    int err = gettimeofday_orig(p, uap_raw, retval);
    if (err == 0 && p && proc_is_translated(p)) {
        uint64_t u_mat = *(const uint64_t *)((const uint8_t *)uap_raw + 0x10u);
        if (u_mat != 0ULL) {
            uint64_t ticks = 0ULL, ns = 0ULL;
            if (copyin(u_mat, &ticks, 8ULL) == 0 && ticks != 0ULL) {
                absolutetime_to_nanoseconds(ticks, &ns);
                (void)copyout(&ns, u_mat, 8ULL);
            }
        }
    }
    return err;
}

struct mach_vm_alloc_trap_args {
    uint32_t target;
    uint32_t pad0;
    uint64_t addr_ptr;
    uint64_t size;
    int32_t  flags;
};

int cave_rosetta_mach_vm_allocate_trap(void *args_raw) {
    if (!g_has_hw_4k && proc_is_translated(current_proc())) {
        struct mach_vm_alloc_trap_args *a = (struct mach_vm_alloc_trap_args *)args_raw;
        if ((a->flags & 1 /* VM_FLAGS_ANYWHERE */) == 0 && a->size > 0ULL) {
            uint64_t addr = 0ULL;
            if (copyin(a->addr_ptr, &addr, 8ULL) == 0 &&
                ((addr & 0x3fffULL) != 0ULL) && ((addr & 0xfffULL) == 0ULL)) {
                void *map = get_task_map(current_task());
                uint64_t head = addr & ~0x3fffULL;
                uint64_t next16k = (addr + 0x3fffULL) & ~0x3fffULL;
                uint64_t tail16k = (addr + a->size) & ~0x3fffULL;
                uint64_t end16k = (addr + a->size + 0x3fffULL) & ~0x3fffULL;
                uint64_t h = head;
                int kr = mach_vm_allocate(map, &h, 0x4000ULL, 0 /* VM_FLAGS_FIXED */);
                if (kr != 0 && kr != 3 /* KERN_NO_SPACE on shared partial head 16K page */) return kr;
                int alloc_head = (kr == 0);
                if (tail16k > next16k) {
                    /* Full interior 16 KiB pages must NOT swallow KERN_NO_SPACE (would alias
                     * an already-mapped region such as Rosetta's runtime arena/RB-tree!). */
                    uint64_t t = next16k;
                    int ikr = mach_vm_allocate(map, &t, tail16k - next16k, 0 /* VM_FLAGS_FIXED */);
                    if (ikr != 0) {
                        if (alloc_head) (void)mach_vm_deallocate_kernel(map, head, 0x4000ULL);
                        return ikr;
                    }
                }
                if (end16k > tail16k && tail16k >= next16k) {
                    uint64_t tp = tail16k;
                    int tkr = mach_vm_allocate(map, &tp, 0x4000ULL, 0 /* VM_FLAGS_FIXED */);
                    if (tkr != 0 && tkr != 3) {
                        if (tail16k > next16k) (void)mach_vm_deallocate_kernel(map, next16k, tail16k - next16k);
                        if (alloc_head) (void)mach_vm_deallocate_kernel(map, head, 0x4000ULL);
                        return tkr;
                    }
                }
                return 0; /* KERN_SUCCESS, preserving 4K-aligned *addr_ptr */
            }
        }
    }
    return orig_mach_vm_allocate_trap(args_raw);
}

struct bsdthread_terminate_args {
    uint64_t stackaddr;
    uint64_t freesize;
    uint32_t port;
    uint32_t pad0;
    uint32_t sem;
};

int cave_rosetta_bsdthread_terminate(void *p, void *uap_raw, int32_t *retval) {
    if (!g_has_hw_4k && proc_is_translated(p)) {
        struct bsdthread_terminate_args *uap = (struct bsdthread_terminate_args *)uap_raw;
        if (uap->freesize > 0ULL && (((uap->stackaddr | uap->freesize) & 0x3fffULL) != 0ULL)) {
            uint64_t s16 = (uap->stackaddr + 0x3fffULL) & ~0x3fffULL;
            uint64_t e16 = (uap->stackaddr + uap->freesize) & ~0x3fffULL;
            if (e16 > s16) {
                uap->stackaddr = s16;
                uap->freesize = e16 - s16;
            } else {
                uap->stackaddr = 0ULL;
                uap->freesize = 0ULL;
            }
        }
    }
    return orig_bsdthread_terminate(p, uap_raw, retval);
}

struct mach_vm_dealloc_trap_args {
    uint32_t target;
    uint32_t pad0;
    uint64_t address;
    uint64_t size;
};

int cave_rosetta_mach_vm_deallocate_trap(void *args_raw) {
    if (!g_has_hw_4k && proc_is_translated(current_proc())) {
        struct mach_vm_dealloc_trap_args *a = (struct mach_vm_dealloc_trap_args *)args_raw;
        if (a->size > 0ULL && (((a->address | a->size) & 0x3fffULL) != 0ULL)) {
            uint64_t s16 = (a->address + 0x3fffULL) & ~0x3fffULL;
            uint64_t e16 = (a->address + a->size) & ~0x3fffULL;
            if (e16 > s16) {
                struct mach_vm_dealloc_trap_args aligned = *a;
                aligned.address = s16;
                aligned.size = e16 - s16;
                return orig_mach_vm_deallocate_trap(&aligned);
            }
            return 0; /* KERN_SUCCESS */
        }
    }
    return orig_mach_vm_deallocate_trap(args_raw);
}

/* Naked trampoline from _load_machfile (where x20 = imgp) */
__attribute__((naked)) void cave_rosetta_vm_map_create_tramp(void) {
    __asm__ volatile(
        "mov x5, x20\n"
        "b   cave_rosetta_vm_map_create\n"
    );
}

/* ============================================================================
 * 4. _load_unixthread: accept x86_THREAD_STATE64 (flavor=4, count=42) in BOTH loops:
 *    - Loop 1 (SP): x13 points to { uint32_t flavor; uint32_t count; uint64_t state[]; }
 *      rsp is state[7] = offset 8 + 56 = 0x40 (0 for dyld -> default user stack).
 *    - Loop 2 (PC): x12 points to { flavor, count, state[] }, w14=flavor, w13=count;
 *      rip is state[16] = offset 8 + 128 = 0x88, returned in x14.
 * ============================================================================ */

__attribute__((naked)) void cave_load_unixthread_x86(void) {
    __asm__ volatile(
        "cmp w9, #4\n"
        "b.ne 1f\n"
        "cmp w14, #0x2a\n"
        "b.ne 1f\n"
        "ldr x9, [x13, #0x40]\n"
        "b   load_unixthread_next_resume\n"
        "1:\n"
        "cmp w9, #1\n"
        "b   load_unixthread_arm_resume\n"
    );
}

__attribute__((naked)) void cave_load_unixthread_x86_pc(void) {
    __asm__ volatile(
        "cmp w14, #4\n"
        "b.ne 1f\n"
        "cmp w13, #0x2a\n"
        "b.ne 1f\n"
        "ldr x14, [x12, #0x88]\n"
        "b   load_unixthread_pc_next_resume\n"
        "1:\n"
        "cmp w14, #1\n"
        "b   load_unixthread_pc_arm_resume\n"
    );
}

/* ============================================================================
 * 5. _load_dylinker path check + _parse_machfile Rosetta runtime loader
 * ============================================================================ */

int cave_load_dylinker_strcmp(const char *a, const char *b) {
    int r = k_strcmp(a, b);
    if (r == 0) return 0;
    return k_strcmp(a, k_rosetta_path);
}

struct rosetta_dylinker_cmd {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t name_off;
    char     path[36];
};

int cave_load_dylinker_or_rosetta(void *dlp, uint32_t cputype, void *map, void *thread,
                                  int depth, uint64_t slide, void *result, void *imgp) {
    /* Place x86_64 /usr/lib/dyld at 0x400000000+ (16 GiB, safely above the ARM64 shared
     * region 0x180000000..0x380000000) so neither ARM64 vm_map_exec placeholder nor large
     * x86_64 executables + contiguous AOT images (0x100000000..0x180000000) ever collide. */
    if (depth == 1 && cputype == CPU_TYPE_X86_64 && slide < 0x400000000ULL) {
        slide += 0x400000000ULL;
    }
    int ret = load_dylinker(dlp, cputype, map, thread, depth, slide, result, imgp);
    if (ret != 0) {
        if (cputype == CPU_TYPE_X86_64 && depth == 1) darwin_printf2(k_log_ro_err, 1ULL, (uint64_t)(uint32_t)ret);
        return ret;
    }
    if (depth != 1 || cputype != CPU_TYPE_X86_64) {
        return ret;
    }

    uint8_t *res = (uint8_t *)result;
    uint64_t dyld_info_addr = *(uint64_t *)(res + 0x30u);
    uint64_t dyld_info_size = *(uint64_t *)(res + 0x38u);

    struct rosetta_dylinker_cmd rcmd;
    rcmd.cmd = 0x0eu; /* LC_LOAD_DYLINKER */
    rcmd.cmdsize = sizeof(rcmd);
    rcmd.name_off = 12u;
    for (int i = 0; i < (int)sizeof(rcmd.path); i++) rcmd.path[i] = 0;
    for (int i = 0; k_rosetta_path[i] && i < (int)sizeof(rcmd.path) - 1; i++) {
        rcmd.path[i] = k_rosetta_path[i];
    }

    /* iPadOS _load_segment rejects MH_EXECUTE segments with vmaddr==0 (rosetta
     * runtime __TEXT) with LOAD_BADMACHO (2) unless imgp->ip_flags bit 28
     * (0x10000000) is set; enable it strictly around loading the runtime. */
    uint32_t saved_ip_flags = 0u;
    if (imgp) {
        saved_ip_flags = *(uint32_t *)((uint8_t *)imgp + 0x48u);
        *(uint32_t *)((uint8_t *)imgp + 0x48u) = saved_ip_flags | 0x10000000u;
    }

    ret = load_dylinker(&rcmd, CPU_TYPE_ARM64, map, thread, 2, ROSETTA_LOAD_ADDR, result, imgp);
    if (imgp) {
        *(uint32_t *)((uint8_t *)imgp + 0x48u) = saved_ip_flags;
    }
    if (ret != 0) {
        darwin_printf2(k_log_ro_err, 2ULL, (uint64_t)(uint32_t)ret);
    } else {
        /* Preserve x86_64 dyld all_image_info_addr (dynlinker_mach_header) & size */
        *(uint64_t *)(res + 0x30u) = dyld_info_addr;
        *(uint64_t *)(res + 0x38u) = dyld_info_size;
        /* Mark result->is_rosetta (bit 10) and IMGPF_NOJOP (arm64 runtime, not arm64e) */
        *(uint16_t *)(res + 0x44u) |= (uint16_t)LOAD_RESULT_IS_ROSETTA;
        if (imgp) {
            *(uint32_t *)((uint8_t *)imgp + 0x48u) |= IMGPF_NOJOP;
        }
    }
    return ret;
}

/* ============================================================================
 * 6. _exec_mach_imgact post-dyld hook: P_LTRANSLATED + open main/dyld fds
 *    + push [dyld_fd, dyld_mh, main_binary_fd] onto user stack below main_mh
 * ============================================================================ */

static int open_vnode_into_fd(void *p, void *ctx, void *vp) {
    void *fp = (void *)0;
    int fd = -1;
    void *cred = *(void **)((uint8_t *)ctx + 0x08u);
    int err = falloc_withinit(p, cred, ctx, &fp, &fd, (void *)0, (void *)0);
    if (err != 0 || !fp) return -1;

    err = vnop_open(vp, FREAD, ctx);
    if (err != 0) return -1;
    err = vnode_ref_ext(vp, 0, 0);
    if (err != 0) return -1;

    /* Authenticate fp->fp_glob ([fp+0x10], PACDA 0x0c75) */
    uint8_t *fp_glob_slot = (uint8_t *)fp + 0x10u;
    uint8_t *fg = (uint8_t *)autda_disc(*(void **)fp_glob_slot, (uint64_t)(uintptr_t)fp_glob_slot, 0x0c75u);
    *(uint32_t *)(fg + 0x10u) = FREAD; /* fg_flag = FREAD */

    /* Sign fg->fg_ops = &vnops ([fg+0x28], PACDA 0x853c) */
    uint8_t *fg_ops_slot = fg + 0x28u;
    *(void **)fg_ops_slot = pacda_disc((void *)k_vnops, (uint64_t)(uintptr_t)fg_ops_slot, 0x853cu);

    /* Sign fg->fg_data = vp ([fg+0x38], PACDA (DTYPE_VNODE=1 ^ 0x11b4 = 0x11b5)) */
    uint8_t *fg_data_slot = fg + 0x38u;
    *(void **)fg_data_slot = pacda_disc(vp, (uint64_t)(uintptr_t)fg_data_slot, 0x11b5u);

    /* Install fd under p->p_fd.fd_lock (p + 0xd0; lck_mtx_data is at +0xd8) */
    void *fd_lock = (uint8_t *)p + 0xd0u;
    lck_mtx_lock(fd_lock);
    procfdtbl_releasefd(p, fd, (void *)0);
    (void)fp_drop(p, fd, fp, 1);
    lck_mtx_unlock(fd_lock);
    return fd;
}

void cave_exec_post_dyld(void *prefault_arg, void *p, void *imgp, void *thread, void *load_result) {
    uint16_t rflags = *(const uint16_t *)((const uint8_t *)load_result + 0x44u);
    uint32_t *p_lflag = (uint32_t *)((uint8_t *)p + 0x444u);

    if (!(rflags & LOAD_RESULT_IS_ROSETTA)) {
        *p_lflag &= ~P_LTRANSLATED;
        exec_prefault_data(prefault_arg);
        return;
    }

    *p_lflag |= P_LTRANSLATED;
    __atomic_store_n(&g_4k_fault_logs, 0u, __ATOMIC_RELAXED);

    void *ctx = *(void **)((uint8_t *)imgp + 0x2a8u);
    void *main_vp = *(void **)((uint8_t *)imgp + 0x20u);
    int main_fd = open_vnode_into_fd(p, ctx, main_vp);

    int dyld_fd = -1;
    void *dyld_vp = (void *)0;
    if (vnode_lookup(k_dyld_path, 0, &dyld_vp, ctx) == 0 && dyld_vp) {
        dyld_fd = open_vnode_into_fd(p, ctx, dyld_vp);
        vnode_put(dyld_vp);
    }

    uint64_t dyld_mh = 0ULL;
    for (int i = 0; i < 16; i++) {
        if (__atomic_load_n(&g_dyld_mh_ring[i].imgp, __ATOMIC_ACQUIRE) == imgp) {
            if (!dyld_mh) dyld_mh = g_dyld_mh_ring[i].dyld_mh;
            __atomic_store_n(&g_dyld_mh_ring[i].imgp, (void *)0, __ATOMIC_RELEASE);
        }
    }
    if (!dyld_mh) {
        dyld_mh = *(const uint64_t *)((const uint8_t *)load_result + 0x30u);
    }

    /* Authenticate thread->machine.upcb ([thread+0x110], PACDA 0x1e91) & adjust sp by -24 */
    uint8_t *upcb_slot = (uint8_t *)thread + 0x110u;
    void *upcb_raw = *(void **)upcb_slot;
    if (upcb_raw) {
        uint8_t *upcb = (uint8_t *)autda_disc(upcb_raw, (uint64_t)(uintptr_t)upcb_slot, 0x1e91u);
        uint64_t sp = *(uint64_t *)(upcb + 0x100u);
        sp -= 24ULL;
        *(uint64_t *)(upcb + 0x100u) = sp;

        uint64_t words[3];
        words[0] = (uint64_t)(int64_t)dyld_fd;
        words[1] = dyld_mh;
        words[2] = (uint64_t)(int64_t)main_fd;
        (void)copyout(words, sp, sizeof(words));
    }

    exec_prefault_data(prefault_arg);
}

/* Naked trampoline from _exec_mach_imgact @ bl _exec_prefault_data:
 *   x0 = prefault_arg, x21 = p, x19 = imgp, [sp, #0x30] = thread, sp + 0x80 = &load_result
 */
__attribute__((naked)) void cave_exec_post_dyld_tramp(void) {
    __asm__ volatile(
        "mov x1, x21\n"
        "mov x2, x19\n"
        "ldr x3, [sp, #0x30]\n"
        "add x4, sp, #0x80\n"
        "b   cave_exec_post_dyld\n"
    );
}

/* ============================================================================
 * 7. Mach trap #-108 (thread_set_x86_64_compat_trap): KERN_SUCCESS (0) no-op
 * ============================================================================ */

int cave_thread_set_x86_64_compat_trap(void *args) {
    (void)args;
    return 0;
}

/* ============================================================================
 * 7b. _ipc_validate_kmsg_header_from_user: macOS IPC_POLICY_TRANSLATED parity
 *     Real macOS sets bit 0x40 in _ipc_policy_for_task() for Rosetta processes
 *     (P_LTRANSLATED) and skips strict kobject reply-port enforcement when
 *     policy & 0xe0 is nonzero. Clear w23 for translated processes here so
 *     /usr/libexec/rosetta/runtime mach_msg2_trap calls never hit EXC_GUARD
 *     KOBJECT_REPLY_PORT_SEMANTICS while keeping native arm64 100% unchanged.
 * ============================================================================ */

__attribute__((naked)) void cave_ipc_validate_kmsg_policy(void) {
    __asm__ volatile(
        "stp x29, x30, [sp, #-16]!\n"
        "mov x29, sp\n"
        "bl  current_proc\n"
        "cbz x0, 1f\n"
        "bl  proc_is_translated\n"
        "cbz w0, 1f\n"
        "mov x23, #0\n"
        "ldp x29, x30, [sp], #16\n"
        "b   ipc_validate_kmsg_resume\n"
        "1:\n"
        "lsr x23, x20, #0x28\n"
        "ldp x29, x30, [sp], #16\n"
        "b   ipc_validate_kmsg_resume\n"
    );
}

/* Match macOS XNU_TARGET_OS_OSX MACH64_SEND_ANY (bit 35 = 0x8_0000_0000) in
 * _ipc_validate_kmsg_header_from_user: macOS skips destination CFI validation
 * whenever `(option64 & (MACH64_MACH_MSG2 | MACH64_SEND_ANY)) != MACH64_MACH_MSG2`.
 * iPadOS checks only bit 63 (MACH64_MACH_MSG2), raising fatal EXC_GUARD
 * kGUARD_EXC_INVALID_OPTIONS (3) on macOS callers using MACH64_SEND_ANY
 * (e.g. Xcode debugged apps with libLogRedirect/libViewDebuggerSupport). */
__attribute__((naked)) void cave_ipc_validate_kmsg_send_any(void) {
    __asm__ volatile(
        "tbz  x2, #63, cave_ipc_validate_kmsg_policy\n"
        "tbnz x2, #35, cave_ipc_validate_kmsg_policy\n"
        "b    ipc_validate_kmsg_dest_check\n"
    );
}

/* ============================================================================
 * 8. AMFI _policy_syscall cases 0x5c & 0x5d (oahd key hash + oahd-helper sign)
 * ============================================================================ */

int cave_amfi_syscall_5c(void *proc, int call, uint64_t arg) {
    (void)proc;
    (void)call;
    if (!arg) return 22; /* EINVAL */
    uint64_t req[2];
    req[0] = 0;
    req[1] = 0;
    if (copyin(arg, req, sizeof(req)) != 0) return 14; /* EFAULT */
    if (!req[0] || req[1] != 32ULL) return 22;        /* EINVAL */
    return copyout(k_oah_key_hash, req[0], 32ULL);
}

int cave_amfi_syscall_5d(void *proc, int call, uint64_t arg) {
    (void)proc;
    (void)call;
    if (!arg) return 22; /* EINVAL */
    /* oahd-helper struct: { const void *cdhash; size_t cdhash_len; void *sig; size_t sig_len (0x51); } */
    uint64_t req[4];
    req[0] = 0; req[1] = 0; req[2] = 0; req[3] = 0;
    if (copyin(arg, req, sizeof(req)) != 0) return 14; /* EFAULT */
    if (!req[0] || req[1] == 0 || req[1] > 128ULL || !req[2] || req[3] < 0x51ULL) {
        return 22; /* EINVAL */
    }
    uint8_t sig[0x51];
    sig[0] = 0x01;
    for (unsigned i = 1; i < 0x51u; i++) {
        sig[i] = k_oah_key_hash[(i - 1u) & 31u];
    }
    return copyout(sig, req[2], 0x51ULL);
}

__attribute__((naked)) void cave_amfi_policy_syscall_tramp(void) {
    __asm__ volatile(
        "cmp  w1, #0x5c\n"
        "b.eq cave_amfi_syscall_5c\n"
        "cmp  w1, #0x5d\n"
        "b.eq cave_amfi_syscall_5d\n"
        "pacibsp\n"
        "b    amfi_policy_syscall_resume\n"
    );
}

/* ============================================================================
 * 9. One-shot 4 KiB fault diagnostic (first 8 faults only; zero overhead for 16K)
 * ============================================================================ */

int cave_rosetta_vm_fault_diag_c(void *map, uint64_t vaddr, uint32_t fault_type,
                                 uint32_t a3, int a4, uint64_t a5, uint64_t a6, void *a7) {
    int ret = vm_fault_internal_orig(map, vaddr, fault_type, a3, a4, a5, a6, a7, 0ULL);
    if (ret == 2 && (fault_type & 2u) && map && !g_has_hw_4k) {
        /* On 16 KiB-only silicon, a 4 KiB read-only/TPRO segment (e.g. dyld __TPRO_CONST)
         * can share a 16 KiB hardware page with writable __DATA_DIRTY; if a write fault
         * hits KERN_PROTECTION_FAILURE on a non-executable page whose max_prot still permits
         * write, restore RW on the shared 16 KiB page and retry once.
         * NEVER swallow write faults on executable/JIT pages (Rosetta write-protects x86_64
         * code pages to RX so self-modifying code/JIT traps to com.apple.rosetta.exceptionserver). */
        uint64_t pg = vaddr & ~0x3fffULL;
        if (!is_x86_ro_page(map, vaddr) && (query_page_prot(map, pg) & 4u) == 0u) {
            if (mach_vm_protect(map, pg, 0x4000ULL, 0, 3 /* VM_PROT_READ | VM_PROT_WRITE */) == 0) {
                ret = vm_fault_internal_orig(map, vaddr, fault_type, a3, a4, a5, a6, a7, 0ULL);
            }
        }
    }
    return ret;
}

__attribute__((naked)) void cave_rosetta_vm_fault_diag_tramp(void) {
    __asm__ volatile(
        "cbz  x0, 1f\n"
        "ldr  x16, [x0, #0x18]\n"
        "movz x17, #0x7fff, lsl #32\n"
        "movk x17, #0xffe0, lsl #16\n"
        "cmp  x16, x17\n"
        "b.eq cave_rosetta_vm_fault_diag_c\n"
        "1:\n"
        "b    vm_fault_internal_orig\n"
    );
}

/* ============================================================================
 * 10. _mach_vm_region / _mach_vm_region_recurse shared-16K __TEXT reporting
 *     On 16 KiB-only silicon, a <16 KiB x86_64 binary's __TEXT (4 KiB) shares
 *     a 16 KiB hardware page with __DATA_CONST/__DATA, so its kernel vm_map_entry
 *     must remain strictly RW (3) to satisfy XNU's prot_policy check1 W^X invariant.
 *     Report VM_PROT_EXECUTE in mach_vm_region / mach_vm_region_recurse replies for
 *     recorded shared-16K exec pages so Rosetta's translator JITs them cleanly.
 * ============================================================================ */

static void patch_x86_shared_exec_prot(void *map, uint64_t start, uint64_t size, void *info) {
    if (g_has_hw_4k || !is_x86_64_map(map) || !info || size == 0ULL) return;
    struct x86_exec_range_slot *tbl = __atomic_load_n(&g_x86_exec_pages, __ATOMIC_ACQUIRE);
    if (!tbl) return;
    uint64_t end = start + size;
    for (uint32_t i = 0; i < X86_EXEC_RANGE_SLOTS; i++) {
        if (__atomic_load_n(&tbl[i].map, __ATOMIC_ACQUIRE) == map) {
            if (tbl[i].start < end && tbl[i].end > start) {
                uint32_t *p = (uint32_t *)info;
                p[0] |= 4u; /* protection     |= VM_PROT_EXECUTE */
                p[1] |= 4u; /* max_protection |= VM_PROT_EXECUTE */
                return;
            }
        }
    }
}

int cave_rosetta_vm_map_region(void *map, uint64_t *address, uint64_t *size, int flavor,
                               void *info, uint32_t *count, void *object_name) {
    uint64_t req_addr = address ? *address : 0ULL;
    int ret = vm_map_region_orig(map, address, size, flavor, info, count, object_name);
    if (ret == 0 && (flavor == 9 /* VM_REGION_BASIC_INFO_64 */ || flavor == 10 /* VM_REGION_BASIC_INFO */) &&
        address && size) {
        patch_x86_shared_exec_prot(map, *address, *size, info);
        if (!g_has_hw_4k && is_x86_64_map(map) && info) {
            uint64_t q = (req_addr >= *address && req_addr < *address + *size) ? req_addr : *address;
            if (is_x86_ro_page(map, q)) {
                ((uint32_t *)info)[0] &= ~2u; /* strip VM_PROT_WRITE for 4 KiB software-RO subpage */
            }
        }
    }
    return ret;
}

int cave_rosetta_vm_map_region_recurse_64(void *map, uint64_t *address, uint64_t *size,
                                          uint32_t *depth, void *info, uint32_t *count) {
    uint64_t req_addr = address ? *address : 0ULL;
    int ret = vm_map_region_recurse_64_orig(map, address, size, depth, info, count);
    if (ret == 0 && address && size) {
        patch_x86_shared_exec_prot(map, *address, *size, info);
        if (!g_has_hw_4k && is_x86_64_map(map) && info) {
            uint64_t q = (req_addr >= *address && req_addr < *address + *size) ? req_addr : *address;
            if (is_x86_ro_page(map, q)) {
                ((uint32_t *)info)[0] &= ~2u;
            }
        }
    }
    return ret;
}

/* ============================================================================
 * 11. Mach MIG 3629 (thread_raise_exception) — exact macOS XNU parity
 *     Rosetta's com.apple.rosetta.exceptionserver calls MIG 3629 on the target
 *     thread port to re-raise unhandled x86_64 exceptions (SIGSEGV/SIGILL/
 *     SIGFPE/SIGBUS/SIGTRAP/Mach exc) via realhost.exc_actions (ux_handler).
 * ============================================================================ */

__attribute__((used, noinline))
int cave_thread_raise_exception_c(void *thread, uint32_t exception,
                                  uint32_t codeCnt, int64_t code0, int64_t code1) {
    if (!thread) return 4; /* KERN_INVALID_ARGUMENT */
    void *t_task = get_threadtask(thread);
    if (!t_task || t_task != current_task()) return 5; /* KERN_FAILURE */
    if (!proc_is_translated(current_proc())) return 5;
    if (exception == 10u /* EXC_CRASH */ || exception > 13u) return 4;
    int64_t codes[2] = { code0, code1 };
    int kr = exception_deliver(thread, (int)exception, codes, codeCnt,
                               k_realhost + 0x138, k_realhost);
    if (kr == 0) {
        kr = thread_resume(thread);
    }
    return kr;
}

/* MIG stub matching _Xthread_raise_exception (InHeadP=x0, InBody=x1, OutHeadP=x3, OutBody=x4). */
__attribute__((naked)) void cave_Xthread_raise_exception(void) {
    __asm__ volatile(
        "ldr    w8, [x0]\n"
        "tbnz   w8, #31, .Lmig_bad_args\n"
        "ldr    w8, [x0, #4]\n"
        "cmp    w8, #0x40\n"
        "b.ne   .Lmig_bad_args\n"
        "pacibsp\n"
        "stp    x22, x21, [sp, #-0x30]!\n"
        "stp    x20, x19, [sp, #0x10]\n"
        "stp    x29, x30, [sp, #0x20]\n"
        "add    x29, sp, #0x20\n"
        "ldr    x0, [x0, #8]\n"
        "mov    x20, x4\n"
        "mov    x21, x1\n"
        "bl     convert_port_to_thread\n"
        "mov    x19, x0\n"
        "ldp    w1, w2, [x21, #8]\n"
        "ldp    x3, x4, [x21, #0x10]\n"
        "bl     cave_thread_raise_exception_c\n"
        "str    w0, [x20, #8]\n"
        "mov    x0, x19\n"
        "cbz    x0, 1f\n"
        "bl     thread_deallocate\n"
    "1:\n"
        "adrp   x8, k_NDR_record\n"
        "ldr    x8, [x8, :lo12:k_NDR_record]\n"
        "str    x8, [x20]\n"
        "ldp    x29, x30, [sp, #0x20]\n"
        "ldp    x20, x19, [sp, #0x10]\n"
        "ldp    x22, x21, [sp], #0x30\n"
        "autibsp\n"
        "ret\n"
    ".Lmig_bad_args:\n"
        "mov    w8, #-0x130\n"          /* MIG_BAD_ARGUMENTS (-304) */
        "str    w8, [x3, #0x28]\n"
        "adrp   x8, k_NDR_record\n"
        "ldr    x8, [x8, :lo12:k_NDR_record]\n"
        "str    x8, [x3, #0x20]\n"
        "ret\n"
    );
}

/* ============================================================================
 * 12. Unified in-kernel macOS -> iPadOS IOSurface & IOGPU selector & userclient
 *     ABI bridge for BOTH arm64e and Rosetta 2 (x86_64) tasks — single source of
 *     truth with zero IOSurface/IOGPU dyld_shared_cache patching.
 * ============================================================================ */

/* Returns (1ULL<<32)|kr if short-circuited, else mapped selector in low 32 bits. */
__attribute__((used, noinline))
uint64_t cave_iosurface_map_sel_c(uint32_t sel) {
    if (sel < 0x2Bu) return sel;
    if (sel == 0x2Bu) return (1ULL << 32) | 0u;  /* macOS-only sel #43 -> KERN_SUCCESS */
    if (sel == 0x2Cu) return (1ULL << 32) | 1u;  /* macOS-only sel #44 -> skip */
    if (sel == 0x2Du) return 0x2Bu;
    if (sel == 0x2Eu) return (1ULL << 32) | 1u;  /* macOS-only sel #46 -> skip */
    if (sel == 0x2Fu) return 0x2Cu;
    if (sel >= 0x31u && sel <= 0x37u) return sel - 3u;
    if (sel == 0x39u) return 0x36u;
    if (sel == 0x3Du) return 0x3Au;
    return sel;
}

__attribute__((naked)) void cave_iosurface_ext_method(void) {
    __asm__ volatile(
        "pacibsp\n"
        "stp    x29, x30, [sp, #-0x50]!\n"
        "stp    x0, x1, [sp, #0x10]\n"
        "stp    x2, x3, [sp, #0x20]\n"
        "stp    x4, x5, [sp, #0x30]\n"
        "stp    x6, x7, [sp, #0x40]\n"
        "mov    w0, w1\n"
        "bl     cave_iosurface_map_sel_c\n"
        "tbnz   x0, #32, 1f\n"
        "mov    w8, w0\n"
        "ldp    x0, x1, [sp, #0x10]\n"
        "mov    w1, w8\n"
        "ldp    x2, x3, [sp, #0x20]\n"
        "ldp    x4, x5, [sp, #0x30]\n"
        "ldp    x6, x7, [sp, #0x40]\n"
        "ldp    x29, x30, [sp], #0x50\n"
        "autibsp\n"
        "adrp   x8, k_iosurface_table_page\n"
        "b      k_iosurface_ext_resume\n"
    "1:\n"
        "mov    w0, w0\n"
        "ldp    x29, x30, [sp], #0x50\n"
        "retab\n"
    );
}

__attribute__((used, noinline))
uint64_t cave_iogpu_map_sel_c(uint32_t sel, void *args) {
    if (sel == 3u) {
        /* macOS-only _IOGPUDeviceGetSurfaceInfo: zero 16-byte structureOutput & return 0 */
        if (args) {
            uint8_t *out = *(uint8_t **)((uint8_t *)args + 0x58);
            uint32_t osz = *(uint32_t *)((uint8_t *)args + 0x60);
            if (out && osz >= 16u) {
                for (uint32_t i = 0; i < 16u; i++) out[i] = 0;
            }
        }
        return (1ULL << 32) | 0u;
    }
    if (sel >= 0x04u && sel <= 0x09u) return sel - 1u;
    if (sel >= 0x0Eu && sel <= 0x11u) return sel - 2u;
    if ((sel >= 0x15u && sel <= 0x19u) || (sel >= 0x1Bu && sel <= 0x23u) ||
        (sel >= 0x25u && sel <= 0x3Bu)) {
        return sel - 4u;
    }
    return sel;
}

__attribute__((naked)) void cave_iogpu_ext_method(void) {
    __asm__ volatile(
        "pacibsp\n"
        "stp    x29, x30, [sp, #-0x50]!\n"
        "stp    x0, x1, [sp, #0x10]\n"
        "stp    x2, x3, [sp, #0x20]\n"
        "stp    x4, x5, [sp, #0x30]\n"
        "stp    x6, x7, [sp, #0x40]\n"
        "mov    w0, w1\n"
        "mov    x1, x2\n"
        "bl     cave_iogpu_map_sel_c\n"
        "tbnz   x0, #32, 1f\n"
        "mov    w9, w0\n"
        "ldp    x0, x1, [sp, #0x10]\n"
        "mov    w1, w9\n"
        "ldp    x2, x3, [sp, #0x20]\n"
        "ldp    x4, x5, [sp, #0x30]\n"
        "ldp    x6, x7, [sp, #0x40]\n"
        "ldp    x29, x30, [sp], #0x50\n"
        "autibsp\n"
        "mov    w8, #0x2c2\n"
        "b      k_iogpu_ext_resume\n"
    "1:\n"
        "mov    w0, w0\n"
        "ldp    x29, x30, [sp], #0x50\n"
        "retab\n"
    );
}

/* Accept macOS IOGPUDeviceCreateWithOptions userclient type=5 (bit 2 set) -> iPadOS type=1. */
__attribute__((naked)) void cave_iogpu_new_user_client_type(void) {
    __asm__ volatile(
        "and    w9, w9, #0xfffffffb\n"
        "cmp    w9, #1\n"
        "b      k_iogpu_nuc_resume\n"
    );
}
