/*
 * nullfs_nvram_cave.c — Real macOS nullfs (App Translocation) & read-only
 * active boot-args reflection in IODTNVRAM.
 *
 * 1. nullfs (macOS App Translocation):
 *    iPadOS compiles bsd/miscfs/nullfs/ under BINDFS=1 (NULLFS=0), registering
 *    only "bindfs". We register "nullfs" (VT_NULLFS=22) via _vfstable_add at
 *    the end of _vfsinit (reusing the compiled-in PAC-signed nullfs_vfsops
 *    with an idempotency guard on _nullfs_init), accept macOS's
 *    `com.apple.private.nullfs_allow` entitlement alongside root/bindfs-allow
 *    in nullfs_mount & nullfs_unmount, and transparently skip macOS's 8-byte
 *    `struct null_mount_conf` prefix when present in user_data.
 *
 * 2. IODTNVRAM boot-args reflection:
 *    Reflects PE_boot_args() read-only in IODTNVRAM::copyPropertyWithGUIDAndName
 *    and IODTNVRAM::dictionaryWithProperties so `nvram boot-args` and
 *    `nvram -p` show the live boot arguments without touching _nvramDict or NOR.
 */

#include <stdint.h>
#include <stddef.h>

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyinstr(uint64_t uaddr, void *kaddr, size_t len, size_t *done);
extern void *vfstable_add(void *nvfsp);
extern int io_current_task_has_entitlement(const char *ent);
extern char *pe_boot_args(void);
extern void *os_string_with_cstring(const char *cstr);
extern int os_dict_set_object_cstr(void *dict, const char *key, const void *obj);
extern void os_object_release(const void *obj);
extern int vnode_ref_ext(void *vp, int fmode, int flags);
extern void vnode_rele_ext(void *vp, int fmode, int flags);
extern void *vnode_parent(void *vp);
extern const char *vnode_getname(void *vp);
extern void vnode_putname(const char *name);
extern int null_getnewvnode(void *mp, void *lowervp, void *dvp, void **vpp, void *cnp, int root);

extern char nullfs_vfsops_sym[];
extern void nullfs_init_resume(void);
extern void null_lookup_done(void);
extern void null_lookup_resume(void);
extern void nvram_copy_prop_resume(void);
extern void dart_fault_resume(void);

/* .bss globals */
static uint32_t g_nullfs_inited;
static void *g_nullfs_vfshandle;

struct vfstable_k {
    void     *vfc_vfsops;     /* +0x00 */
    char      vfc_name[16];   /* +0x08 */
    int32_t   vfc_typenum;    /* +0x18 */
    int32_t   vfc_refcount;   /* +0x1c */
    int32_t   vfc_flags;      /* +0x20 */
    int32_t   vfc_mountroot;  /* +0x24 (padding/ptr) */
    void     *vfc_mountroot_p;/* +0x28 */
    void     *vfc_next;       /* +0x30 */
    int32_t   vfc_reserved1;  /* +0x38 */
    int32_t   vfc_reserved2;  /* +0x3c */
    uint64_t  vfc_vfsflags;   /* +0x40 */
    void     *vfc_descptr;    /* +0x48 */
    int32_t   vfc_descsize;   /* +0x50 */
    int32_t   _pad1;          /* +0x54 */
    void     *vfc_sysctl;     /* +0x58 */
};

/* Called right after _vfsinit finishes (all locks & built-in VFS entries ready). */
void cave_register_nullfs(void) {
    struct vfstable_k vft;
    uint8_t *p = (uint8_t *)&vft;
    for (uint32_t i = 0; i < sizeof(vft); i++) p[i] = 0;

    vft.vfc_vfsops   = (void *)nullfs_vfsops_sym;
    vft.vfc_name[0]  = 'n';
    vft.vfc_name[1]  = 'u';
    vft.vfc_name[2]  = 'l';
    vft.vfc_name[3]  = 'l';
    vft.vfc_name[4]  = 'f';
    vft.vfc_name[5]  = 's';
    vft.vfc_name[6]  = '\0';
    vft.vfc_typenum  = 22;        /* VT_NULLFS */
    vft.vfc_flags    = 0x100001;  /* matches compiled-in bindfs struct vfstable */
    vft.vfc_vfsflags = 0x100ULL;  /* VFC_VFSLOCALARGS */

    g_nullfs_vfshandle = vfstable_add(&vft);
}

/* Hooked at _vfsinit's final `retab` (sp already restored, x30 is pacibsp-signed). */
__attribute__((naked)) void cave_vfsinit_register_nullfs_tramp(void) {
    __asm__ volatile(
        "autibsp\n"
        "stp  x29, x30, [sp, #-16]!\n"
        "mov  x29, sp\n"
        "bl   cave_register_nullfs\n"
        "ldp  x29, x30, [sp], #16\n"
        "ret\n"
    );
}

/* Make _nullfs_init idempotent so _vfstable_add("nullfs") reuses the hash table
 * already created when _vfsinit initialized "bindfs". */
int cave_nullfs_init_should_skip(void) {
    if (__atomic_exchange_n(&g_nullfs_inited, 1u, __ATOMIC_ACQ_REL) != 0u) {
        return 1;
    }
    return 0;
}

__attribute__((naked)) void cave_nullfs_init_guard_tramp(void) {
    __asm__ volatile(
        "pacibsp\n"
        "stp  x29, x30, [sp, #-32]!\n"
        "str  x0, [sp, #16]\n"
        "mov  x29, sp\n"
        "bl   cave_nullfs_init_should_skip\n"
        "cbnz w0, 1f\n"
        "ldr  x0, [sp, #16]\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    nullfs_init_resume\n"
        "1:\n"
        "mov  w0, #0\n"
        "ldp  x29, x30, [sp], #32\n"
        "retab\n"
    );
}

/* Entitlement check for nullfs_mount & nullfs_unmount:
 * Returns 0 if permitted (matches macOS check convention at hook site), 1 if denied. */
int cave_nullfs_check_access(uint32_t uid) {
    if (uid == 0u) return 0;
    if (io_current_task_has_entitlement("com.apple.private.nullfs_allow")) return 0;
    if (io_current_task_has_entitlement("com.apple.private.bindfs-allow")) return 0;
    return 1;
}

/* Trampoline hooked at nullfs_mount's entitlement gate (x20 = kauth_cred_t). */
__attribute__((naked)) void cave_nullfs_mount_auth_tramp(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-16]!\n"
        "mov  x29, sp\n"
        "ldr  w0, [x20, #0x18]\n"
        "bl   cave_nullfs_check_access\n"
        "ldp  x29, x30, [sp], #16\n"
        "ret\n"
    );
}

/* Trampoline hooked at nullfs_unmount's entitlement gate (x21 = vfs_context_t). */
__attribute__((naked)) void cave_nullfs_unmount_auth_tramp(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-16]!\n"
        "mov  x29, sp\n"
        "ldr  x8, [x21, #8]\n"
        "ldr  w0, [x8, #0x18]\n"
        "bl   cave_nullfs_check_access\n"
        "ldp  x29, x30, [sp], #16\n"
        "ret\n"
    );
}

/* Hooked at `bl _copyinstr` inside nullfs_mount.
 * macOS nullfs prepends `struct null_mount_conf { uint64_t flags; }` (8 bytes)
 * before the source path string, whereas bindfs passes `char path[]` directly.
 * If user_data does not start with '/', advance past the 8-byte null_mount_conf. */
int cave_nullfs_copyinstr(uint64_t uaddr, void *kaddr, size_t maxlen, size_t *done) {
    char first = 0;
    if (uaddr && copyin(uaddr, &first, 1u) == 0 && first != '/') {
        uaddr += 8u;
    }
    return copyinstr(uaddr, kaddr, maxlen, done);
}

/* macOS nullfs AppTranslocation mounts source `<dir>/<App>.app` at
 * `.../AppTranslocation/<UUID>` and exposes a 2-level synthetic `/d/<App>.app`
 * hierarchy so `F_GETPATH` / `vn_getpath` resolves to
 * `.../AppTranslocation/<UUID>/d/<App>.app/...`.
 * Returns: -1 = not handled (proceed with normal null_lookup), >=0 = VFS errno. */
int cave_nullfs_lookup_synthetic(void *ap, void *mp, void *dvp, void *cnp) {
    if (!ap || !mp || !dvp || !cnp) return -1;
    const char *fstype = (const char *)((const uint8_t *)mp + 0xd4u);
    if (fstype[0] != 'n' || fstype[1] != 'u') return -1;

    const char *name = *(const char *const *)((const uint8_t *)cnp + 0x28u);
    uint32_t nlen = *(const uint32_t *)((const uint8_t *)cnp + 0x30u);
    if (!name || nlen == 0u) return -1;

    uint32_t dv_flag = *(const uint32_t *)((const uint8_t *)dvp + 0x54u);
    int matched = 0;
    if (dv_flag & 1u /* VROOT */) {
        if (nlen == 1u && name[0] == 'd') matched = 1;
    } else {
        void *pvp = vnode_parent(dvp);
        if (pvp && ((*(const uint32_t *)((const uint8_t *)pvp + 0x54u)) & 1u /* VROOT */)) {
            const char *dname = vnode_getname(dvp);
            int is_d = (dname && dname[0] == 'd' && dname[1] == '\0');
            if (dname) vnode_putname(dname);
            if (is_d) {
                const char *from = (const char *)((const uint8_t *)mp + 0x4e4u);
                uint32_t flen = 0u;
                while (flen < 1024u && from[flen] != '\0') flen++;
                while (flen > 1u && from[flen - 1u] == '/') flen--;
                uint32_t start = flen;
                while (start > 0u && from[start - 1u] != '/') start--;
                uint32_t blen = flen - start;
                if (blen == nlen) {
                    matched = 1;
                    for (uint32_t i = 0u; i < blen; i++) {
                        if (from[start + i] != name[i]) { matched = 0; break; }
                    }
                }
            }
        }
    }
    if (!matched) return -1;

    void *ndata = *(void **)((uint8_t *)dvp + 0xe0u);
    if (!ndata) return -1;
    void *lowervp = *(void **)((uint8_t *)ndata + 0x10u);
    if (!lowervp) return -1;

    int err = vnode_ref_ext(lowervp, 0, 0);
    if (err != 0) return err;
    void *newvp = (void *)0;
    err = null_getnewvnode(mp, lowervp, dvp, &newvp, cnp, 0);
    if (err != 0) {
        vnode_rele_ext(lowervp, 0, 0);
        return err;
    }
    void **a_vpp = *(void ***)((uint8_t *)ap + 0x10u);
    *a_vpp = newvp;
    return 0;
}

/* Hooked at `mov x22, x16` inside null_lookup (x19 = ap, x16 = mp, x20 = dvp, x21 = cnp). */
__attribute__((naked)) void cave_nullfs_lookup_tramp(void) {
    __asm__ volatile(
        "mov  x22, x16\n"
        "stp  x29, x30, [sp, #-16]!\n"
        "mov  x29, sp\n"
        "mov  x0, x19\n"
        "mov  x1, x22\n"
        "mov  x2, x20\n"
        "mov  x3, x21\n"
        "bl   cave_nullfs_lookup_synthetic\n"
        "ldp  x29, x30, [sp], #16\n"
        "cmn  w0, #1\n"
        "b.eq 1f\n"
        "b    null_lookup_done\n"
        "1:\n"
        "b    null_lookup_resume\n"
    );
}

/* ============================================================================
 * Read-only active boot-args reflection in IODTNVRAM
 * ============================================================================ */

static int str_eq_boot_args(const char *s) {
    if (!s) return 0;
    return s[0] == 'b' && s[1] == 'o' && s[2] == 'o' && s[3] == 't' &&
           s[4] == '-' && s[5] == 'a' && s[6] == 'r' && s[7] == 'g' &&
           s[8] == 's' && s[9] == '\0';
}

/* Called right before IODTNVRAM::dictionaryWithProperties returns its fresh
 * copy OSDictionary* (never mutates _nvramDict or NOR). */
void *cave_nvram_dict_inject_boot_args(void *dict) {
    if (!dict) return dict;
    const char *ba = pe_boot_args();
    if (!ba || !ba[0]) return dict;
    void *s = os_string_with_cstring(ba);
    if (s) {
        os_dict_set_object_cstr(dict, "boot-args", s);
        os_object_release(s);
    }
    return dict;
}

__attribute__((naked)) void cave_nvram_dict_tramp(void) {
    __asm__ volatile(
        "autibsp\n"
        "stp  x29, x30, [sp, #-16]!\n"
        "mov  x29, sp\n"
        "bl   cave_nvram_dict_inject_boot_args\n"
        "ldp  x29, x30, [sp], #16\n"
        "ret\n"
    );
}

/* Check if copyPropertyWithGUIDAndName(this, guid, name) is querying "boot-args".
 * Returns a fresh retained OSString* for PE_boot_args(), or NULL to fall through. */
void *cave_nvram_try_boot_args(const char *name) {
    if (!str_eq_boot_args(name)) return (void *)0;
    const char *ba = pe_boot_args();
    if (!ba || !ba[0]) return (void *)0;
    return os_string_with_cstring(ba);
}

/* Hooked at IODTNVRAM::copyPropertyWithGUIDAndName entry (`pacibsp`). */
__attribute__((naked)) void cave_nvram_copy_prop_tramp(void) {
    __asm__ volatile(
        "pacibsp\n"
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x29, sp\n"
        "mov  x0, x2\n"
        "bl   cave_nvram_try_boot_args\n"
        "cbnz x0, 1f\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "b    nvram_copy_prop_resume\n"
        "1:\n"
        "ldp  x29, x30, [sp], #48\n"
        "retab\n"
    );
}

/* ============================================================================
 * Soft-fault recovery for transient display-pipe DART faults (`dart-disp*`)
 *
 * Pairs with patch_iomfb_fatal_irq_log_only: when macOS WindowServer tears down
 * an IOSurface 1 scanline ahead of display VSYNC, both IOMFB (axi_rd_err) and
 * dart-disp0 (SID 0 PTE invalid read) fire. Letting AppleT8020DART take its
 * built-in PPL clear-and-log recovery path for `dart-disp*` prevents pink-screen
 * panics while preserving hard panic-on-fault for storage/NVMe and all other DARTs.
 *
 * Hooked at `ldr w8, [sp, #0x84]` inside AppleT8020DART::_handleFatalException:
 *   x20 = AppleT8020DART* (`[x20, #0xc30]` = DART name C string)
 *   w8  = output should_panic (0 = clear & kprintf, 1 = panic)
 * Clobbers only x8, x9, w10 (dead across hook).
 * ============================================================================ */
__attribute__((naked)) void cave_dart_disp_soft_fault(void) {
    __asm__ volatile(
        "ldr  w8, [sp, #0x84]\n"
        "cbz  w8, 1f\n"
        "ldr  x9, [x20, #0xc30]\n"
        "cbz  x9, 1f\n"
        "ldrb w10, [x9, #0]\n"
        "cmp  w10, #'d'\n"
        "b.ne 1f\n"
        "ldrb w10, [x9, #5]\n"
        "cmp  w10, #'d'\n"
        "b.ne 1f\n"
        "ldrb w10, [x9, #6]\n"
        "cmp  w10, #'i'\n"
        "b.ne 1f\n"
        "ldrb w10, [x9, #7]\n"
        "cmp  w10, #'s'\n"
        "b.ne 1f\n"
        "ldrb w10, [x9, #8]\n"
        "cmp  w10, #'p'\n"
        "b.ne 1f\n"
        "mov  w8, #0\n"
        "1:\n"
        "b    dart_fault_resume\n"
    );
}
