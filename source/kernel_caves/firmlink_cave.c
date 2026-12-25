/*
 * firmlink_cave.c — Real macOS System/Data APFS firmlinks + MNT_EXT_ROOT_DATA_VOL
 * + MNTK_SWAP_MOUNT for iPadOS XNU.
 *
 * iPadOS compiles out CONFIG_FIRMLINKS (no vnode->v_fmlink) and does not
 * call _vfs_setmntsystemdata() / _vfs_setmntswap() from apfs.kext, even though
 * com.apple.kernel natively provides _vfs_setmntsystemdata(), _vfs_setmntswap(),
 * and _vfs_get_statfs64() MNT_EXT_ROOT_DATA_VOL (bit 27 -> f_flags_ext bit 0).
 *
 * When /System/Volumes/Data mounts via mount_apfs (split-volume mode):
 *   1. Marks Data with _vfs_setmntsystemdata(mp) -> `root data` in mount/statfs64.
 *   2. Marks /System/Volumes/VM with _vfs_setmntswap(mp).
 *   3. Looks up and vnode_ref-pins all 18 /usr/share/firmlinks (src_vp, dst_vp)
 *      pairs across `/` (Macintosh HD, ro) and `/System/Volumes/Data` (Data, rw).
 *   4. Redirects forward lookups (src_vp -> dst_vp), `..` lookups (dst_vp -> src_vp),
 *      and build_path_with_parent() climbs (dst_vp -> src_vp unless flags & 0x10
 *      BUILDPATH_NO_FIRMLINK).
 *
 * In single-volume mode (/System/Volumes/Data is never mounted as APFS),
 * g_fl_count remains 0 and all hooks are fast-path no-ops.
 */

#include <stdint.h>

#define MAX_FIRMLINKS 20
#define CN_ISDOTDOT   0x2000u

#ifndef FL_SYS_SLICE
#define FL_SYS_SLICE     0
#endif
#ifndef FL_DATA_SLICE
#define FL_DATA_SLICE    0
#endif
#ifndef FL_PREBOOT_SLICE
#define FL_PREBOOT_SLICE 0
#endif
#ifndef FL_VM_SLICE
#define FL_VM_SLICE      0
#endif

#define FL_STR2(x) #x
#define FL_STR(x)  FL_STR2(x)

struct fl_pair {
    void *src_vp;
    void *dst_vp;
};

struct vnop_lookup_args_min {
    void *a_desc;      /* +0x00 */
    void *a_dvp;       /* +0x08 */
    void **a_vpp;      /* +0x10 */
    void *a_cnp;       /* +0x18 */
    void *a_context;   /* +0x20 */
};

/* Kernel externals resolved by kcc.py */
extern int   k_vnode_lookup(const char *path, int flags, void **vpp, void *ctx);
extern int   k_vnode_ref(void *vp);
extern int   k_vnode_getwithref(void *vp);
extern int   k_vnode_put(void *vp);
extern int   k_vget_with_fsid(int32_t *fsid, uint64_t ino, void **vpp, void *ctx);
extern void *k_vnode_mountedhere(void *vp);
extern void *k_vnode_mount(void *vp);
extern void  k_vfs_setmntsystem(void *mp);
extern void  k_vfs_setmntsystemdata(void *mp);
extern void  k_vfs_setmntswap(void *mp);
extern int   k_strcmp(const char *a, const char *b);
extern int   k_printf(const char *fmt, ...);

/* Trampoline targets into original _apfs_vnop_lookup and _lookup (defined in asm below) */
extern int orig_apfs_vnop_lookup(struct vnop_lookup_args_min *ap);
extern int orig_lookup(uint8_t *ndp);

/* .bss globals (all zero-initialized; pinned in com.apple.kernel.__DATA cave) */
uint32_t       g_fl_count;
uint32_t       g_fl_pad;
void          *g_fl_root_mp;
void          *g_fl_data_mp;
struct fl_pair g_fl[MAX_FIRMLINKS];

/* Flat NUL-separated table of the 18 macOS /usr/share/firmlinks paths (zero ABS64 relocs). */
static const char k_firmlinks_blob[] =
    "Applications\0"
    "Library\0"
    "System/Library/Caches\0"
    "System/Library/Assets\0"
    "System/Library/PreinstalledAssets\0"
    "System/Library/AssetsV2\0"
    "System/Library/PreinstalledAssetsV2\0"
    "System/Library/CoreServices/CoreTypes.bundle/Contents/Library\0"
    "System/Library/Speech\0"
    "Users\0"
    "Volumes\0"
    "cores\0"
    "opt\0"
    "pkg\0"
    "private\0"
    "usr/local\0"
    "usr/libexec/cups\0"
    "usr/share/snmp\0"
    "\0";

static void fl_append(char *dst, uint32_t *pos, uint32_t cap, const char *src) {
    uint32_t p = *pos;
    while (*src && p + 1 < cap) {
        dst[p++] = *src++;
    }
    dst[p] = '\0';
    *pos = p;
}

static void fl_init_table(void *ctx) {
    if (__atomic_load_n(&g_fl_count, __ATOMIC_ACQUIRE) != 0)
        return;

    uint32_t n = 0;
    const char *rel = k_firmlinks_blob;
    while (*rel && n < MAX_FIRMLINKS) {
        char src_path[160];
        char dst_path[160];
        uint32_t sp = 0, dp = 0;

        fl_append(src_path, &sp, sizeof(src_path), "/");
        fl_append(src_path, &sp, sizeof(src_path), rel);

        fl_append(dst_path, &dp, sizeof(dst_path), "/System/Volumes/Data/");
        fl_append(dst_path, &dp, sizeof(dst_path), rel);

        void *src_vp = 0;
        void *dst_vp = 0;
        if (k_vnode_lookup(src_path, 0, &src_vp, ctx) == 0 && src_vp) {
            if (k_vnode_lookup(dst_path, 0, &dst_vp, ctx) == 0 && dst_vp) {
                if (src_vp != dst_vp) {
                    if (k_vnode_ref(src_vp) == 0) {
                        if (k_vnode_ref(dst_vp) == 0) {
                            g_fl[n].src_vp = src_vp;
                            g_fl[n].dst_vp = dst_vp;
                            n++;
                        }
                    }
                }
                k_vnode_put(dst_vp);
            }
            k_vnode_put(src_vp);
        }

        while (*rel) rel++;
        rel++;
    }

    __atomic_store_n(&g_fl_count, n, __ATOMIC_RELEASE);
    k_printf(n == 18 ? "[firmlink] Data root_data; 18 firmlinks\n" : "[firmlink] Data root_data; partial\n");
}

/*
 * In split-volume mode, launchd's mount-phase-2 invokes `mount -uw /` when root
 * is not a sealed snapshot; returning EPERM panics launchd (exit 77), while
 * allowing the upgrade makes `/` writable. Return 1 here to treat MNT_UPDATE
 * rw on `/` as a clean no-op so `/` stays genuinely read-only.
 */
int fl_should_noop_root_rw(void *covered_vp, uint32_t mnt_flags) {
    if (__atomic_load_n(&g_fl_count, __ATOMIC_ACQUIRE) == 0)
        return 0;
    /* MNT_UPDATE (0x10000) on `/` */
    if ((mnt_flags & 0x10000u) == 0)
        return 0;
    if (!covered_vp)
        return 0;
    void *mp = k_vnode_mount(covered_vp);
    if (!mp)
        return 0;
    const char *mnton = (const char *)mp + 0xe4;
    if (mnton[0] != '/' || mnton[1] != '\0')
        return 0;
    /* Allow explicit maintenance `mount -u -w -o nobrowse /` (MNT_DONTBROWSE = 0x100000),
     * clearing MNTK_SYSTEM (0x40 at +0x74) while rw and restoring it on `mount -u -r /`. */
    if (mnt_flags & 0x1u) {
        *(volatile uint32_t *)((char *)mp + 0x74) |= 0x40u;
        return 0;
    }
#if defined(FL_RW_SYSTEM) && FL_RW_SYSTEM
    *(volatile uint32_t *)((char *)mp + 0x74) &= ~0x40u;
    return 0;
#else
    if (mnt_flags & 0x100000u) {
        *(volatile uint32_t *)((char *)mp + 0x74) &= ~0x40u;
        return 0;
    }
    return 1;
#endif
}

/* Called right after _mount_common returns 0 inside ___mac_mount. */
void fl_on_mount_done(const char *fstype, void *covered_vp, void *ctx) {
    if (!fstype || !covered_vp)
        return;
    if (k_strcmp(fstype, "apfs") != 0)
        return;

    void *mp = k_vnode_mountedhere(covered_vp);
    if (!mp)
        return;

    /* mount->mnt_vfsstat.f_mntonname sits at +0xe4 in struct mount. */
    const char *mnton = (const char *)mp + 0xe4;
    if (k_strcmp(mnton, "/System/Volumes/VM") == 0) {
        k_vfs_setmntswap(mp);
        k_printf("[firmlink] marked /System/Volumes/VM as swap mount\n");
    } else if (k_strcmp(mnton, "/System/Volumes/Data") == 0) {
        void *root_vp = 0;
        if (k_vnode_lookup("/", 0, &root_vp, ctx) == 0 && root_vp) {
            void *root_mp = k_vnode_mount(root_vp);
            if (root_mp) {
                g_fl_root_mp = root_mp;
                k_vfs_setmntsystem(root_mp);
            }
            k_vnode_put(root_vp);
        }
        g_fl_data_mp = mp;
        k_vfs_setmntsystemdata(mp);
        fl_init_table(ctx);
    }
}

/* C wrapper for _apfs_vnop_lookup handling forward & dotdot firmlink hops. */
int fl_apfs_vnop_lookup_c(struct vnop_lookup_args_min *ap) {
    uint32_t n = __atomic_load_n(&g_fl_count, __ATOMIC_ACQUIRE);
    if (n == 0)
        return orig_apfs_vnop_lookup(ap);

    /* Check ISDOTDOT (cn_flags at componentname+0x4) on firmlink target vnode. */
    uint32_t cn_flags = *(const uint32_t *)((const uint8_t *)ap->a_cnp + 4);
    if (cn_flags & CN_ISDOTDOT) {
        void *orig_dvp = ap->a_dvp;
        for (uint32_t i = 0; i < n; i++) {
            if (g_fl[i].dst_vp == orig_dvp) {
                void *src_vp = g_fl[i].src_vp;
                if (k_vnode_getwithref(src_vp) == 0) {
                    ap->a_dvp = src_vp;
                    int ret = orig_apfs_vnop_lookup(ap);
                    ap->a_dvp = orig_dvp;
                    k_vnode_put(src_vp);
                    return ret;
                }
                break;
            }
        }
    }

    int ret = orig_apfs_vnop_lookup(ap);
    if (ret == 0 && ap->a_vpp && *ap->a_vpp) {
        void *vp = *ap->a_vpp;
        for (uint32_t i = 0; i < n; i++) {
            if (g_fl[i].src_vp == vp) {
                void *dst_vp = g_fl[i].dst_vp;
                if (k_vnode_getwithref(dst_vp) == 0) {
                    k_vnode_put(vp);
                    *ap->a_vpp = dst_vp;
                }
                break;
            }
        }
    }
    return ret;
}

/*
 * Assembly trampolines (strictly PC-relative, register-safe):
 *
 *   1. orig_apfs_vnop_lookup: executes displaced 2 insns of _apfs_vnop_lookup
 *      (`pacibsp; sub sp, sp, #0x130`) and jumps to _apfs_vnop_lookup+0xc.
 *   2. tramp_mount_common_hook: replaces `bl _mount_common` in ___mac_mount,
 *      forwards all 8 reg args + 9th stack arg (`ctx`), then calls fl_on_mount_done.
 *   3. tramp_cache_dotdot: replaces `ldr w9, [x19, #0x54]` in _cache_lookup_path;
 *      preserves w8 (cn_flags!), uses x9..x12 only; bails to slow path if x19 is dst_vp.
 *   4. tramp_cache_hit: replaces `ldrb w8, [x28, #0x56]` in _cache_lookup_path;
 *      uses x8..x11 only; bails to slow path if x28 is src_vp.
 *   5. tramp_buildpath_start: replaces `mov x28, x25` in _build_path_with_parent;
 *      swaps dst_vp -> src_vp unless w19 bit 4 (BUILDPATH_NO_FIRMLINK) is set.
 *   6. tramp_buildpath_step: replaces `mov x28, x16` in _build_path_with_parent;
 *      swaps dst_vp -> src_vp unless w19 bit 4 (BUILDPATH_NO_FIRMLINK) is set.
 */
__asm__(
    ".text\n"
    ".align 2\n"

    ".globl orig_apfs_vnop_lookup\n"
    "orig_apfs_vnop_lookup:\n"
    "    pacibsp\n"
    "    sub     sp, sp, #0x130\n"
    "    b       k_apfs_vnop_lookup_body\n"

    ".globl tramp_mount_common_hook\n"
    "tramp_mount_common_hook:\n"
    "    pacibsp\n"
    "    ldr     x9, [sp]\n"           /* 9th arg (ctx) from caller's stack */
    "    sub     sp, sp, #0x60\n"
    "    stp     x29, x30, [sp, #0x50]\n"
    "    stp     x0, x1, [sp, #0x40]\n"
    "    stp     x2, x3, [sp, #0x30]\n"
    "    stp     x4, x5, [sp, #0x20]\n"
    "    stp     x6, x7, [sp, #0x10]\n"
    "    str     x9, [sp, #0x08]\n"     /* save ctx */
    "    mov     x0, x2\n"              /* covered_vp */
    "    mov     w1, w5\n"              /* mount_flags */
    "    bl      fl_should_noop_root_rw\n"
    "    cbz     w0, 0f\n"
    "    mov     w0, #0\n"              /* keep / read-only; let mount-phase-2 succeed */
    "    b       1f\n"
    "0:\n"
    "    ldp     x0, x1, [sp, #0x40]\n"
    "    ldp     x2, x3, [sp, #0x30]\n"
    "    ldp     x4, x5, [sp, #0x20]\n"
    "    ldp     x6, x7, [sp, #0x10]\n"
    "    ldr     x9, [sp, #0x08]\n"
    "    str     x9, [sp]\n"            /* pass 9th arg (ctx) to _mount_common */
    "    bl      k_mount_common\n"
    "    cbnz    w0, 1f\n"
    "    ldr     x0, [sp, #0x40]\n"     /* fstype */
    "    ldr     x1, [sp, #0x30]\n"     /* covered_vp */
    "    ldr     x2, [sp, #0x08]\n"     /* ctx */
    "    bl      fl_on_mount_done\n"
    "    mov     w0, #0\n"
    "1:\n"
    "    ldp     x29, x30, [sp, #0x50]\n"
    "    add     sp, sp, #0x60\n"
    "    retab\n"

    ".globl tramp_cache_dotdot\n"
    "tramp_cache_dotdot:\n"
    "    adrp    x9, g_fl_count\n"
    "    ldr     w9, [x9, :lo12:g_fl_count]\n"
    "    cbz     w9, 2f\n"
    "    adrp    x10, g_fl\n"
    "    add     x10, x10, :lo12:g_fl\n"
    "1:\n"
    "    ldr     x11, [x10, #8]\n"      /* g_fl[i].dst_vp */
    "    cmp     x11, x19\n"
    "    b.ne    3f\n"
    "    b       k_cache_lookup_slow\n"
    "3:\n"
    "    add     x10, x10, #16\n"
    "    subs    w9, w9, #1\n"
    "    b.ne    1b\n"
    "2:\n"
    "    ldr     w9, [x19, #0x54]\n"
    "    b       k_cache_dotdot_ret\n"

    ".globl tramp_cache_hit\n"
    "tramp_cache_hit:\n"
    "    adrp    x8, g_fl_count\n"
    "    ldr     w8, [x8, :lo12:g_fl_count]\n"
    "    cbz     w8, 2f\n"
    "    adrp    x9, g_fl\n"
    "    add     x9, x9, :lo12:g_fl\n"
    "1:\n"
    "    ldr     x10, [x9]\n"           /* g_fl[i].src_vp */
    "    cmp     x10, x28\n"
    "    b.ne    3f\n"
    "    b       k_cache_lookup_slow\n"
    "3:\n"
    "    add     x9, x9, #16\n"
    "    subs    w8, w8, #1\n"
    "    b.ne    1b\n"
    "2:\n"
    "    ldrb    w8, [x28, #0x56]\n"
    "    b       k_cache_hit_ret\n"

    ".globl tramp_buildpath_start\n"
    "tramp_buildpath_start:\n"
    "    mov     x28, x25\n"
    "    tbnz    w19, #4, 2f\n"         /* BUILDPATH_NO_FIRMLINK (0x10) */
    "    adrp    x8, g_fl_count\n"
    "    ldr     w8, [x8, :lo12:g_fl_count]\n"
    "    cbz     w8, 2f\n"
    "    adrp    x9, g_fl\n"
    "    add     x9, x9, :lo12:g_fl\n"
    "1:\n"
    "    ldr     x10, [x9, #8]\n"       /* g_fl[i].dst_vp */
    "    cmp     x10, x28\n"
    "    b.eq    3f\n"
    "    add     x9, x9, #16\n"
    "    subs    w8, w8, #1\n"
    "    b.ne    1b\n"
    "    b       2f\n"
    "3:\n"
    "    ldr     x28, [x9]\n"           /* swap -> g_fl[i].src_vp */
    "2:\n"
    "    b       k_buildpath_start_ret\n"

    ".globl tramp_buildpath_step\n"
    "tramp_buildpath_step:\n"
    "    mov     x28, x16\n"
    "    cbz     x28, 2f\n"
    "    tbnz    w19, #4, 2f\n"         /* BUILDPATH_NO_FIRMLINK (0x10) */
    "    adrp    x8, g_fl_count\n"
    "    ldr     w8, [x8, :lo12:g_fl_count]\n"
    "    cbz     w8, 2f\n"
    "    adrp    x9, g_fl\n"
    "    add     x9, x9, :lo12:g_fl\n"
    "1:\n"
    "    ldr     x10, [x9, #8]\n"       /* g_fl[i].dst_vp */
    "    cmp     x10, x28\n"
    "    b.eq    3f\n"
    "    add     x9, x9, #16\n"
    "    subs    w8, w8, #1\n"
    "    b.ne    1b\n"
    "    b       2f\n"
    "3:\n"
    "    ldr     x28, [x9]\n"           /* swap -> g_fl[i].src_vp */
    "2:\n"
    "    b       k_buildpath_step_ret\n"

    ".globl tramp_apfs_vol_role\n"
    "tramp_apfs_vol_role:\n"
    "    ldrh    w9, [x8, #0x3c4]\n"
    "    cbnz    w9, 9f\n"
    "    ldr     w10, [x19, #0xd8]\n"
    "    add     w10, w10, #1\n"
    "    ldrb    w11, [x8, #0x2c0]\n"
    "    cmp     w10, #" FL_STR(FL_SYS_SLICE) "\n"
    "    b.ne    1f\n"
    "    cmp     w11, #77\n"            /* 'M' (Macintosh HD) */
    "    b.ne    1f\n"
    "    mov     w8, #1\n"              /* APFS_VOL_ROLE_SYSTEM */
    "    b       k_apfs_vol_role_ret\n"
    "1:\n"
    "    cmp     w10, #" FL_STR(FL_DATA_SLICE) "\n"
    "    b.ne    2f\n"
    "    cmp     w11, #68\n"            /* 'D' (Data) */
    "    b.ne    2f\n"
    "    mov     w8, #0x40\n"           /* APFS_VOL_ROLE_DATA */
    "    b       k_apfs_vol_role_ret\n"
    "2:\n"
    "    cmp     w10, #" FL_STR(FL_PREBOOT_SLICE) "\n"
    "    b.ne    3f\n"
    "    cmp     w11, #80\n"            /* 'P' (Preboot) */
    "    b.ne    3f\n"
    "    mov     w8, #0x10\n"           /* APFS_VOL_ROLE_PREBOOT */
    "    b       k_apfs_vol_role_ret\n"
    "3:\n"
    "    cmp     w10, #" FL_STR(FL_VM_SLICE) "\n"
    "    b.ne    9f\n"
    "    cmp     w11, #86\n"            /* 'V' (VM) */
    "    b.ne    9f\n"
    "    mov     w8, #8\n"              /* APFS_VOL_ROLE_VM */
    "    b       k_apfs_vol_role_ret\n"
    "9:\n"
    "    mov     w8, w9\n"
    "    b       k_apfs_vol_role_ret\n"

    ".globl tramp_apfs_vol_group\n"
    "tramp_apfs_vol_group:\n"
    "    ldrh    w9, [x8, #0x3c4]\n"
    "    cbnz    w9, 9f\n"
    "    ldr     w10, [x19, #0xd8]\n"
    "    add     w10, w10, #1\n"
    "    ldrb    w11, [x8, #0x2c0]\n"
    "    cmp     w10, #" FL_STR(FL_SYS_SLICE) "\n"
    "    b.ne    1f\n"
    "    cmp     w11, #77\n"            /* 'M' */
    "    b.eq    8f\n"
    "1:\n"
    "    cmp     w10, #" FL_STR(FL_DATA_SLICE) "\n"
    "    b.ne    9f\n"
    "    cmp     w11, #68\n"            /* 'D' */
    "    b.ne    9f\n"
    "8:\n"
    "    adr     x0, g_fl_volgroup_uuid\n"
    "    b       k_apfs_vol_group_ret\n"
    "9:\n"
    "    add     x0, x8, #0x3f0\n"
    "    b       k_apfs_vol_group_ret\n"

    ".balign 4\n"
    "g_fl_volgroup_uuid:\n"
    "    .byte 0x4d, 0x61, 0x63, 0x4f, 0x53, 0x69, 0x40, 0x50\n"
    "    .byte 0x80, 0x61, 0x64, 0x56, 0x6f, 0x6c, 0x47, 0x31\n"

    ".globl tramp_apfs_vol_caps\n"
    "tramp_apfs_vol_caps:\n"
    "    adrp    x9, g_fl_root_mp\n"
    "    add     x9, x9, :lo12:g_fl_root_mp\n"
    "    ldp     x10, x11, [x9]\n"
    "    cmp     x22, x10\n"
    "    b.eq    1f\n"
    "    cmp     x22, x11\n"
    "    b.ne    2f\n"
    "1:\n"
    "    mov     w8, #0x1000000\n"      /* VOL_CAP_FMT_VOL_GROUPS */
    "    b       k_apfs_vol_caps_done\n"
    "2:\n"
    "    add     x0, x23, #0x3f0\n"
    "    b       k_apfs_vol_caps_orig\n"
);
