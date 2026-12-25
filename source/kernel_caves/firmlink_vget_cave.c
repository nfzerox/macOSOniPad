/*
 * firmlink_vget_cave.c — Real macOS Volume Group unified inode/fsid namespace
 * for iPadOS XNU split-volume boot (`Macintosh HD` + `Data`).
 *
 * When VOL_CAP_FMT_VOL_GROUPS is advertised on `/` and `/System/Volumes/Data`,
 * CoreServices/CFURL/Spotlight (`mds`) build `file:///.file/id=<DATA_FSID>.<ino>`
 * and `/.vol/<DATA_FSID>/<ino>` paths across both volumes and resolve them via
 * `vget_with_fsid()` / `fsgetpath()` / `openbyid_np()` -> `apfs_vfsop_vget`:
 *   - `/` (System root, ino 2) reports `fileid = 2`, `parentid = 2`, Data's `fsid`.
 *   - `/System/Volumes/Data` (Data root, ino 2) reports `fileid = 0x0fffffff00000002`,
 *     `parentid = 0x0fffffff00000002` (preventing `(st_dev, st_ino)` collision with `/`).
 *   - Data volume children keep upper 32 bits == 0 (and top-level firmlink dirs like
 *     `/Users` keep `parentid = 2`, matching real macOS byte-for-byte).
 *   - System volume inodes (> 2) use macOS's exact 60-bit APFS System prefix
 *     `0x0fffffff00000000ULL` and report Data's `fsid`/`dev`.
 *   - `vget_with_fsid` routes Volume Group `ino == 2` into `VFS_VGET` (instead of
 *     short-circuiting to `VFS_ROOT(data_mp)`), while preserving caller's `mp` for
 *     `mount_iterdrop` refcounting; `apfs_vfsop_vget` then routes `ino == 2` to `/`,
 *     `ino == 0x0fffffff00000002` to `/System/Volumes/Data` (ino 2), other
 *     `0x0fffffff_xxxxxxxx` to `/` (stripping prefix), and all other inodes to Data.
 */

#include <stdint.h>

extern void *k_vnode_mount(void *vp);
extern void *k_fl_root_mp_ptr[2]; /* { g_fl_root_mp, g_fl_data_mp } in firmlink_cave .bss */

void fl_vnode_getattr_fixup_mp(void *mp, uint8_t *vap) {
    void *root_mp = k_fl_root_mp_ptr[0];
    void *data_mp = k_fl_root_mp_ptr[1];
    if (!root_mp || !data_mp)
        return;

    const uint64_t sys_prefix = 0x0fffffff00000000ULL;
    uint64_t supp = *(uint64_t *)(vap + 0x00);

    if (mp == data_mp) {
        /* VA_REALFSID (0x200000, set by fstatat(..., AT_REALDEV) e.g. Spotlight
         * md_stat_real -> si_oid64psid_path_to_oid_path): report real Data root
         * ino=2 (matching macOS) so scoped queries (-onlyin / Finder Recents)
         * terminate cleanly at the Data mount boundary instead of prepending
         * 0x0fffffff00000002 to the Data volume OID path. */
        if (*(uint32_t *)(vap + 0x10) & 0x200000u)
            return;
        /* Real macOS reports /System/Volumes/Data's own root inode as
         * 0x0fffffff00000002 (and its self-parentid as 0x0fffffff00000002) so
         * stat("/") and stat("/System/Volumes/Data") never collide on (dev, 2),
         * while children of Data (e.g. /Users) keep parentid == 2. */
        int is_data_root = 0;
        for (int i = 0; i < 3; i++) {
            if (i == 2 && !is_data_root)
                break;
            if (supp & (1ULL << (17 + i))) {
                uint64_t *p = (uint64_t *)(vap + 0xb0 + i * 8);
                if (*p == 2ULL) {
                    *p = sys_prefix | 2ULL;
                    if (i <= 1) is_data_root = 1;
                }
            }
        }
        return;
    }

    if (mp != root_mp)
        return;

    uint64_t act  = *(uint64_t *)(vap + 0x08);
    uint32_t vaf  = *(uint32_t *)(vap + 0x10);

    for (int i = 0; i < 3; i++) {
        if (supp & (1ULL << (17 + i))) {
            uint64_t *p = (uint64_t *)(vap + 0xb0 + i * 8);
            uint64_t id = *p;
            if (id > 2 && (id >> 32) == 0)
                *p = id | sys_prefix;
        }
    }
    if (!(vaf & 0x200000u)) { /* !VA_REALFSID */
        if ((supp | act) & (1ULL << 20)) { /* VNODE_ATTR_va_fsid */
            *(uint32_t *)(vap + 0xc8) = *(const uint32_t *)((const uint8_t *)data_mp + 0xc0);
            supp |= (1ULL << 20);
        }
        if ((supp | act) & (1ULL << 41)) { /* VNODE_ATTR_va_fsid64 */
            *(uint64_t *)(vap + 0x188) = *(const uint64_t *)((const uint8_t *)data_mp + 0xc0);
            supp |= (1ULL << 41);
        }
        *(uint64_t *)(vap + 0x00) = supp;
    }
}

void fl_vnode_getattr_fixup(void *vp, uint8_t *vap) {
    if (!vp)
        return;
    fl_vnode_getattr_fixup_mp(k_vnode_mount(vp), vap);
}

__asm__(
    ".text\n"
    ".align 2\n"

    /*
     * vget_with_fsid root-inode hook (replaces `cmp x21, #2` before `b.ne vfs_vget`):
     *   x0 = mp (with iterref), x8 = &dead_mountp (preserved), x21 = ino.
     *   For Volume Group mounts (root_mp / data_mp), send ino == 2 through VFS_VGET
     *   so tramp_apfs_vget maps (DATA_FSID, 2) -> System root `/`, while vget_with_fsid's
     *   VFS_VGET path preserves x22 = orig_mp for mount_iterdrop refcount safety.
     */
    ".globl tramp_vget_with_fsid_root\n"
    "tramp_vget_with_fsid_root:\n"
    "    cmp     x21, #2\n"
    "    b.ne    2f\n"
    "    adrp    x9, k_fl_root_mp_ptr\n"
    "    add     x9, x9, :lo12:k_fl_root_mp_ptr\n"
    "    ldp     x10, x11, [x9]\n"
    "    cbz     x10, 1f\n"
    "    cbz     x11, 1f\n"
    "    cmp     x0, x10\n"
    "    b.eq    2f\n"
    "    cmp     x0, x11\n"
    "    b.eq    2f\n"
    "1:\n"
    "    b       k_vget_with_fsid_root\n"
    "2:\n"
    "    b       k_vget_with_fsid_vget\n"

    ".globl tramp_apfs_vget\n"
    "tramp_apfs_vget:\n"
    "    adrp    x9, k_fl_root_mp_ptr\n"
    "    add     x9, x9, :lo12:k_fl_root_mp_ptr\n"
    "    ldp     x10, x11, [x9]\n"      /* x10 = g_fl_root_mp, x11 = g_fl_data_mp */
    "    cbz     x10, 9f\n"
    "    cbz     x11, 9f\n"
    "    cmp     x0, x10\n"
    "    b.eq    1f\n"
    "    cmp     x0, x11\n"
    "    b.ne    9f\n"
    "1:\n"
    "    cmp     x1, #2\n"
    "    b.ne    2f\n"
    "    mov     x0, x10\n"             /* ino == 2 -> System volume (/) */
    "    b       9f\n"
    "2:\n"
    "    lsr     x9, x1, #32\n"
    "    mov     w12, #0xffff\n"
    "    movk    w12, #0x0fff, lsl #16\n"
    "    cmp     x9, x12\n"
    "    b.ne    3f\n"
    "    and     x1, x1, #0xffffffff\n"
    "    cmp     x1, #2\n"
    "    csel    x0, x11, x10, eq\n"    /* 0x0fffffff_00000002 -> Data root; other 0x0fffffff_* -> System */
    "    b       9f\n"
    "3:\n"
    "    cmp     x0, x10\n"             /* caller passed root_mp (e.g. PID 1 DyldSharedCache FileIdTuple)? */
    "    b.ne    30f\n"
    "    sub     sp, sp, #0x30\n"
    "    stp     x29, x30, [sp, #0x20]\n"
    "    stp     x0, x1, [sp, #0x10]\n"
    "    stp     x2, x3, [sp]\n"
    "    mov     x0, x11\n"             /* try Data volume first */
    "    bl      k_apfs_vget_body\n"
    "    cmp     w0, #2\n"              /* ENOENT on Data -> fall back to System volume (root_mp) */
    "    b.ne    31f\n"
    "    ldp     x2, x3, [sp]\n"
    "    ldp     x0, x1, [sp, #0x10]\n"
    "    ldp     x29, x30, [sp, #0x20]\n"
    "    add     sp, sp, #0x30\n"
    "    b       k_apfs_vget_body\n"
    "31:\n"
    "    ldp     x29, x30, [sp, #0x20]\n"
    "    add     sp, sp, #0x30\n"
    "    ret\n"
    "30:\n"
    "    mov     x0, x11\n"             /* otherwise -> Data volume */
    "9:\n"
    "    b       k_apfs_vget_body\n"

    ".globl tramp_vnode_getattr\n"
    "tramp_vnode_getattr:\n"
    "    cbnz    w0, 9f\n"              /* error -> skip fixup */
    "    adrp    x9, k_fl_root_mp_ptr\n"
    "    add     x9, x9, :lo12:k_fl_root_mp_ptr\n"
    "    ldp     x10, x11, [x9]\n"
    "    cbz     x11, 9f\n"             /* single-vol / pre-Data mount -> fast path */
    "    sub     sp, sp, #0x10\n"
    "    stp     x29, x30, [sp]\n"
    "    mov     x0, x21\n"             /* vp */
    "    mov     x1, x19\n"             /* vap */
    "    bl      fl_vnode_getattr_fixup\n"
    "    ldp     x29, x30, [sp]\n"
    "    add     sp, sp, #0x10\n"
    "    mov     w0, #0\n"
    "9:\n"
    "    ldr     w8, [x19, #0x10]\n"    /* displaced insn from _vnode_getattr exit */
    "    b       k_vnode_getattr_ret\n"

    /*
     * apfs_readdir_cb hook (at `ldr x22, [x19, #0x40]`, right after x24 = d_ino):
     *   x20 = ctx ([x20] = apfs_fs_t *fs), x24 = d_ino.
     *   x8, x9 are live; x10, x11, x12 are dead scratch.
     */
    ".globl tramp_apfs_readdir_cb\n"
    "tramp_apfs_readdir_cb:\n"
    "    adrp    x10, k_fl_root_mp_ptr\n"
    "    add     x10, x10, :lo12:k_fl_root_mp_ptr\n"
    "    ldp     x11, x12, [x10]\n"
    "    cbz     x11, 9f\n"
    "    cbz     x12, 9f\n"
    "    ldr     x11, [x11, #0x8f8]\n"  /* g_fl_root_mp->mnt_data */
    "    ldr     x12, [x20]\n"          /* ctx->fs */
    "    cmp     x11, x12\n"
    "    b.ne    9f\n"
    "    sub     x10, x24, #3\n"
    "    mov     w11, #-3\n"            /* 0x00000000fffffffd */
    "    cmp     x10, x11\n"
    "    b.hs    9f\n"
    "    orr     x24, x24, #0x0fffffff00000000\n"
    "9:\n"
    "    ldr     x22, [x19, #0x40]\n"   /* displaced insn from apfs_readdir_cb */
    "    b       k_apfs_readdir_cb_ret\n"

    /*
     * apfs_vnop_readdir `.` and `..` hook (at `add x0, sp, #0xa8` before uiomove):
     *   [sp, #0xa0] = fs, [sp, #0xa8] = d_ino, w26 = 0x20 for 64-bit direntry.
     */
    ".globl tramp_apfs_readdir_dot\n"
    "tramp_apfs_readdir_dot:\n"
    "    cmp     w26, #0x20\n"
    "    b.ne    9f\n"
    "    adrp    x9, k_fl_root_mp_ptr\n"
    "    add     x9, x9, :lo12:k_fl_root_mp_ptr\n"
    "    ldp     x10, x11, [x9]\n"
    "    cbz     x10, 9f\n"
    "    cbz     x11, 9f\n"
    "    ldr     x10, [x10, #0x8f8]\n"  /* g_fl_root_mp->mnt_data */
    "    ldr     x11, [sp, #0xa0]\n"    /* fs */
    "    cmp     x10, x11\n"
    "    b.ne    9f\n"
    "    ldr     x10, [sp, #0xa8]\n"    /* d_ino */
    "    sub     x11, x10, #3\n"
    "    mov     w12, #-3\n"
    "    cmp     x11, x12\n"
    "    b.hs    9f\n"
    "    orr     x10, x10, #0x0fffffff00000000\n"
    "    str     x10, [sp, #0xa8]\n"
    "9:\n"
    "    add     x0, sp, #0xa8\n"       /* displaced insn */
    "    b       k_apfs_readdir_dot_ret\n"

    /*
     * _vfs_attr_pack hook (replaces `bl vfs_attr_sanitize(vap, mp, ctx)`):
     *   apfs_vnop_getattrlistbulk's fast path populates `struct vnode_attr`
     *   directly from APFS catalog records and calls `_vfs_attr_pack`, bypassing
     *   `_vnode_getattr`. Run fl_vnode_getattr_fixup_mp(mp, vap) before packing.
     */
    ".globl tramp_vfs_attr_pack_fixup\n"
    "tramp_vfs_attr_pack_fixup:\n"
    "    sub     sp, sp, #0x30\n"
    "    stp     x29, x30, [sp, #0x20]\n"
    "    stp     x0, x1, [sp, #0x10]\n"
    "    str     x2, [sp]\n"
    "    mov     x3, x0\n"
    "    mov     x0, x1\n"              /* arg0 = mp */
    "    mov     x1, x3\n"              /* arg1 = vap */
    "    bl      fl_vnode_getattr_fixup_mp\n"
    "    ldr     x2, [sp]\n"
    "    ldp     x0, x1, [sp, #0x10]\n"
    "    ldp     x29, x30, [sp, #0x20]\n"
    "    add     sp, sp, #0x30\n"
    "    b       k_vfs_attr_sanitize\n"
);
