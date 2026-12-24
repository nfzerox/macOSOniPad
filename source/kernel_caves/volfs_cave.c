/*
 * volfs_cave.c — macOS CONFIG_VOLFS (`/.vol/<dev>/<ino>[/<subpath>]`) and
 * APFS Spotlight bulk access check (`APFSIOC_BULK_ACCESS`, 0x80284a0d) for iPadOS XNU.
 *
 * iPadOS XNU compiles out:
 *   1. CONFIG_VOLFS in `_lookup()`, causing Spotlight `mds` (`_oidParentForOid`
 *      -> `getattrlist("/.vol/<dev>/<oid>")`) to fail with ENOENT.
 *   2. `_handle_bulkaccess` (`0x80284a0d`) in `_apfs_vnop_ioctl()`, returning
 *      ENOTSUP (45). SpotlightIndex's `si_init_oid64_psid` probes `0x80284a0d`
 *      and leaves the PSID volume FD at -1 when it fails, which causes every
 *      `si_oid64psid_check_sandbox` and `_si_oid64psid_fast_oid_to_path(2)`
 *      call to fail `fstatfs(-1)` with EBADF (9) — denying all `mdls`/`mdfind`
 *      results and leaving Finder's "Recents" smart folder empty.
 *
 * Kept in its own __TEXT_EXEC cave in AppleConvergedIPCBBControl page 2
 * (+0x2800..+0x3000) so `firmlink_cave.c` stays within its 0x900 gap.
 */

#include <stdint.h>

#ifndef LOOKUP_STACK_IMM
#define LOOKUP_STACK_IMM 0xb0
#endif

#ifndef APFS_IOCTL_STACK_IMM
#define APFS_IOCTL_STACK_IMM 0x50
#endif

#define VOLFS_STR2(x) #x
#define VOLFS_STR(x)  VOLFS_STR2(x)

extern int k_vnode_ref(void *vp);
extern int k_vnode_rele(void *vp);
extern int k_vnode_get(void *vp);
extern int k_vnode_put(void *vp);
extern void *k_vnode_getparent(void *vp);
extern void *k_vnode_mount(void *vp);
extern int k_vnode_authorize(void *vp, void *dvp, uint32_t action, void *ctx);
extern int k_vnode_getattr(void *vp, void *vap, void *ctx);
extern int k_apfs_vfsop_vget(void *mp, uint64_t ino, void **vpp, void *ctx);
extern int k_vget_with_fsid(int32_t *fsid, uint64_t ino, void **vpp, void *ctx);
extern void *k_kalloc_data(uint64_t size, int flags);
extern void k_kfree_data(void *ptr, uint64_t size);
extern int k_copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int k_copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern int orig_lookup(void *ndp);
extern int orig_apfs_ioctl(void *ap);

static uint32_t volfs_strlen1(const char *p) {
    uint32_t n = 1;
    while (*p++) n++;
    return n;
}

int fl_volfs_lookup_c(uint8_t *ndp) {
    const char *pnbuf = *(const char *const *)(ndp + 0x170);
    const char *np    = *(const char *const *)(ndp + 0x180);
    if (!pnbuf || !np)
        return orig_lookup(ndp);
    if (pnbuf[0] != '/' || pnbuf[1] != '.' || pnbuf[2] != 'v' ||
        pnbuf[3] != 'o' || pnbuf[4] != 'l' || pnbuf[5] != '/' ||
        np != pnbuf + 1)
        return orig_lookup(ndp);

    const char *s = pnbuf + 6;
    uint64_t dev = 0;
    int ndig = 0;
    while (*s >= '0' && *s <= '9') {
        dev = dev * 10 + (uint64_t)(*s - '0');
        s++;
        ndig++;
    }
    if (ndig == 0 || *s != '/')
        return orig_lookup(ndp);
    s++;

    uint64_t ino = 0;
    ndig = 0;
    while (*s >= '0' && *s <= '9') {
        ino = ino * 10 + (uint64_t)(*s - '0');
        s++;
        ndig++;
    }
    if (ndig == 0 || (*s != '\0' && *s != '/'))
        return orig_lookup(ndp);
    int had_slash = (*s == '/');
    while (*s == '/') s++;

    int32_t fsid[2];
    fsid[0] = (int32_t)(uint32_t)dev;
    fsid[1] = 0;
    void *ctx = *(void *const *)(ndp + 0x160);
    void *vp = 0;
    int err = k_vget_with_fsid(fsid, ino, &vp, ctx);
    if (err != 0 || !vp)
        return err ? err : 2; /* ENOENT */

    uint8_t vtype = *(const uint8_t *)((const uint8_t *)vp + 0x71); /* VDIR=2, VLNK=5 */
    uint32_t cn_flags = *(uint32_t *)(ndp + 0x15c);

    /* Symlink that must be followed: subpath, trailing slash, or FOLLOW (0x40).
     * _namei requires ni_dvp != NULL with a live iocount whenever ISSYMLINK (0x10000)
     * is set (vnode_put on absolute target; ni_startdir on relative target). */
    if (vtype == 5u && (*s != '\0' || had_slash || (cn_flags & 0x40u))) {
        void *dvp = k_vnode_getparent(vp);
        if (dvp) {
            const char *rem = (*s != '\0' || had_slash) ? (s - 1) : s;
            uint32_t is_last = (*s == '\0') ? 0x8000u : 0u;
            *(void **)(ndp + 0x18) = 0;                       /* ni_startdir */
            *(void **)(ndp + 0x30) = vp;                      /* ni_vp */
            *(void **)(ndp + 0x38) = dvp;                     /* ni_dvp */
            *(const char **)(ndp + 0x40) = rem;               /* ni_next */
            *(uint32_t *)(ndp + 0x148) = volfs_strlen1(rem);  /* ni_pathlen */
            *(const char **)(ndp + 0x180) = rem;              /* cn_nameptr */
            *(uint32_t *)(ndp + 0x188) = 0;                   /* cn_namelen */
            *(uint32_t *)(ndp + 0x190) = 0;                   /* cn_consume */
            cn_flags = (cn_flags & ~0x1a000u) | 0x10000u | is_last; /* +ISSYMLINK */
            *(uint32_t *)(ndp + 0x15c) = cn_flags;
            return 0;
        }
        if (*s != '\0' || had_slash) {
            k_vnode_put(vp);
            return 20; /* ENOTDIR */
        }
    }

    if (*s == '\0') {
        if (had_slash && vtype != 2u) {
            k_vnode_put(vp);
            return 20; /* ENOTDIR */
        }
        uint32_t want_parent = cn_flags & 0x18u; /* LOCKPARENT | WANTPARENT */
        void *dvp = 0;
        if (want_parent) {
            dvp = k_vnode_getparent(vp);
            if (!dvp) {
                if (k_vnode_get(vp) != 0) {
                    k_vnode_put(vp);
                    return 2;
                }
                dvp = vp;
            }
        }
        *(void **)(ndp + 0x18) = 0;         /* ni_startdir = NULL */
        *(void **)(ndp + 0x30) = vp;        /* ni_vp = vp (with iocount) */
        *(void **)(ndp + 0x38) = dvp;       /* ni_dvp */
        *(const char **)(ndp + 0x40) = s;   /* ni_next */
        *(uint32_t *)(ndp + 0x148) = 1;     /* ni_pathlen (NUL only) */
        *(const char **)(ndp + 0x180) = s;  /* cn_nameptr */
        *(uint32_t *)(ndp + 0x188) = 0;     /* cn_namelen */
        *(uint32_t *)(ndp + 0x190) = 0;     /* cn_consume */
        cn_flags = (cn_flags & ~0x12000u) | 0x8000u; /* -ISSYMLINK -ISDOTDOT +ISLASTCN */
        *(uint32_t *)(ndp + 0x15c) = cn_flags;
        return 0;
    }

    if (vtype != 2u) {
        k_vnode_put(vp);
        return 20; /* ENOTDIR */
    }
    if (k_vnode_ref(vp) != 0) {
        k_vnode_put(vp);
        return 2;
    }
    void *saved_startdir = *(void **)(ndp + 0x18);
    *(uint32_t *)(ndp + 0x148) = volfs_strlen1(s); /* ni_pathlen = remaining subpath + NUL */
    *(void **)(ndp + 0x18) = vp;        /* ni_startdir = vp (with usecount) */
    *(const char **)(ndp + 0x180) = s;  /* cn_nameptr = remaining subpath */
    int lret = orig_lookup(ndp);
    if (*(void **)(ndp + 0x18) == vp) {
        *(void **)(ndp + 0x18) = saved_startdir;
    }
    k_vnode_rele(vp);
    k_vnode_put(vp);
    return lret;
}

/*
 * macOS APFSIOC_BULK_ACCESS (0x80284a0d = _IOW('J', 13, 0x28)):
 * SpotlightIndex's `si_init_oid64_psid` probes this ioctl on APFS mounts and
 * uses it in `si_apfs_check_perms` to verify per-OID read/search access for
 * query & `mdls` clients. Stock iPadOS apfs.kext compiles out `_handle_bulkaccess`
 * and returns ENOTSUP (45), leaving the PSID volume FD at -1 and breaking all
 * Spotlight queries, `mdls`, and Finder "Recents".
 */
struct apfs_bulk_access_req {
    uint32_t count;        /* +0x00: 0..1024 */
    uint32_t dirmap_size;  /* +0x04: 0 or 0x10000 */
    uint64_t oids_ptr;     /* +0x08: user ptr to uint64_t[count] */
    uint64_t results_ptr;  /* +0x10: user ptr to uint8_t[count] */
    uint64_t dirmap_ptr;   /* +0x18: optional user ptr */
    uint64_t flags;        /* +0x20: low 3 bits = mode (0 -> 4=R_OK), bit 31 = extended */
};

int fl_apfs_ioctl_c(uint8_t *ap) {
    uint64_t cmd = *(const uint64_t *)(ap + 0x10);
    /* Short-circuit macOS APFSIOC_GET_FIRMLINK (_IOWR('J', 60, 1032)) before
     * iPadOS apfs_vnop_ioctl logs print_unknown_ioctl synchronously to UART
     * (~8 ms/file at 115200 baud during PackageKit rootless_apply_internal). */
    if (cmd == 0xc4084a3cULL)
        return 25; /* ENOTTY */
    if (cmd != 0x80284a0dULL)
        return orig_apfs_ioctl(ap);

    void *vp_vol = *(void *const *)(ap + 0x08);
    const struct apfs_bulk_access_req *req =
        *(const struct apfs_bulk_access_req *const *)(ap + 0x18);
    void *ctx = *(void *const *)(ap + 0x28);
    if (!vp_vol || !req)
        return 22; /* EINVAL */

    uint32_t count = req->count;
    if (count == 0u)
        return 0;
    if (count > 1024u || !req->oids_ptr || !req->results_ptr)
        return 22;
    if (req->dirmap_size != 0u && req->dirmap_ptr != 0ULL && (req->flags & 0x80000000ULL))
        return 22;

    uint32_t mode = (uint32_t)(req->flags & 7ULL);
    if (mode == 0u) mode = 4u;
    if ((req->flags & 0x80000000ULL) && mode != 4u)
        return 22;

    void *mp = k_vnode_mount(vp_vol);
    if (!mp)
        return 22;

    uint32_t action = 0u;
    if (mode & 4u) action |= 0x2u; /* KAUTH_VNODE_READ_DATA / LIST_DIRECTORY (1<<1) */
    if (mode & 2u) action |= 0x4u; /* KAUTH_VNODE_WRITE_DATA / ADD_FILE (1<<2) */
    if (mode & 1u) action |= 0x8u; /* KAUTH_VNODE_EXECUTE / SEARCH (1<<3) */

    /*
     * Optional 64 KiB Bloom-filter directory OID bitmap (dirmap_ptr / dirmap_size).
     * SpotlightIndex (`_SIPersistentIDStoreSupportsDirMap`) uses this bitmap in
     * `mds_stores` to filter `-onlyin` / `kMDQueryScopeMyFiles` (Finder Recents)
     * directory scope OIDs (`bit = dir_ino & 7`, `byte = (dir_ino >> 3) % dirmap_size`).
     * Leaving dirmap all-zero causes every subdirectory `-onlyin` query to return 0.
     */
    uint8_t *dirmap = 0;
    uint32_t dirmap_size = req->dirmap_size;
    if (dirmap_size != 0u && req->dirmap_ptr != 0ULL) {
        if (dirmap_size > 0x40000u)
            return 22; /* EINVAL */
        dirmap = (uint8_t *)k_kalloc_data((uint64_t)dirmap_size, 4 /* Z_WAITOK_ZERO */);
        if (!dirmap)
            return 12; /* ENOMEM */
    }

    uint64_t oids[32];
    uint8_t out[32];
    uint64_t va_buf[64]; /* 512 B >= sizeof(struct vnode_attr) (456 B) */
    int ret = 0;
    uint32_t off = 0u;
    while (off < count) {
        uint32_t n = count - off;
        if (n > 32u) n = 32u;
        if (k_copyin(req->oids_ptr + (uint64_t)off * 8u, oids, (uint64_t)n * 8u) != 0) {
            ret = 14; /* EFAULT */
            break;
        }

        for (uint32_t i = 0u; i < n; i++) {
            uint64_t ino = oids[i];
            if (ino == 0ULL) {
                out[i] = 2u; /* ENOENT */
                continue;
            }
            void *vp = 0;
            int err = k_apfs_vfsop_vget(mp, ino, &vp, ctx);
            if (err != 0 || !vp) {
                out[i] = (err == 13 || err == 3) ? (uint8_t)err : 2u;
                continue;
            }
            int aerr = k_vnode_authorize(vp, 0, action, ctx);
            if (aerr == 0) {
                if (dirmap) {
                    uint8_t vtype = *(const uint8_t *)((const uint8_t *)vp + 0x71);
                    if (vtype == 2u && ino != 2ULL) {
                        uint64_t bidx = (ino >> 3) % (uint64_t)dirmap_size;
                        dirmap[bidx] |= (uint8_t)(1u << (ino & 7u));
                    }
                }
                void *cur = vp;
                uint64_t cur_ino = ino;
                for (int hops = 0; hops < 32; hops++) {
                    if (cur_ino == 2ULL || cur_ino == 1ULL)
                        break;
                    /* Query on-disk APFS parent OID via VNODE_ATTR_va_parentid (1ULL<<19,
                     * offset 0xc0 = va_buf[24]) so cold vget() vnodes with v_parent==NULL
                     * still walk every ancestor directory up to root (oid==2) and populate
                     * Spotlight's dirmap bitmap identically to macOS _blkAccCheckSingleFile. */
                    uint64_t pino = 0ULL;
                    va_buf[0] = 0ULL;
                    va_buf[1] = 0x80000ULL;
                    va_buf[24] = 0ULL;
                    if (k_vnode_getattr(cur, va_buf, ctx) == 0 && (va_buf[0] & 0x80000ULL)) {
                        pino = va_buf[24];
                    }
                    void *par = 0;
                    if (pino != 0ULL && pino != 1ULL && pino != cur_ino) {
                        if (k_apfs_vfsop_vget(mp, pino, &par, ctx) != 0)
                            par = 0;
                    }
                    if (!par) {
                        par = k_vnode_getparent(cur);
                        if (par && par != cur && pino == 0ULL) {
                            va_buf[0] = 0ULL;
                            va_buf[1] = 0x20000ULL; /* VNODE_ATTR_va_fileid @ 0xb0 */
                            va_buf[22] = 0ULL;
                            if (k_vnode_getattr(par, va_buf, ctx) == 0 && (va_buf[0] & 0x20000ULL))
                                pino = va_buf[22];
                        }
                    }
                    if (!par || par == cur) {
                        if (par) k_vnode_put(par);
                        break;
                    }
                    int perr = k_vnode_authorize(par, 0, 0x8u, ctx); /* KAUTH_VNODE_SEARCH (1<<3) */
                    if (dirmap && perr == 0 && pino != 0ULL && pino != 1ULL && pino != 2ULL) {
                        uint64_t bidx = (pino >> 3) % (uint64_t)dirmap_size;
                        dirmap[bidx] |= (uint8_t)(1u << (pino & 7u));
                    }
                    k_vnode_put(cur);
                    cur = par;
                    cur_ino = pino;
                    if (perr != 0) {
                        aerr = perr;
                        break;
                    }
                }
                k_vnode_put(cur);
            } else {
                k_vnode_put(vp);
            }
            out[i] = (aerr == 0) ? 0u : 13u; /* EACCES */
        }

        if (k_copyout(out, req->results_ptr + (uint64_t)off, n) != 0) {
            ret = 14; /* EFAULT */
            break;
        }
        off += n;
    }

    if (dirmap) {
        if (ret == 0 && k_copyout(dirmap, req->dirmap_ptr, (uint64_t)dirmap_size) != 0)
            ret = 14; /* EFAULT */
        k_kfree_data(dirmap, (uint64_t)dirmap_size);
    }
    return ret;
}

__asm__(
    ".text\n"
    ".align 2\n"
    ".globl orig_lookup\n"
    "orig_lookup:\n"
    "    pacibsp\n"
    "    sub     sp, sp, #" VOLFS_STR(LOOKUP_STACK_IMM) "\n"
    "    b       k_lookup_body\n"
    ".globl orig_apfs_ioctl\n"
    "orig_apfs_ioctl:\n"
    "    pacibsp\n"
    "    sub     sp, sp, #" VOLFS_STR(APFS_IOCTL_STACK_IMM) "\n"
    "    b       k_apfs_ioctl_body\n"
);
