/*
 * xnu_parity_cave.c — macOS XNU parity helpers for iPadOS
 *
 * Lives in its own __TEXT_EXEC zero-padding cave alongside macos_compat_cave.c
 * (which is near the 12 KB ceiling of the largest single com.apple.kernel gap).
 *
 * Compiled with -mgeneral-regs-only -Oz.
 */

#include <stdint.h>

#define EPERM  1
#define EINVAL 22
#define EAGAIN 35
#define ENOSYS 78

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern int uio_addiov(void *uio, uint64_t baseaddr, uint64_t length);
extern int dofileread(void *proc, int fd, void *uio, int flags, int64_t *retval);
extern int dofilewrite(void *proc, int fd, void *uio, int flags, int unused, int64_t *retval);
extern uint32_t k_avd_create_decoder(void *target, void *in_ipad, void *out_ipad);

/*
 * #483 csrctl(uint32_t op, void *useraddr, size_t usersize)
 *   op 0: CSR_SYSCALL_CHECK              -> return 0 iff (cfg & mask) == mask, else EPERM
 *   op 1: CSR_SYSCALL_GET_ACTIVE_CONFIG  -> copyout 0xfef (SIP disabled, bit 0x10 cleared)
 *   op 2: CSR_SYSCALL_CHECK_POLICY       -> return 0 (allowed)
 *
 * Bit 0x10 stays cleared so MobileAsset uses standard public asset catalogs
 * (Dictionary, Fonts, Siri, UAF, etc.).
 */
int cave_csrctl(void *p, void *uap, int32_t *retval) {
    (void)p;
    const uint32_t cfg = 0x00000fefu;
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t op = (uint32_t)args[0];
    uint64_t u_ptr = args[1];
    uint64_t u_sz  = args[2];

    if (op == 0) {
        if (!u_ptr || u_sz != 4) return EINVAL;
        uint32_t mask = 0;
        int err = copyin(u_ptr, &mask, sizeof(mask));
        if (err) return err;
        if ((cfg & mask) != mask) return EPERM;
    } else if (op == 1 || (op == 2 && u_ptr)) {
        if (!u_ptr || u_sz != 4) return EINVAL;
        int err = copyout(&cfg, u_ptr, sizeof(cfg));
        if (err) return err;
    } else if (op != 2) {
        return ENOSYS;
    }
    retval[0] = 0;
    return 0;
}

/*
 * Read persistent audit_token.val[6] (asid) directly from task->task_token_ptr
 * (+0x318, PAC-DA signed with diversifier 0xb91f; asid at +0x14, pid at +0x18).
 * Used as the eviction-free fallback when g_audit_slots[128] overflows under
 * normal macOS process counts (700+ concurrent processes).
 */
uint32_t cave_proc_read_task_asid(void *p, uint32_t cur_pid) {
    uint32_t asid = 0;
    uint32_t tok_pid = 0;
    __asm__ volatile(
        "add   x8, %2, #0x768\n"
        "ldrb  w9, [%2, #0x448]\n"
        "tst   w9, #2\n"
        "csel  x8, xzr, x8, eq\n"
        "cbz   x8, 1f\n"
        "ldr   x16, [x8, #0x318]\n"
        "cbz   x16, 1f\n"
        "add   x17, x8, #0x318\n"
        "movk  x17, #0xb91f, lsl #48\n"
        "autda x16, x17\n"
        "mov   x17, x16\n"
        "xpacd x17\n"
        "cmp   x16, x17\n"
        "b.ne  1f\n"
        "ldr   %w0, [x16, #0x14]\n"
        "ldr   %w1, [x16, #0x18]\n"
        "1:\n"
        : "+r"(asid), "+r"(tok_pid)
        : "r"(p)
        : "x8", "x9", "x16", "x17", "cc"
    );
    if (cur_pid != 0u && tok_pid == cur_pid) return asid;
    return 0;
}

/*
 * Dual-ABI dispatcher for AppleAVDUserClient::createDecoder (selector 0).
 *
 * Hooked at `_createDecoder + 4` (right after `bti c`) with `sMethods[0]` sizes
 * widened to `kIOUCVariableStructureSize` (`0xffffffff`):
 *   - Native iPadOS `AVD.videodecoder` (`456 B` in / `192 B` out): zero-copy
 *     passthrough straight into `k_avd_create_decoder`.
 *   - Stock macOS `AppleVideoDecoder` (`464 B` in / `200 B` out): translates
 *     macOS +8 B input (+0x130..+0x137) and +8 B output (+0xb4..+0xbb).
 */
struct avd_ext_args {
    uint8_t        _pad0[0x30];
    const uint8_t *structureInput;      /* +0x30 */
    uint32_t       structureInputSize;  /* +0x38 */
    uint32_t       _pad1;
    uint8_t        _pad2[0x18];
    uint8_t       *structureOutput;     /* +0x58 */
    uint32_t       structureOutputSize; /* +0x60 */
};

uint32_t cave_avd_create_decoder(void *target, void *reference, const struct avd_ext_args *args) {
    (void)reference;
    if (!args || !args->structureInput || !args->structureOutput)
        return 0xe00002c2u; /* kIOReturnBadArgument */
    if (args->structureInputSize == 456u && args->structureOutputSize == 192u) {
        return k_avd_create_decoder(target, (void *)args->structureInput, args->structureOutput);
    }
    if (args->structureInputSize == 464u && args->structureOutputSize == 200u) {
        const uint8_t *in_mac = args->structureInput;
        uint8_t *out_mac = args->structureOutput;
        uint8_t in_ipad[456];
        uint8_t out_ipad[192];
        for (uint32_t i = 0; i < 0x130u; i++) in_ipad[i] = in_mac[i];
        for (uint32_t i = 0; i < 456u - 0x130u; i++) in_ipad[0x130u + i] = in_mac[0x138u + i];
        for (uint32_t i = 0; i < 192u; i++) out_ipad[i] = 0;
        uint32_t rc = k_avd_create_decoder(target, in_ipad, out_ipad);
        for (uint32_t i = 0; i < 0xb4u; i++) out_mac[i] = out_ipad[i];
        for (uint32_t i = 0; i < 8u; i++) out_mac[0xb4u + i] = 0;
        for (uint32_t i = 0; i < 192u - 0xb4u; i++) out_mac[0xbcu + i] = out_ipad[0xb4u + i];
        return rc;
    }
    return 0xe00002c2u;
}

/* ============================================================================
 * In-kernel sendfile (#337) via XNU uio_addiov + dofileread + dofilewrite
 *
 * Signature: int sendfile(int fd, int s, off_t offset, off_t *len,
 *                         struct sf_hdtr *hdtr, int flags)
 * Uses UIO_SYSSPACE (2) with a 2 KiB kernel stack bounce buffer so it works
 * transparently for every binary without userspace interposition.
 * ============================================================================ */

struct sf_hdtr_k {
    uint64_t headers;
    int32_t  hdr_cnt;
    int32_t  _pad0;
    uint64_t trailers;
    int32_t  trl_cnt;
    int32_t  _pad1;
};

struct user_iovec_k {
    uint64_t iov_base;
    uint64_t iov_len;
};

static inline void *sign_da_disc(void *ptr, uint64_t addr, uint16_t disc) {
    uint64_t ctx = (addr & 0x0000ffffffffffffULL) | ((uint64_t)disc << 48);
    void *res = ptr;
    __asm__ volatile("pacda %0, %1" : "+r"(res) : "r"(ctx));
    return res;
}

static void init_stack_uio(uint8_t uio[0x48], int64_t offset, int segflg, int rw) {
    for (int i = 0; i < 0x48; i++) uio[i] = 0;
    void *iovp = (void *)(uio + 0x38);
    *(void **)(uio + 0x00) = sign_da_disc(iovp, (uint64_t)(uio + 0x00), 0xb20du);
    *(void **)(uio + 0x08) = sign_da_disc(iovp, (uint64_t)(uio + 0x08), 0x4c74u);
    *(uint32_t *)(uio + 0x10) = 1; /* uio_iovcnt */
    *(int64_t  *)(uio + 0x18) = offset;
    *(uint32_t *)(uio + 0x20) = (uint32_t)segflg; /* 2=UIO_SYSSPACE, 8=UIO_USERSPACE64 */
    *(uint32_t *)(uio + 0x24) = (uint32_t)rw;     /* 0=UIO_READ, 1=UIO_WRITE */
    *(uint32_t *)(uio + 0x30) = 1; /* uio_max_iovs */
}

static int send_user_iovecs(void *p, int sock, uint64_t u_iovs, int cnt, int64_t *sent_total) {
    if (!u_iovs || cnt <= 0) return 0;
    if (cnt > 64) return EINVAL;
    for (int i = 0; i < cnt; i++) {
        struct user_iovec_k iov;
        int err = copyin(u_iovs + (uint64_t)i * sizeof(iov), &iov, sizeof(iov));
        if (err) return err;
        uint64_t off = 0;
        while (off < iov.iov_len) {
            uint8_t uio[0x48];
            init_stack_uio(uio, -1, 8 /* UIO_USERSPACE64 */, 1 /* UIO_WRITE */);
            if (uio_addiov(uio, iov.iov_base + off, iov.iov_len - off) != 0) return EINVAL;
            int64_t wrote = 0;
            err = dofilewrite(p, sock, uio, 0, 0, &wrote);
            if (err) return err;
            if (wrote <= 0) return EAGAIN;
            off += (uint64_t)wrote;
            *sent_total += wrote;
        }
    }
    return 0;
}

/* #337 sendfile(int fd, int s, off_t offset, off_t *len, struct sf_hdtr *hdtr, int flags) */
int cave_sendfile(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int fd = (int)(int64_t)args[0];
    int sock = (int)(int64_t)args[1];
    int64_t cur_off = (int64_t)args[2];
    uint64_t u_lenp = args[3];
    uint64_t u_hdtr = args[4];
    int32_t flags = (int32_t)args[5];

    if (cur_off < 0 || !u_lenp || flags != 0) return EINVAL;

    int64_t req_len = 0;
    int err = copyin(u_lenp, &req_len, sizeof(req_len));
    if (err) return err;
    if (req_len < 0) return EINVAL;

    struct sf_hdtr_k hdtr;
    int has_hdtr = 0;
    if (u_hdtr) {
        err = copyin(u_hdtr, &hdtr, sizeof(hdtr));
        if (err) return err;
        has_hdtr = 1;
    }

    int64_t sent_total = 0;
    if (has_hdtr && hdtr.headers && hdtr.hdr_cnt > 0) {
        err = send_user_iovecs(p, sock, hdtr.headers, hdtr.hdr_cnt, &sent_total);
        if (err) goto out;
    }

    /* Match Darwin XNU sendfile(2): when req_len > 0 and headers were sent,
     * req_len bounds headers + file bytes combined (never trailers). */
    int64_t want = 0;
    if (req_len == 0) {
        want = 0x7fffffffffffffffLL;
    } else if (req_len > sent_total) {
        want = req_len - sent_total;
    }
    int64_t file_sent = 0;
    uint8_t kbuf[2048];
    while (file_sent < want) {
        uint64_t chunk = sizeof(kbuf);
        if ((int64_t)chunk > (want - file_sent)) {
            chunk = (uint64_t)(want - file_sent);
        }
        uint8_t ruio[0x48];
        init_stack_uio(ruio, cur_off, 2 /* UIO_SYSSPACE */, 0 /* UIO_READ */);
        if (uio_addiov(ruio, (uint64_t)(uintptr_t)kbuf, chunk) != 0) { err = EINVAL; goto out; }
        int64_t nread = 0;
        err = dofileread(p, fd, ruio, 1 /* FOF_OFFSET */, &nread);
        if (err) goto out;
        if (nread <= 0) break;

        int64_t off_w = 0;
        while (off_w < nread) {
            uint8_t wuio[0x48];
            init_stack_uio(wuio, -1, 2 /* UIO_SYSSPACE */, 1 /* UIO_WRITE */);
            if (uio_addiov(wuio, (uint64_t)(uintptr_t)(kbuf + off_w), (uint64_t)(nread - off_w)) != 0) {
                err = EINVAL; goto out;
            }
            int64_t nw = 0;
            err = dofilewrite(p, sock, wuio, 0, 0, &nw);
            if (err) goto out;
            if (nw <= 0) { err = EAGAIN; goto out; }
            off_w += nw;
            file_sent += nw;
            sent_total += nw;
        }
        cur_off += nread;
    }

    if (has_hdtr && hdtr.trailers && hdtr.trl_cnt > 0) {
        err = send_user_iovecs(p, sock, hdtr.trailers, hdtr.trl_cnt, &sent_total);
        if (err) goto out;
    }

out:
    {
        int cerr = copyout(&sent_total, u_lenp, sizeof(sent_total));
        if (!err && cerr) err = cerr;
    }
    retval[0] = 0;
    return err;
}

/*
 * macOS task_policy_set() parity: iPadOS rejects macOS desktop policy flavors
 * TASK_SUPPRESSION_POLICY (3), TASK_BASE_QOS_POLICY (4), TASK_OVERRIDE_QOS_POLICY (5),
 * and TASK_BASE_LATENCY_QOS_POLICY (7) with KERN_INVALID_ARGUMENT (4), causing
 * Chrome/Electron/AppKit task policy errors. Accept them cleanly as KERN_SUCCESS (0).
 *
 * Hooked at `cmp w1, #1 ; b.ne epilogue` inside _task_policy_set (w8 already holds 4).
 */
__attribute__((naked)) void cave_task_policy_set_compat(void) {
    __asm__ volatile(
        "cmp w1, #1\n"
        "b.ne 1f\n"
        "b task_policy_set_cat_resume\n"
        "1:\n"
        "cmp w1, #3\n"
        "b.eq 2f\n"
        "cmp w1, #4\n"
        "b.eq 2f\n"
        "cmp w1, #5\n"
        "b.eq 2f\n"
        "cmp w1, #7\n"
        "b.eq 2f\n"
        "b task_policy_set_epilogue\n"
        "2:\n"
        "mov w8, #0\n"
        "b task_policy_set_epilogue\n"
    );
}
