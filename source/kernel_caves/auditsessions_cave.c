/*
 * auditsessions_cave.c — Real in-kernel /dev/auditsessions character device for iPadOS XNU
 *
 * Implements macOS XNU's bsd/security/audit/audit_sdev.c ABI so libbsm's au_sdev_open(),
 * au_sdev_read_aia(), securityd, authd, and coreauthd receive real live BSM audit session
 * events (AUE_SESSION_START / AUE_SESSION_UPDATE / AUE_SESSION_END / AUE_SESSION_CLOSE)
 * over /dev/auditsessions without papering over upper userland layers.
 *
 * Wire format (verified against real macOS libbsm.0.dylib au_sdev_read_aia):
 *   81-byte big-endian OpenBSM record per session event:
 *     - AUT_HEADER32  (0x14, 18 B): total_len=81, ver=2, event, e_mod=0, sec, msec
 *     - AUT_SUBJECT32 (0x24, 37 B): auid, euid, egid, ruid, rgid, pid, asid, port, addr
 *     - AUT_ARG64     (0x71, 19 B): arg_num=1, ai_flags (be64), len=7, "sflags\0"
 *     - AUT_TRAILER   (0x13,  7 B): magic=0xb105, total_len=81
 *
 * Compiled freestanding with -mgeneral-regs-only -Oz via patcher/kcc.py.
 */

#include <stdint.h>

#define EPERM       1
#define EINTR       4
#define EINVAL      22
#define ENOTTY      25
#define EAGAIN      35
#define EWOULDBLOCK 35
#define EROFS       30

#define FREAD       0x0001
#define O_NONBLOCK  0x0004
#define IO_NDELAY   0x0010
#define PZERO       0x16
#define PCATCH      0x100

#define AUDITSDEV_GET_ALLSESSIONS 0x40045364u /* _IOR('S', 100, int) */
#define AUDITSDEV_SET_ALLSESSIONS 0x80045365u /* _IOW('S', 101, int) */
#define FIOASYNC                  0x8004667du /* _IOW('f', 125, int) */
#define FIONBIO                   0x8004667eu /* _IOW('f', 126, int) */
#define FIONREAD                  0x4004667fu /* _IOR('f', 127, int) */

#define SDEV_REC_LEN    81u
#define SDEV_RING_SIZE  128u
#define SDEV_RING_MASK  (SDEV_RING_SIZE - 1u)
#define SDEV_MAX_READERS 16u
#define Z_WAITOK_ZERO   4

#define INITIAL_ASID    100000u

/* Matches macos_compat_cave.c / MacOSX SDK <bsm/audit.h> (48 bytes) */
struct auditinfo_addr_k {
    uint32_t ai_auid;
    uint32_t ai_mask_succ;
    uint32_t ai_mask_fail;
    uint32_t at_port;
    uint32_t at_type;
    uint32_t at_addr[4];
    uint32_t ai_asid;
    uint64_t ai_flags;
};

struct sdev_event {
    uint32_t asid;
    uint8_t  rec[SDEV_REC_LEN];
    uint8_t  _pad[3];
};

struct sdev_reader {
    void    *proc;
    uint64_t cursor;
    uint32_t pid;
    uint8_t  all_sessions;
    uint8_t  nonblock;
    uint8_t  active;
    uint8_t  _pad;
};

struct sdev_state {
    uint64_t head;
    struct sdev_reader readers[SDEV_MAX_READERS];
    struct sdev_event  ring[SDEV_RING_SIZE];
};

/* Kernel externals resolved by patch_audit_and_csrctl_cave */
extern int      cdevsw_add(int index, const void *csw);
extern void    *devfs_make_node(uint32_t dev, int chrblk, uint32_t uid, uint32_t gid, int perms, const char *fmt);
extern void    *k_kalloc_data(uint64_t size, int flags);
extern void     k_kfree_data(void *ptr, uint64_t size);
extern int      k_uiomove(const char *cp, int n, void *uio);
extern int64_t  k_uio_resid(void *uio);
extern void    *k_current_proc(void);
extern int      k_proc_pid(void *p);
extern void    *k_proc_ucred(void *p);
extern uint32_t k_kauth_cred_getuid(void *cred);
extern void    *k_proc_find(int pid);
extern int      k_proc_rele(void *p);
extern void     k_clock_get_calendar_microtime(uint32_t *secs, uint32_t *microsecs);
extern int      bsd_tsleep(void *chan, int pri, const char *wmsg, int timo);
extern void     bsd_wakeup(void *chan);
extern void     k_selrecord(void *selector, void *sip, void *wql);
extern void     k_selwakeup(void *sip);
extern uint8_t  k_random_cdevsw[];

static const char k_dev_name[]   = "auditsessions";
static const char k_wmsg[]       = "audsdev";
static const char k_arg_sflags[] = "sflags";

/* Compact static BSS (~0x110 bytes total; ringbuffer & readers live in kalloc_data) */
static volatile uint32_t g_sdev_inited;
static volatile uint32_t g_sdev_lock;
static uint32_t          g_sdev_wait;
static struct sdev_state *g_sdev_state;
static uint64_t          g_sdev_cdevsw[14];
static uint64_t          g_sdev_selinfo[16]; /* > sizeof(struct selinfo) */

static inline uint64_t pacia_const(uint64_t ptr, uint16_t disc) {
    uint64_t ctx = (uint64_t)disc;
    uint64_t res = ptr;
    __asm__ volatile("pacia %0, %1" : "+r"(res) : "r"(ctx));
    return res;
}

__attribute__((noinline))
static uint64_t sdev_lock_acquire(void) {
    uint64_t daif;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_sdev_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("yield");
    }
    return daif;
}

__attribute__((noinline))
static void sdev_lock_release(uint64_t daif) {
    __atomic_store_n(&g_sdev_lock, 0u, __ATOMIC_RELEASE);
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xffu);
}

static inline void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xffffffffu));
}

__attribute__((noinline))
static struct sdev_state *sdev_ensure_state(void) {
    struct sdev_state *st = __atomic_load_n(&g_sdev_state, __ATOMIC_ACQUIRE);
    if (st) return st;
    struct sdev_state *fresh = (struct sdev_state *)k_kalloc_data(sizeof(struct sdev_state), Z_WAITOK_ZERO);
    if (!fresh) return (struct sdev_state *)0;
    struct sdev_state *expected = (struct sdev_state *)0;
    if (!__atomic_compare_exchange_n(&g_sdev_state, &expected, fresh, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
        k_kfree_data(fresh, sizeof(struct sdev_state));
        return expected;
    }
    return fresh;
}

static uint32_t sdev_proc_asid(void *p) {
    if (!p) return INITIAL_ASID;
    void *cred = k_proc_ucred(p);
    if (!cred) return INITIAL_ASID;
    const struct auditinfo_addr_k *aia = *(const struct auditinfo_addr_k *const *)((const uint8_t *)cred + 0x80u);
    if (!aia) return INITIAL_ASID;
    uint32_t asid = aia->ai_asid;
    return (asid >= INITIAL_ASID && asid != 0xffffffffu) ? asid : INITIAL_ASID;
}

static struct sdev_reader *sdev_find_reader_locked(struct sdev_state *st, void *p, uint32_t pid) {
    for (uint32_t i = 0; i < SDEV_MAX_READERS; i++) {
        if (st->readers[i].active && (st->readers[i].proc == p || st->readers[i].pid == pid)) {
            return &st->readers[i];
        }
    }
    return (struct sdev_reader *)0;
}

static struct sdev_reader *sdev_get_or_alloc_reader_locked(struct sdev_state *st, void *p, uint32_t pid, uint8_t nonblock, int reset) {
    struct sdev_reader *r = sdev_find_reader_locked(st, p, pid);
    if (r) {
        if (reset) {
            r->proc = p;
            r->pid = pid;
            r->cursor = st->head;
            r->all_sessions = 0u;
            r->nonblock = nonblock;
        }
        return r;
    }
    for (uint32_t i = 0; i < SDEV_MAX_READERS; i++) {
        if (!st->readers[i].active) {
            r = &st->readers[i];
            r->proc = p;
            r->pid = pid;
            r->cursor = st->head;
            r->all_sessions = 0u;
            r->nonblock = nonblock;
            r->active = 1u;
            return r;
        }
    }
    return (struct sdev_reader *)0;
}

static void sdev_sweep_dead_readers(struct sdev_state *st) {
    uint32_t pids[SDEV_MAX_READERS];
    uint64_t daif = sdev_lock_acquire();
    for (uint32_t i = 0; i < SDEV_MAX_READERS; i++) {
        pids[i] = st->readers[i].active ? st->readers[i].pid : 0u;
    }
    sdev_lock_release(daif);

    for (uint32_t i = 0; i < SDEV_MAX_READERS; i++) {
        if (!pids[i]) continue;
        void *tp = k_proc_find((int)pids[i]);
        if (tp) {
            k_proc_rele(tp);
        } else {
            daif = sdev_lock_acquire();
            if (st->readers[i].active && st->readers[i].pid == pids[i]) {
                st->readers[i].active = 0u;
            }
            sdev_lock_release(daif);
        }
    }
}

static uint32_t sdev_count_ready_locked(struct sdev_state *st, struct sdev_reader *r, uint32_t caller_asid) {
    uint64_t cur = r->cursor;
    if (st->head - cur > SDEV_RING_SIZE) {
        cur = st->head - SDEV_RING_SIZE;
    }
    uint32_t count = 0;
    for (uint64_t seq = cur; seq < st->head; seq++) {
        const struct sdev_event *ev = &st->ring[seq & SDEV_RING_MASK];
        if (r->all_sessions || ev->asid == caller_asid) {
            count++;
        }
    }
    return count;
}

static int auditsdev_open(uint32_t dev, int flags, int devtype, void *p) {
    (void)dev; (void)devtype;
    struct sdev_state *st = sdev_ensure_state();
    if (!st) return 12; /* ENOMEM */
    if (!p) p = k_current_proc();
    uint32_t pid = p ? (uint32_t)k_proc_pid(p) : 0u;
    uint8_t nb = (flags & O_NONBLOCK) ? 1u : 0u;

    uint64_t daif = sdev_lock_acquire();
    struct sdev_reader *r = sdev_get_or_alloc_reader_locked(st, p, pid, nb, 1);
    sdev_lock_release(daif);

    if (!r) {
        sdev_sweep_dead_readers(st);
        daif = sdev_lock_acquire();
        r = sdev_get_or_alloc_reader_locked(st, p, pid, nb, 1);
        if (!r) {
            /* Evict oldest reader slot if all 16 processes are somehow alive */
            r = &st->readers[0];
            r->proc = p;
            r->pid = pid;
            r->cursor = st->head;
            r->all_sessions = 0u;
            r->nonblock = nb;
            r->active = 1u;
        }
        sdev_lock_release(daif);
    }
    return 0;
}

static int auditsdev_close(uint32_t dev, int flags, int devtype, void *p) {
    (void)dev; (void)flags; (void)devtype;
    struct sdev_state *st = __atomic_load_n(&g_sdev_state, __ATOMIC_ACQUIRE);
    if (!st) return 0;
    if (!p) p = k_current_proc();
    uint32_t pid = p ? (uint32_t)k_proc_pid(p) : 0u;
    uint64_t daif = sdev_lock_acquire();
    struct sdev_reader *r = sdev_find_reader_locked(st, p, pid);
    if (r) r->active = 0u;
    sdev_lock_release(daif);
    return 0;
}

static int auditsdev_write(uint32_t dev, void *uio, int ioflag) {
    (void)dev; (void)uio; (void)ioflag;
    return EROFS;
}

static int auditsdev_ioctl(uint32_t dev, uint64_t cmd, void *data, int fflag, void *p) {
    (void)dev; (void)fflag;
    struct sdev_state *st = sdev_ensure_state();
    if (!st) return 12; /* ENOMEM */
    if (!p) p = k_current_proc();
    uint32_t pid = p ? (uint32_t)k_proc_pid(p) : 0u;
    uint32_t cmd32 = (uint32_t)cmd;

    if (cmd32 == AUDITSDEV_SET_ALLSESSIONS) {
        if (!data) return EINVAL;
        int val = *(const int *)data;
        if (val != 0) {
            void *cred = p ? k_proc_ucred(p) : (void *)0;
            if (!cred || k_kauth_cred_getuid(cred) != 0u) return EPERM;
        }
        uint64_t daif = sdev_lock_acquire();
        struct sdev_reader *r = sdev_get_or_alloc_reader_locked(st, p, pid, 0u, 0);
        if (r) r->all_sessions = val ? 1u : 0u;
        sdev_lock_release(daif);
        return 0;
    }
    if (cmd32 == AUDITSDEV_GET_ALLSESSIONS) {
        if (!data) return EINVAL;
        uint64_t daif = sdev_lock_acquire();
        struct sdev_reader *r = sdev_find_reader_locked(st, p, pid);
        int val = (r && r->all_sessions) ? 1 : 0;
        sdev_lock_release(daif);
        *(int *)data = val;
        return 0;
    }
    if (cmd32 == FIONBIO) {
        if (!data) return EINVAL;
        uint8_t nb = (*(const int *)data) ? 1u : 0u;
        uint64_t daif = sdev_lock_acquire();
        struct sdev_reader *r = sdev_get_or_alloc_reader_locked(st, p, pid, nb, 0);
        if (r) r->nonblock = nb;
        sdev_lock_release(daif);
        return 0;
    }
    if (cmd32 == FIONREAD) {
        if (!data) return EINVAL;
        uint32_t caller_asid = sdev_proc_asid(p);
        uint64_t daif = sdev_lock_acquire();
        struct sdev_reader *r = sdev_find_reader_locked(st, p, pid);
        uint32_t cnt = r ? sdev_count_ready_locked(st, r, caller_asid) : 0u;
        sdev_lock_release(daif);
        *(int *)data = (int)(cnt * SDEV_REC_LEN);
        return 0;
    }
    if (cmd32 == FIOASYNC) {
        return 0;
    }
    return ENOTTY;
}

static int auditsdev_read(uint32_t dev, void *uio, int ioflag) {
    (void)dev;
    struct sdev_state *st = sdev_ensure_state();
    if (!st) return 12;
    int64_t resid = k_uio_resid(uio);
    if (resid <= 0) return 0;
    if (resid < (int64_t)SDEV_REC_LEN) return EINVAL;

    void *p = k_current_proc();
    uint32_t pid = p ? (uint32_t)k_proc_pid(p) : 0u;
    uint32_t caller_asid = sdev_proc_asid(p);
    int copied_any = 0;

    for (;;) {
        uint8_t rec_copy[SDEV_REC_LEN];
        int found = 0;
        uint8_t nb = (ioflag & IO_NDELAY) ? 1u : 0u;

        uint64_t daif = sdev_lock_acquire();
        struct sdev_reader *r = sdev_get_or_alloc_reader_locked(st, p, pid, nb, 0);
        if (r) {
            if (r->nonblock) nb = 1u;
            if (st->head - r->cursor > SDEV_RING_SIZE) {
                r->cursor = st->head - SDEV_RING_SIZE;
            }
            while (r->cursor < st->head) {
                const struct sdev_event *ev = &st->ring[r->cursor & SDEV_RING_MASK];
                r->cursor++;
                if (r->all_sessions || ev->asid == caller_asid) {
                    for (uint32_t i = 0; i < SDEV_REC_LEN; i++) rec_copy[i] = ev->rec[i];
                    found = 1;
                    break;
                }
            }
        }
        sdev_lock_release(daif);

        if (found) {
            int err = k_uiomove((const char *)rec_copy, (int)SDEV_REC_LEN, uio);
            if (err) return err;
            copied_any = 1;
            if (k_uio_resid(uio) < (int64_t)SDEV_REC_LEN) return 0;
            continue;
        }

        if (copied_any) return 0;
        if (nb) return EAGAIN;

        /* Sleep until cave_auditsdev_notify wakes us (200-tick safety timeout avoids any
         * race window between spinlock release and sleep queue insertion). */
        int err = bsd_tsleep(&g_sdev_wait, PZERO | PCATCH, k_wmsg, 200);
        if (err && err != EWOULDBLOCK) return err;
    }
}

static int auditsdev_select(uint32_t dev, int which, void *wql, void *p) {
    (void)dev;
    if (which != FREAD) return 0;
    struct sdev_state *st = sdev_ensure_state();
    if (!st) return 0;
    if (!p) p = k_current_proc();
    uint32_t pid = p ? (uint32_t)k_proc_pid(p) : 0u;
    uint32_t caller_asid = sdev_proc_asid(p);

    uint64_t daif = sdev_lock_acquire();
    struct sdev_reader *r = sdev_get_or_alloc_reader_locked(st, p, pid, 0u, 0);
    uint32_t cnt = r ? sdev_count_ready_locked(st, r, caller_asid) : 0u;
    sdev_lock_release(daif);

    if (cnt > 0u) return 1;
    k_selrecord(p, (void *)g_sdev_selinfo, wql);
    return 0;
}

/* Register /dev/auditsessions once (called from PID 1 init_devfs_fdesc_once and lazily on first audit event) */
void cave_auditsdev_init(void) {
    if (__atomic_exchange_n(&g_sdev_inited, 1u, __ATOMIC_ACQ_REL) != 0u) return;
    (void)sdev_ensure_state();
    const uint64_t *tmpl = (const uint64_t *)(const void *)k_random_cdevsw;
    for (int i = 0; i < 14; i++) g_sdev_cdevsw[i] = tmpl[i];
    g_sdev_cdevsw[0] = pacia_const((uint64_t)(uintptr_t)&auditsdev_open,   0x0f59u);
    g_sdev_cdevsw[1] = pacia_const((uint64_t)(uintptr_t)&auditsdev_close,  0x0f59u);
    g_sdev_cdevsw[2] = pacia_const((uint64_t)(uintptr_t)&auditsdev_read,   0x0707u);
    g_sdev_cdevsw[3] = pacia_const((uint64_t)(uintptr_t)&auditsdev_write,  0x0707u);
    g_sdev_cdevsw[4] = pacia_const((uint64_t)(uintptr_t)&auditsdev_ioctl,  0x495fu);
    g_sdev_cdevsw[7] = 0ULL; /* d_ttys = NULL */
    g_sdev_cdevsw[8] = pacia_const((uint64_t)(uintptr_t)&auditsdev_select, 0x11ebu);
    int maj = cdevsw_add(-1, (const void *)g_sdev_cdevsw);
    if (maj < 0) return;
    (void)devfs_make_node(((uint32_t)maj << 24) | 0u, 0 /* DEVFS_CHAR */, 0u, 0u, 0644, k_dev_name);
}

/* Enqueue an 81-byte BSM audit session record and wake all readers/selectors.
 * MUST be called outside spinlocks (calls clock_get_calendar_microtime, wakeup, selwakeup). */
void cave_auditsdev_notify(uint32_t event, const struct auditinfo_addr_k *aia, void *p) {
    if (!aia) return;
    struct sdev_state *st = sdev_ensure_state();
    if (!st) return;

    uint32_t sec = 0u, usec = 0u;
    k_clock_get_calendar_microtime(&sec, &usec);

    uint32_t pid = 0u, euid = 0u, ruid = 0u, egid = 0u, rgid = 0u;
    if (p) {
        pid = (uint32_t)k_proc_pid(p);
        void *cred = k_proc_ucred(p);
        if (cred) {
            euid = *(const uint32_t *)((const uint8_t *)cred + 0x18u);
            ruid = *(const uint32_t *)((const uint8_t *)cred + 0x1cu);
            egid = *(const uint32_t *)((const uint8_t *)cred + 0x28u);
            rgid = *(const uint32_t *)((const uint8_t *)cred + 0x68u);
        }
    }

    uint8_t rec[SDEV_REC_LEN];
    /* AUT_HEADER32 (18 B: 0..17) */
    rec[0] = 0x14u;
    put_be32(rec + 1, SDEV_REC_LEN);
    rec[5] = 0x02u;
    put_be16(rec + 6, (uint16_t)event);
    put_be16(rec + 8, 0u);
    put_be32(rec + 10, sec);
    put_be32(rec + 14, usec / 1000u);

    /* AUT_SUBJECT32 (37 B: 18..54) */
    rec[18] = 0x24u;
    put_be32(rec + 19, aia->ai_auid);
    put_be32(rec + 23, euid);
    put_be32(rec + 27, egid);
    put_be32(rec + 31, ruid);
    put_be32(rec + 35, rgid);
    put_be32(rec + 39, pid);
    put_be32(rec + 43, aia->ai_asid);
    put_be32(rec + 47, aia->at_port);
    /* at_addr[0] is already network byte order */
    const uint8_t *addr_b = (const uint8_t *)&aia->at_addr[0];
    rec[51] = addr_b[0];
    rec[52] = addr_b[1];
    rec[53] = addr_b[2];
    rec[54] = addr_b[3];

    /* AUT_ARG64 (19 B: 55..73) */
    rec[55] = 0x71u;
    rec[56] = 1u;
    put_be64(rec + 57, aia->ai_flags);
    put_be16(rec + 65, 7u);
    for (uint32_t i = 0; i < 7u; i++) rec[67u + i] = (uint8_t)k_arg_sflags[i];

    /* AUT_TRAILER (7 B: 74..80) */
    rec[74] = 0x13u;
    put_be16(rec + 75, 0xb105u);
    put_be32(rec + 77, SDEV_REC_LEN);

    uint64_t daif = sdev_lock_acquire();
    struct sdev_event *ev = &st->ring[st->head & SDEV_RING_MASK];
    ev->asid = aia->ai_asid;
    for (uint32_t i = 0; i < SDEV_REC_LEN; i++) ev->rec[i] = rec[i];
    st->head++;
    sdev_lock_release(daif);

    bsd_wakeup(&g_sdev_wait);
    k_selwakeup((void *)g_sdev_selinfo);
}
