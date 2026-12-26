/*
 * Freestanding ARMv8.3-A XNU kernel cave for iPadOS running macOS userland.
 *
 * Compiled with patcher/kcc.py into com.apple.kernel.__TEXT_EXEC zero padding (KASLR-safe,
 * strictly PC-relative relocations, .bss only in com.apple.kernel.__DATA).
 *
 * Implements:
 *   - Minimal BSM audit session syscalls (#350, #351, #353, #354, #357, #358, #359, #428, #429, #432)
 *   - Minimal csrctl (#483) returning SIP-disabled / unauthenticated-root config (0x87f)
 *   - S_ISUID / S_ISGID credential elevation in exec_handle_sugid (matching macOS XNU)
 *   - APFS DT_get_fstab_entries `vol.fs_spec` override for deterministic internal dual-boot
 *   - IOKit OSMetaClassBase::metaCast alias: "IOAccelerator" -> IOAcceleratorES::gMetaClass
 *   - In-kernel System V semaphores (#254 semctl, #255 semget, #256 semop) with _sleep/wakeup
 *   - In-kernel sendfile (#337) via XNU uio_addiov + dofileread + dofilewrite (UIO_SYSSPACE)
 */

#include <stdint.h>

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern void kauth_cred_proc_update(void *proc, uint32_t flags, void *block);
extern void exec_sugid_ret_zero(void);
extern void exec_sugid_ret_nonzero(void);
extern int apfs_dt_get_property(void *dt_node, const char *prop, void *buf, uint32_t len);
extern void apfs_fstab_ready(void);
extern void apfs_fstab_role_fallback(void);

extern char ioaccelerator_es_metaclass[];
extern void metacast_0_found(void);
extern void metacast_0_miss(void);
extern void metacast_1_found(void);
extern void metacast_1_miss(void);
extern void metacast_2_found(void);
extern void metacast_2_miss(void);
extern void metacast_3_found(void);
extern void metacast_3_miss(void);
extern void apply_instances_found(void);
extern void apply_instances_miss(void);
extern void get_metaclass_resume(void);

extern int bsd_sleep0(void *chan, int pri, const char *wmsg, uint64_t abstime, void *cont, void *mtx);
extern int bsd_tsleep(void *chan, int pri, const char *wmsg, int timo);
extern void bsd_wakeup(void *chan);
extern int uio_addiov(void *uio, uint64_t baseaddr, uint64_t length);
extern int dofileread(void *proc, int fd, void *uio, int flags, int64_t *retval);
extern int dofilewrite(void *proc, int fd, void *uio, int flags, int unused, int64_t *retval);
extern int k_printf(const char *fmt, ...);
extern void statfs64_resume(void);
extern void pthread_kill_resume(void);
extern void *proc_ucred(void *proc);
extern int set_security_token_task_internal(void *proc, void *cred);
extern void audit_token_asid_resume(void);
extern void mac_syscall_resume(void);
extern void *ipc_kobject_alloc_port(void *kobj, uint32_t type_and_flags, uint64_t label, uint32_t make_send);
extern void *ipc_port_make_send_any(void *port);
extern uint32_t ipc_port_copyout_send(void *port, void *space);
extern int ipc_kobject_copyin(void *space, uint32_t name, uint32_t kotype, void **port_out);
extern void ipc_port_release_send(void *port);
extern void *k_get_threadtask(void *thread);
extern void *k_get_bsdtask_info(void *task);
extern void *k_kernel_task_ptr[];
extern void *k_proc_find(int pid);
extern int k_proc_rele(void *proc);
extern int k_proc_pidversion(void *proc);
extern void *k_kalloc_data(uint64_t size, int flags);
extern void k_kfree_data(void *ptr, uint64_t size);
extern void cave_auditsdev_notify(uint32_t event, const void *aia, void *proc);
extern int ioacc_configure_power_orig(void *mgr, uint32_t mode);
extern int ioacc_configure_power_post(void *mgr, uint32_t enabled);
extern int diag_corpse_pid_orig(void *proc);
extern void pspa_validate_3(void);
extern void pspa_validate_next(void);
extern void pspa_validate_err(void);
extern void pspa_apply_3(void);
extern void pspa_apply_next(void);
extern void pspa_apply_err(void);

#define EPERM  1
#define ENOENT 2
#define ESRCH  3
#define ENOATTR 93
#define EINTR  4
#define EAGAIN 35
#define EEXIST 17
#define EFAULT 14
#define EINVAL 22
#define ENOSPC 28
#define ERANGE 34
#define EIDRM  90

#define PCATCH 0x100
#define PZERO  0x16

#define DEFAULT_AUID      0xffffffffu /* AU_DEFAUDITID */
#define INITIAL_ASID      100000u     /* macOS audit session IDs start at 100000 */
#define MAX_ASID_SESSIONS 1024
#define AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS 0x0010u
#define AU_SESSION_FLAG_IS_REMOTE          0x1000u
#define AU_SESSION_FLAG_HAS_CONSOLE_ACCESS 0x2000u
#define AUE_SESSION_START                  44901u
#define AUE_SESSION_UPDATE                 44902u
#define IKOT_AUDIT_SYNTH  0x30u       /* unused kobject slot, no NSREQUEST */

#define A_OLDGETCOND    20
#define A_GETPINFO      24
#define A_GETPINFO_ADDR 28
#define A_GETSINFO_ADDR 32
#define A_GETCOND       37
#define A_GETSFLAGS     39
#define A_SETSFLAGS     40
#define AUC_NOAUDIT     2u

/* Verified against MacOSX SDK <bsm/audit.h>: sizeof == 48 */
struct auditinfo_addr_k {
    uint32_t ai_auid;     /* +0x00 */
    uint32_t ai_mask_succ;/* +0x04 */
    uint32_t ai_mask_fail;/* +0x08 */
    uint32_t at_port;     /* +0x0c */
    uint32_t at_type;     /* +0x10 (AU_IPv4 = 4) */
    uint32_t at_addr[4];  /* +0x14 */
    uint32_t ai_asid;     /* +0x24 */
    uint64_t ai_flags;    /* +0x28 */
};

struct asid_session {
    void    *port;
    struct auditinfo_addr_k aia; /* single source of truth for ucred->cr_audit.as_aia_p */
};

/* Verified against MacOSX SDK <bsm/audit.h>: sizeof == 56 */
struct auditpinfo_addr_k {
    uint32_t ap_pid;      /* +0x00 */
    uint32_t ap_auid;     /* +0x04 */
    uint32_t ap_mask_succ;/* +0x08 */
    uint32_t ap_mask_fail;/* +0x0c */
    uint32_t at_port;     /* +0x10 */
    uint32_t at_type;     /* +0x14 (AU_IPv4 = 4) */
    uint32_t at_addr[4];  /* +0x18 */
    uint32_t ap_asid;     /* +0x28 */
    uint32_t _pad;        /* +0x2c */
    uint64_t ap_flags;    /* +0x30 */
};

/* Verified against MacOSX SDK <bsm/audit.h>: sizeof == 28 */
struct auditpinfo_k {
    uint32_t ap_pid;      /* +0x00 */
    uint32_t ap_auid;     /* +0x04 */
    uint32_t ap_mask_succ;/* +0x08 */
    uint32_t ap_mask_fail;/* +0x0c */
    uint32_t at_port;     /* +0x10 */
    uint32_t at_machine;  /* +0x14 */
    uint32_t ap_asid;     /* +0x18 */
};

/* Zero-initialized .bss globals in com.apple.kernel.__DATA */
static volatile uint32_t g_audit_lock;
static uint32_t g_next_asid;
static uint32_t g_asid_sess_evict;
static struct asid_session  g_asid_root;  /* slot 0 (INITIAL_ASID), always valid */
static struct asid_session *g_asid_table; /* 1024-entry heap table via kalloc_data */

static inline void *sign_ia_addr(void *fn, void *slot_addr) {
    void *signed_fn = fn;
    __asm__ volatile("pacia %0, %1" : "+r"(signed_fn) : "r"(slot_addr));
    return signed_fn;
}

__attribute__((noinline))
static void audit_fill_aia(struct auditinfo_addr_k *aia, uint32_t asid, uint32_t auid, uint64_t flags) {
    aia->ai_auid = auid;
    aia->ai_mask_succ = 0u;
    aia->ai_mask_fail = 0u;
    aia->at_port = 0u;
    aia->at_type = 4u; /* AU_IPv4 */
    aia->at_addr[0] = 0u;
    aia->at_addr[1] = 0u;
    aia->at_addr[2] = 0u;
    aia->at_addr[3] = 0u;
    aia->ai_asid = asid;
    aia->ai_flags = flags;
}

__attribute__((noinline))
static uint32_t audit_read_proc_cred_asid(void *p) {
    if (!p) return INITIAL_ASID;
    void *cred = proc_ucred(p);
    if (!cred) return INITIAL_ASID;
    const struct auditinfo_addr_k *aia = *(const struct auditinfo_addr_k *const *)((const uint8_t *)cred + 0x80u);
    if (!aia) return INITIAL_ASID;
    uint32_t asid = aia->ai_asid;
    if (asid >= INITIAL_ASID && asid != 0xffffffffu) return asid;
    return INITIAL_ASID;
}

__attribute__((noinline))
static uint64_t audit_lock_acquire(void) {
    uint64_t daif;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_audit_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("yield");
    }
    return daif;
}

__attribute__((noinline))
static void audit_lock_release(uint64_t daif) {
    __atomic_store_n(&g_audit_lock, 0u, __ATOMIC_RELEASE);
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static inline uint32_t proc_read_pid(void *p) {
    if (!p) return 0;
    return *(const uint32_t *)((const char *)p + 0x60);
}

static inline uint32_t proc_read_ppid(void *p) {
    if (!p) return 0;
    return *(const uint32_t *)((const char *)p + 0x20);
}

static inline void *proc_get_ipc_space(void *p) {
    void *space = (void *)0;
    __asm__ volatile(
        "add   x8, %1, #0x768\n"
        "ldrb  w9, [%1, #0x448]\n"
        "tst   w9, #2\n"
        "csel  x8, xzr, x8, eq\n"
        "cbz   x8, 1f\n"
        "ldr   x16, [x8, #0x310]\n"
        "cbz   x16, 1f\n"
        "add   x17, x8, #0x310\n"
        "movk  x17, #0x8280, lsl #48\n"
        "autda x16, x17\n"
        "mov   %0, x16\n"
        "1:\n"
        : "+r"(space)
        : "r"(p)
        : "x8", "x9", "x16", "x17", "cc"
    );
    return space;
}

/* Allocate the 1024-entry audit session table lazily outside spinlocks.
 * Once allocated, pointers to &tbl[i].aia live forever (stored in ucred+0x80). */
__attribute__((noinline))
static void audit_ensure_table(void) {
    if (__atomic_load_n(&g_asid_table, __ATOMIC_ACQUIRE)) return;
    struct asid_session *tbl = (struct asid_session *)k_kalloc_data(
        (uint64_t)MAX_ASID_SESSIONS * sizeof(struct asid_session), 4 /* Z_WAITOK_ZERO */);
    if (!tbl) return;
    struct asid_session *expected = (struct asid_session *)0;
    if (!__atomic_compare_exchange_n(&g_asid_table, &expected, tbl, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
        k_kfree_data(tbl, (uint64_t)MAX_ASID_SESSIONS * sizeof(struct asid_session));
    }
}

__attribute__((noinline))
static struct asid_session *audit_find_session_locked(uint32_t asid) {
    if (!asid) return (struct asid_session *)0;
    if (asid == INITIAL_ASID) {
        if (g_asid_root.aia.ai_asid == INITIAL_ASID) return &g_asid_root;
        return (struct asid_session *)0;
    }
    struct asid_session *tbl = __atomic_load_n(&g_asid_table, __ATOMIC_RELAXED);
    if (!tbl) return (struct asid_session *)0;
    for (int i = 1; i < MAX_ASID_SESSIONS; i++) {
        if (tbl[i].aia.ai_asid == asid) {
            return &tbl[i];
        }
    }
    return (struct asid_session *)0;
}

__attribute__((noinline))
static struct asid_session *audit_get_or_alloc_session_locked(uint32_t asid, void **evicted_port_out) {
    if (evicted_port_out) *evicted_port_out = (void *)0;
    if (!asid || asid == 0xffffffffu) asid = INITIAL_ASID;
    if (asid == INITIAL_ASID) {
        if (g_asid_root.aia.ai_asid != INITIAL_ASID) {
            g_asid_root.port = (void *)0;
            audit_fill_aia(&g_asid_root.aia, INITIAL_ASID, DEFAULT_AUID, 1ull);
        }
        return &g_asid_root;
    }
    struct asid_session *tbl = __atomic_load_n(&g_asid_table, __ATOMIC_RELAXED);
    if (!tbl) {
        if (g_asid_root.aia.ai_asid != INITIAL_ASID) {
            g_asid_root.port = (void *)0;
            audit_fill_aia(&g_asid_root.aia, INITIAL_ASID, DEFAULT_AUID, 1ull);
        }
        return &g_asid_root;
    }
    struct asid_session *free_s = (struct asid_session *)0;
    for (int i = 1; i < MAX_ASID_SESSIONS; i++) {
        if (tbl[i].aia.ai_asid == asid) return &tbl[i];
        if (!free_s && tbl[i].aia.ai_asid == 0u) free_s = &tbl[i];
    }
    if (!free_s) {
        /* Never evict slot 0 (INITIAL_ASID), early boot/system/user sessions
         * (asid < INITIAL_ASID + 64), or any GUI/console session.
         * Pass 1: transient DEFAULT_AUID sessions; Pass 2: remote (sshd) sessions;
         * Pass 3: any non-GUI/non-console session >= INITIAL_ASID + 64. */
        const uint64_t protect_mask = AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS | AU_SESSION_FLAG_HAS_CONSOLE_ACCESS;
        int start = 1 + (int)(g_asid_sess_evict++ % (MAX_ASID_SESSIONS - 1));
        int idx = -1;
        for (int pass = 0; pass < 3 && idx < 0; pass++) {
            for (int k = 0; k < MAX_ASID_SESSIONS - 1; k++) {
                int cand = 1 + ((start - 1 + k) % (MAX_ASID_SESSIONS - 1));
                const struct auditinfo_addr_k *ca = &tbl[cand].aia;
                if (ca->ai_asid < INITIAL_ASID + 64u) continue;
                if (ca->ai_flags & protect_mask) continue;
                if (pass == 0 && ca->ai_auid != DEFAULT_AUID) continue;
                if (pass == 1 && !(ca->ai_flags & AU_SESSION_FLAG_IS_REMOTE)) continue;
                idx = cand;
                break;
            }
        }
        if (idx < 0) idx = start;
        free_s = &tbl[idx];
        if (evicted_port_out && free_s->port) {
            *evicted_port_out = free_s->port;
        }
    }
    free_s->port = (void *)0;
    audit_fill_aia(&free_s->aia, asid, DEFAULT_AUID, 0ull);
    return free_s;
}

static void *audit_get_or_create_port(uint32_t asid) {
    if (!asid || asid == 0xffffffffu) asid = INITIAL_ASID;
    audit_ensure_table();
    void *port = (void *)0;
    uint64_t daif = audit_lock_acquire();
    struct asid_session *s = audit_find_session_locked(asid);
    if (s && s->port) port = s->port;
    audit_lock_release(daif);
    if (port) return port;

    /* Allocate a real kernel ipc_port_t outside the spinlock (with 1 pinned send right). */
    void *new_port = ipc_kobject_alloc_port((void *)(uintptr_t)asid, IKOT_AUDIT_SYNTH, 0, 1);
    if (!new_port) return (void *)0;

    void *evicted_port = (void *)0;
    void *drop_new = (void *)0;
    daif = audit_lock_acquire();
    s = audit_get_or_alloc_session_locked(asid, &evicted_port);
    if (s->port) {
        port = s->port;
        drop_new = new_port;
    } else {
        s->port = new_port;
        port = new_port;
    }
    audit_lock_release(daif);
    if (drop_new) ipc_port_release_send(drop_new);
    if (evicted_port) ipc_port_release_send(evicted_port);
    return port;
}

static uint32_t audit_lookup_asid_by_port(void *port) {
    uint32_t found = 0;
    if (!port) return 0;
    uint64_t daif = audit_lock_acquire();
    if (g_asid_root.port == port && g_asid_root.aia.ai_asid) {
        found = g_asid_root.aia.ai_asid;
    } else {
        struct asid_session *tbl = __atomic_load_n(&g_asid_table, __ATOMIC_RELAXED);
        if (tbl) {
            for (int i = 1; i < MAX_ASID_SESSIONS; i++) {
                if (tbl[i].port == port && tbl[i].aia.ai_asid) {
                    found = tbl[i].aia.ai_asid;
                    break;
                }
            }
        }
    }
    audit_lock_release(daif);
    return found;
}

static uint32_t audit_copyout_asid_port(void *p, uint32_t asid) {
    void *space = proc_get_ipc_space(p);
    if (!space) return 0;
    void *port = audit_get_or_create_port(asid);
    if (!port) return 0;
    void *send = ipc_port_make_send_any(port);
    if (!send || send == (void *)-1) return 0;
    return ipc_port_copyout_send(send, space);
}

static uint32_t audit_alloc_asid_locked(void) {
    if (!g_next_asid) g_next_asid = INITIAL_ASID;
    g_next_asid++;
    return g_next_asid;
}

__attribute__((noinline))
static void proc_get_audit(void *p, uint32_t *auid_out, uint32_t *asid_out, uint64_t *flags_out) {
    uint32_t auid = DEFAULT_AUID;
    uint32_t asid = audit_read_proc_cred_asid(p);
    uint64_t flags = (asid == INITIAL_ASID) ? 1ull : 0ull;
    uint64_t daif = audit_lock_acquire();
    struct asid_session *s = audit_find_session_locked(asid);
    if (s) {
        auid = s->aia.ai_auid;
        flags = s->aia.ai_flags;
    }
    audit_lock_release(daif);
    if (auid_out) *auid_out = auid;
    if (asid_out) *asid_out = asid;
    if (flags_out) *flags_out = flags;
}

__attribute__((noinline))
static int audit_lookup_pid_info(void *p, uint32_t target_pid, uint32_t *auid_out, uint32_t *asid_out, uint64_t *flags_out) {
    if (target_pid == proc_read_pid(p)) {
        proc_get_audit(p, auid_out, asid_out, flags_out);
        return 0;
    }
    void *tp = k_proc_find((int)target_pid);
    if (!tp) return ESRCH;
    proc_get_audit(tp, auid_out, asid_out, flags_out);
    k_proc_rele(tp);
    return 0;
}

struct audit_cred_update_block {
    uint64_t isa;
    uint64_t flags;
    void    *invoke;
    uint64_t desc;
    void    *aia_ptr;
};

static int audit_cred_set_aia_cb(struct audit_cred_update_block *blk, void *old_cred, void *temp_cred) {
    (void)old_cred;
    if (!blk || !blk->aia_ptr || !temp_cred) return 0;
    void **slot = (void **)((uint8_t *)temp_cred + 0x80u);
    if (*slot == blk->aia_ptr) return 0;
    *slot = blk->aia_ptr;
    return 1;
}

__attribute__((noinline))
static void *audit_get_session_aia(uint32_t asid) {
    audit_ensure_table();
    void *evicted = (void *)0;
    uint64_t daif = audit_lock_acquire();
    struct asid_session *s = audit_get_or_alloc_session_locked(asid, &evicted);
    void *aia = &s->aia;
    audit_lock_release(daif);
    if (evicted) ipc_port_release_send(evicted);
    return aia;
}

/*
 * Populate real macOS CONFIG_AUDIT ucred->cr_audit.as_aia_p (+0x80) via XNU's
 * native ZALLOC_RO-safe _kauth_cred_proc_update(). Because _kauth_cred_create,
 * _kauth_cred_ro_hash, _kauth_cred_alloc, _set_security_token, and ported kexts
 * (smbfs, Sandbox, Quarantine) already preserve and read ucred+0x80 natively,
 * every child process inherits exact per-session auid/asid/flags automatically.
 */
__attribute__((noinline))
static void audit_sync_proc_cred(void *p, uint32_t asid, uint32_t update_flags) {
    if (!p) return;
    void *aia = audit_get_session_aia(asid);
    struct audit_cred_update_block blk;
    blk.isa = 0;
    blk.flags = 0x40000000ULL;
    blk.invoke = sign_ia_addr((void *)&audit_cred_set_aia_cb, &blk.invoke);
    blk.desc = 0;
    blk.aia_ptr = aia;
    kauth_cred_proc_update(p, update_flags, &blk);
}

/* #350 audit(void *record, int length) */
int cave_audit(void *p, void *uap, int32_t *retval) {
    (void)p; (void)uap;
    retval[0] = 0;
    return 0;
}

/* #351 auditon(int cmd, void *data, int length) */
int cave_auditon(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t cmd   = (uint32_t)args[0];
    uint64_t u_ptr = args[1];
    uint32_t u_len = (uint32_t)args[2];

    if (cmd == A_GETSINFO_ADDR) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(struct auditinfo_addr_k)) return EINVAL;
        struct auditinfo_addr_k info;
        int err = copyin(u_ptr, &info, sizeof(info));
        if (err) return err;
        uint32_t req_asid = info.ai_asid;
        if (req_asid == 0xffffffffu) return EINVAL;
        if (req_asid == 0u) req_asid = audit_read_proc_cred_asid(p);
        uint64_t daif = audit_lock_acquire();
        struct asid_session *s = audit_find_session_locked(req_asid);
        uint32_t auid = DEFAULT_AUID;
        uint64_t flags = (req_asid == INITIAL_ASID) ? 1ull : 0ull;
        if (s) {
            auid = s->aia.ai_auid;
            flags = s->aia.ai_flags;
        }
        audit_lock_release(daif);
        audit_fill_aia(&info, req_asid, auid, flags);
        err = copyout(&info, u_ptr, sizeof(info));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETSFLAGS) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(uint64_t)) return EINVAL;
        uint64_t flags = 0;
        proc_get_audit(p, (uint32_t *)0, (uint32_t *)0, &flags);
        int err = copyout(&flags, u_ptr, sizeof(flags));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_SETSFLAGS) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(uint64_t)) return EINVAL;
        uint64_t flags = 0;
        int err = copyin(u_ptr, &flags, sizeof(flags));
        if (err) return err;
        audit_ensure_table();
        void *evicted = (void *)0;
        uint32_t asid = audit_read_proc_cred_asid(p);
        uint64_t daif = audit_lock_acquire();
        struct asid_session *s = audit_get_or_alloc_session_locked(asid, &evicted);
        s->aia.ai_flags = flags;
        struct auditinfo_addr_k snap;
        audit_fill_aia(&snap, s->aia.ai_asid, s->aia.ai_auid, s->aia.ai_flags);
        audit_lock_release(daif);
        if (evicted) ipc_port_release_send(evicted);
        audit_sync_proc_cred(p, asid, 0u);
        cave_auditsdev_notify(AUE_SESSION_UPDATE, &snap, p);
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETPINFO_ADDR) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(struct auditpinfo_addr_k)) return EINVAL;
        struct auditpinfo_addr_k pi;
        int err = copyin(u_ptr, &pi, sizeof(pi));
        if (err) return err;
        uint32_t target_pid = pi.ap_pid;
        uint32_t asid = 0, auid = 0;
        uint64_t flags = 0;
        err = audit_lookup_pid_info(p, target_pid, &auid, &asid, &flags);
        if (err) return err;
        for (uint64_t i = 0; i < sizeof(pi); i++) ((uint8_t *)&pi)[i] = 0;
        pi.ap_pid = target_pid;
        pi.ap_auid = auid;
        pi.at_type = 4;
        pi.ap_asid = asid;
        pi.ap_flags = flags;
        err = copyout(&pi, u_ptr, sizeof(pi));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETPINFO) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(struct auditpinfo_k)) return EINVAL;
        struct auditpinfo_k pi;
        int err = copyin(u_ptr, &pi, sizeof(pi));
        if (err) return err;
        uint32_t target_pid = pi.ap_pid;
        uint32_t asid = 0, auid = 0;
        err = audit_lookup_pid_info(p, target_pid, &auid, &asid, (uint64_t *)0);
        if (err) return err;
        for (uint64_t i = 0; i < sizeof(pi); i++) ((uint8_t *)&pi)[i] = 0;
        pi.ap_pid = target_pid;
        pi.ap_auid = auid;
        pi.ap_asid = asid;
        err = copyout(&pi, u_ptr, sizeof(pi));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETCOND || cmd == A_OLDGETCOND) {
        if (u_ptr && u_len >= sizeof(uint32_t)) {
            uint32_t cond = AUC_NOAUDIT;
            int err = copyout(&cond, u_ptr, sizeof(cond));
            if (err) return err;
        }
        retval[0] = 0;
        return 0;
    }

    retval[0] = 0;
    return 0;
}

/* #353 getauid(au_id_t *auid) */
int cave_getauid(void *p, void *uap, int32_t *retval) {
    uint64_t u_ptr = *(const uint64_t *)uap;
    uint32_t auid = DEFAULT_AUID;
    proc_get_audit(p, &auid, (uint32_t *)0, (uint64_t *)0);
    if (!u_ptr) return EFAULT;
    int err = copyout(&auid, u_ptr, sizeof(auid));
    if (err) return err;
    retval[0] = 0;
    return 0;
}

/* #354 setauid(au_id_t *auid) */
int cave_setauid(void *p, void *uap, int32_t *retval) {
    uint64_t u_ptr = *(const uint64_t *)uap;
    uint32_t auid = 0;
    if (!u_ptr) return EFAULT;
    int err = copyin(u_ptr, &auid, sizeof(auid));
    if (err) return err;
    audit_ensure_table();
    void *evicted = (void *)0;
    uint32_t asid = audit_read_proc_cred_asid(p);
    uint64_t daif = audit_lock_acquire();
    struct asid_session *s = audit_get_or_alloc_session_locked(asid, &evicted);
    s->aia.ai_auid = auid;
    struct auditinfo_addr_k snap;
    audit_fill_aia(&snap, s->aia.ai_asid, s->aia.ai_auid, s->aia.ai_flags);
    audit_lock_release(daif);
    if (evicted) ipc_port_release_send(evicted);
    audit_sync_proc_cred(p, asid, 2u);
    cave_auditsdev_notify(AUE_SESSION_UPDATE, &snap, p);
    retval[0] = 0;
    return 0;
}

/* #357 getaudit_addr(struct auditinfo_addr *auditinfo_addr, u_int length) */
int cave_getaudit_addr(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint64_t u_ptr = args[0];
    uint32_t u_len = (uint32_t)args[1];
    if (!u_ptr) return EFAULT;
    if (u_len < sizeof(struct auditinfo_addr_k)) return EINVAL;

    uint32_t auid = DEFAULT_AUID, asid = INITIAL_ASID;
    uint64_t flags = 0;
    proc_get_audit(p, &auid, &asid, &flags);

    struct auditinfo_addr_k info;
    audit_fill_aia(&info, asid, auid, flags);

    int err = copyout(&info, u_ptr, sizeof(info));
    if (err) return err;
    retval[0] = 0;
    return 0;
}

/* #358 setaudit_addr(struct auditinfo_addr *auditinfo_addr, u_int length) */
int cave_setaudit_addr(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint64_t u_ptr = args[0];
    uint32_t u_len = (uint32_t)args[1];
    if (!u_ptr) return EFAULT;
    if (u_len < sizeof(struct auditinfo_addr_k)) return EINVAL;

    struct auditinfo_addr_k info;
    int err = copyin(u_ptr, &info, sizeof(info));
    if (err) return err;
    audit_ensure_table();
    uint64_t daif = audit_lock_acquire();
    uint32_t assigned_asid = info.ai_asid;
    int is_new = 0;
    if (assigned_asid == 0xffffffffu || assigned_asid == 0u) {
        /* AU_ASSIGN_ASID (-1) or 0 MUST allocate a fresh unique session ID and
         * write it back to userspace so launchd & SessionCreate record the real ASID! */
        assigned_asid = audit_alloc_asid_locked();
        info.ai_asid = assigned_asid;
        is_new = 1;
    } else if (!audit_find_session_locked(assigned_asid)) {
        is_new = 1;
    }
    void *evicted = (void *)0;
    struct asid_session *sess = audit_get_or_alloc_session_locked(assigned_asid, &evicted);
    sess->aia.ai_auid = info.ai_auid;
    sess->aia.ai_flags = info.ai_flags;
    struct auditinfo_addr_k snap;
    audit_fill_aia(&snap, sess->aia.ai_asid, sess->aia.ai_auid, sess->aia.ai_flags);
    audit_lock_release(daif);
    if (evicted) ipc_port_release_send(evicted);

    /* Copy back updated auditinfo_addr_t (critical for AU_ASSIGN_ASID callers like launchd!) */
    err = copyout(&info, u_ptr, sizeof(info));
    if (err) return err;

    audit_sync_proc_cred(p, assigned_asid, 2u);
    cave_auditsdev_notify(is_new ? AUE_SESSION_START : AUE_SESSION_UPDATE, &snap, p);
    retval[0] = 0;
    return 0;
}

/* #359 auditctl(char *path) */
int cave_auditctl(void *p, void *uap, int32_t *retval) {
    (void)p; (void)uap;
    retval[0] = 0;
    return 0;
}

/* #428 audit_session_self(void) -> returns a real Mach send right for caller's ASID */
int cave_audit_session_self(void *p, void *uap, int32_t *retval) {
    (void)uap;
    uint32_t asid = INITIAL_ASID;
    proc_get_audit(p, (uint32_t *)0, &asid, (uint64_t *)0);
    uint32_t name = audit_copyout_asid_port(p, asid);
    retval[0] = (int32_t)name;
    return 0;
}

/* #429 audit_session_join(mach_port_name_t port) -> joins real session port & returns ASID */
int cave_audit_session_join(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t portname = (uint32_t)args[0];
    uint32_t target_asid = 0;

    void *space = proc_get_ipc_space(p);
    if (space && portname && portname != 0xffffffffu) {
        void *kport = (void *)0;
        if (ipc_kobject_copyin(space, portname, 0xffu, &kport) == 0 && kport && kport != (void *)-1) {
            target_asid = audit_lookup_asid_by_port(kport);
            ipc_port_release_send(kport);
        }
    }
    if (!target_asid && portname >= INITIAL_ASID && portname < INITIAL_ASID + 0x100000u) {
        target_asid = portname;
    }

    uint32_t asid = target_asid ? target_asid : audit_read_proc_cred_asid(p);
    audit_sync_proc_cred(p, asid, 2u);
    retval[0] = (int32_t)asid;
    return 0;
}

void cave_pspa_apply_au_session(void *child_task, void *kport) {
    uint32_t target_asid = 0;
    if (kport && kport != (void *)-1) {
        target_asid = audit_lookup_asid_by_port(kport);
        ipc_port_release_send(kport);
    }
    if (target_asid && child_task) {
        /* Populate child_proc's real ucred->cr_audit.as_aia_p (flags=0: do NOT call
         * _set_security_token mid-posix_spawn; exec commits tokens right afterward
         * reading ucred->cr_audit.as_aia_p natively). */
        char *child_proc = (char *)child_task - 0x768;
        if ((*(const uint8_t *)(child_proc + 0x448)) & 2u) {
            audit_sync_proc_cred(child_proc, target_asid, 0u);
        }
    }
}

__attribute__((naked)) void pspa_validate_2_trampoline(void) {
    __asm__ volatile(
        "cmp  w12, #3\n"
        "b.ne 1f\n"
        "b    pspa_validate_3\n"
        "1:\n"
        "cmp  w12, #2\n"
        "b.ne 2f\n"
        "b    pspa_validate_next\n"
        "2:\n"
        "b    pspa_validate_err\n"
    );
}

__attribute__((naked)) void pspa_apply_2_trampoline(void) {
    __asm__ volatile(
        "cmp  w8, #3\n"
        "b.ne 1f\n"
        "b    pspa_apply_3\n"
        "1:\n"
        "cmp  w8, #2\n"
        "b.eq 2f\n"
        "b    pspa_apply_err\n"
        "2:\n"
        "ldr  x1, [sp, #8]\n"
        "mov  x0, x20\n"
        "stp  x29, x30, [sp, #-16]!\n"
        "bl   cave_pspa_apply_au_session\n"
        "ldp  x29, x30, [sp], #16\n"
        "b    pspa_apply_next\n"
    );
}

uint64_t proc_get_auid_asid_for_token(void *p) {
    uint32_t auid = DEFAULT_AUID;
    uint32_t asid = INITIAL_ASID;
    proc_get_audit(p, &auid, &asid, (uint64_t *)0);
    return ((uint64_t)auid << 32) | (uint64_t)asid;
}

/*
 * Hook set_security_token_task_internal at `ldr w8, [sp, #4]; stp w8, w21, [sp, #0x28]`
 * so task->audit_token.val[0] (auid) and val[6] (asid) — used by Mach IPC trailers,
 * securityd, tccd, and launchservicesd — always match getaudit_addr() (e.g. auid=501,
 * asid=100001+ for Aqua sessions, or DEFAULT_AUID/100000 for root daemons).
 * Preserves x0, x1, x2, x3, x19-x30 across C helper call; w9/w10 are dead at resume.
 */
__attribute__((naked)) void audit_token_asid_trampoline(void) {
    __asm__ volatile(
        "ldr  w8, [sp, #4]\n"
        "cbnz w8, 1f\n"
        "stp  x0, x1, [sp, #-0x30]!\n"
        "stp  x2, x3, [sp, #0x10]\n"
        "stp  x29, x30, [sp, #0x20]\n"
        "mov  x0, x19\n"
        "bl   proc_get_auid_asid_for_token\n"
        "mov  w8, w0\n"
        "lsr  x9, x0, #32\n"
        "ldp  x29, x30, [sp, #0x20]\n"
        "ldp  x2, x3, [sp, #0x10]\n"
        "ldp  x0, x1, [sp], #0x30\n"
        "ldr  w10, [sp, #0x10]\n"
        "cmn  w10, #1\n"
        "b.ne 1f\n"
        "str  w9, [sp, #0x10]\n"
        "1:\n"
        "b    audit_token_asid_resume\n"
    );
}

/* #432 audit_session_port(au_asid_t asid, mach_port_name_t *portnamep)
 * Copies out a real Mach send right for `asid` into the caller's IPC space so
 * authd, loginwindow, SecurityAgent, and LaunchServices can pass session ports over XPC.
 */
int cave_audit_session_port(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t req_asid = (uint32_t)args[0];
    uint64_t u_portnamep = args[1];
    if (!u_portnamep) return EFAULT;
    if (req_asid == 0u || req_asid == 0xffffffffu) {
        proc_get_audit(p, (uint32_t *)0, &req_asid, (uint64_t *)0);
    }
    uint32_t name = audit_copyout_asid_port(p, req_asid);
    if (!name || name == 0xffffffffu) return 3; /* ESRCH */
    int err = copyout(&name, u_portnamep, sizeof(name));
    if (err) return err;
    retval[0] = 0;
    return 0;
}

/* #483 csrctl moved to kernel_caves/xnu_parity_cave.c to stay inside the 12 KB gap. */

/* ============================================================================
 * S_ISUID / S_ISGID credential elevation for exec_handle_sugid
 *
 * Mirrors macOS exec_handle_sugid callbacks byte-for-byte.
 * iPadOS compiles out CONFIG_SETUID so sudo/su/login/passwd never elevate.
 * ============================================================================ */

#define KAUTH_UID_NONE 0xffffff9bu /* (uid_t)-101 */

struct cred_update_block {
    uint64_t isa;
    uint64_t flags;
    void *invoke;
    uint64_t desc;
    void *imgp;
};

static int sugid_setuid_cb(struct cred_update_block *blk, void *old_cred, void *new_cred) {
    (void)old_cred;
    char *vattr = *(char **)((char *)blk->imgp + 0x30);
    uint32_t uid = *(uint32_t *)(vattr + 0x44);
    int changed = 0;
    if (uid != KAUTH_UID_NONE) {
        uint32_t *cr_uid = (uint32_t *)((char *)new_cred + 0x18);
        uint32_t *cr_svuid = (uint32_t *)((char *)new_cred + 0x20);
        if (*cr_uid != uid) {
            *cr_uid = uid;
            changed = 1;
        }
        if (*cr_svuid != uid) {
            *cr_svuid = uid;
            changed = 1;
        }
    }
    uint32_t *cr_gmuid = (uint32_t *)((char *)new_cred + 0x70);
    uint32_t *cr_flags = (uint32_t *)((char *)new_cred + 0x74);
    if (*cr_gmuid != KAUTH_UID_NONE) {
        *cr_gmuid = KAUTH_UID_NONE;
        *cr_flags |= 1u; /* CRF_NOMEMBERD */
        changed = 1;
    }
    return changed;
}

static int sugid_setgid_cb(struct cred_update_block *blk, void *old_cred, void *new_cred) {
    (void)old_cred;
    char *vattr = *(char **)((char *)blk->imgp + 0x30);
    uint32_t gid = *(uint32_t *)(vattr + 0x48);
    if (gid == KAUTH_UID_NONE) return 0;

    int changed = 0;
    uint32_t *groups = (uint32_t *)((char *)new_cred + 0x28);
    uint32_t cur = groups[0];
    if (cur != gid) {
        uint16_t ngroups = *(uint16_t *)((char *)new_cred + 0x24);
        int found = 0;
        for (uint16_t i = 1; i < ngroups; i++) {
            if (groups[i] == gid) {
                groups[i] = cur;
                groups[0] = gid;
                found = 1;
                break;
            }
        }
        if (!found) {
            groups[0] = gid;
            *(uint32_t *)((char *)new_cred + 0x70) = KAUTH_UID_NONE;
            *(uint32_t *)((char *)new_cred + 0x74) |= 1u;
        }
        changed = 1;
    }
    uint32_t *cr_svgid = (uint32_t *)((char *)new_cred + 0x6c);
    if (*cr_svgid != gid) {
        *cr_svgid = gid;
        changed = 1;
    }
    return changed;
}

void exec_apply_sugid(void *proc, void *imgp) {
    char *vattr = *(char **)((char *)imgp + 0x30);
    if (!vattr) return;
    uint16_t mode = *(uint16_t *)(vattr + 0x4c);
    if (mode & 0x0800u) { /* S_ISUID */
        struct cred_update_block blk;
        blk.isa = 0;
        blk.flags = 0x40000000ULL;
        blk.invoke = sign_ia_addr((void *)&sugid_setuid_cb, &blk.invoke);
        blk.desc = 0;
        blk.imgp = imgp;
        kauth_cred_proc_update(proc, 0, &blk);
    }
    if (mode & 0x0400u) { /* S_ISGID */
        struct cred_update_block blk;
        blk.isa = 0;
        blk.flags = 0x40000000ULL;
        blk.invoke = sign_ia_addr((void *)&sugid_setgid_cb, &blk.invoke);
        blk.desc = 0;
        blk.imgp = imgp;
        kauth_cred_proc_update(proc, 0, &blk);
    }
}

/*
 * Entered by B from exec_handle_sugid at the displaced `cbz w0, ret_zero`:
 *   w0  = mac_label_changed
 *   x19 = proc
 *   x20 = imgp
 */
__attribute__((naked)) void exec_apply_sugid_trampoline(void) {
    __asm__ volatile(
        "str  x0, [sp, #-16]!\n"
        "mov  x0, x19\n"
        "mov  x1, x20\n"
        "bl   exec_apply_sugid\n"
        "ldr  x0, [sp], #16\n"
        "cbnz w0, 1f\n"
        "b    exec_sugid_ret_zero\n"
        "1:\n"
        "b    exec_sugid_ret_nonzero\n"
    );
}

/* ============================================================================
 * APFS DT_get_fstab_entries `vol.fs_spec` override
 *
 * Entered by B from DT_get_fstab_entries at displaced `mov x27, #0`:
 *   x27       = DT fstab child entry
 *   x28       = struct fstab_entry * (fs_spec[0x20] at +0, fs_role at +0xe8)
 *   [sp+#0x56]= u16 vol.fs_role just read
 *
 * If DT entry has `vol.fs_spec`, copy it directly into [x28], record fs_role,
 * zero x27 (preventing OSObject release), and jump to apfs_fstab_ready.
 * Otherwise fall back transparently to normal vol.fs_role lookup.
 * ============================================================================ */
__attribute__((used)) static const char k_vol_fs_spec[] = "vol.fs_spec";

__attribute__((naked)) void apfs_fstab_fs_spec_trampoline(void) {
    __asm__ volatile(
        "mov  x0, x27\n"
        "adrp x1, k_vol_fs_spec\n"
        "add  x1, x1, :lo12:k_vol_fs_spec\n"
        "mov  x2, x28\n"
        "mov  w3, #0x20\n"
        "bl   apfs_dt_get_property\n"
        "cbnz w0, 1f\n"
        "ldrh w25, [sp, #0x56]\n"
        "str  w25, [x28, #0xe8]\n"
        "mov  x27, #0\n"
        "b    apfs_fstab_ready\n"
        "1:\n"
        "mov  x27, #0\n"
        "b    apfs_fstab_role_fallback\n"
    );
}

/* ============================================================================
 * IOKit OSMetaClassBase::metaCast alias ("IOAccelerator" -> IOAcceleratorES)
 *
 * Hooked at the displaced `cbz x22, miss` after sAllClassesDict lookup & unlock:
 *   x22 = found OSMetaClass* (NULL on miss)
 *   x19 = OSSymbol* requested class name
 *
 * Calls OSSymbol::getCStringNoCopy() via its PAC-authenticated vtable slot (+0xa8,
 * discriminator 0x2987) and returns &IOAcceleratorES::gMetaClass when equal to
 * "IOAccelerator". Zero overhead on the fast (x22 != NULL) path.
 * ============================================================================ */

static const char *ossymbol_cstr(void *sym) {
    if (!sym) return (const char *)0;
    const char *res;
    __asm__ volatile(
        "ldr   x16, [%1]\n"
        "mov   x17, %1\n"
        "movk  x17, #0xcda1, lsl #48\n"
        "autda x16, x17\n"
        "ldr   x8, [x16, #0xa8]!\n"
        "mov   x0, %1\n"
        "movk  x16, #0x2987, lsl #48\n"
        "blraa x8, x16\n"
        "mov   %0, x0\n"
        : "=r"(res)
        : "r"(sym)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "memory"
    );
    return res;
}

static int k_streq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}

static const char k_ioaccel[] = "IOAccelerator";

void *iokit_metacast_alias_lookup(void *sym) {
    if (!sym) return (void *)0;
    const char *s = ossymbol_cstr(sym);
    if (k_streq(s, k_ioaccel)) {
        return (void *)ioaccelerator_es_metaclass;
    }
    return (void *)0;
}

#define DEFINE_METACAST_TRAMP(N) \
__attribute__((naked)) void metacast_##N##_trampoline(void) { \
    __asm__ volatile( \
        "cbz  x22, 1f\n" \
        "b    metacast_" #N "_found\n" \
        "1:\n" \
        "mov  x0, x19\n" \
        "bl   iokit_metacast_alias_lookup\n" \
        "mov  x22, x0\n" \
        "cbz  x22, 2f\n" \
        "b    metacast_" #N "_found\n" \
        "2:\n" \
        "b    metacast_" #N "_miss\n" \
    ); \
}

DEFINE_METACAST_TRAMP(0)
DEFINE_METACAST_TRAMP(1)
DEFINE_METACAST_TRAMP(2)
DEFINE_METACAST_TRAMP(3)

/*
 * Hook OSMetaClass::applyToInstancesOfClassName(const OSSymbol *sym, ...)
 * right after sAllClassesDict->getObject(x22). IOService::getMatchingServices
 * calls this for IOServiceMatching("IOAccelerator") (used by Metal.framework).
 */
__attribute__((naked)) void apply_instances_alias_trampoline(void) {
    __asm__ volatile(
        "cbz  x0, 1f\n"
        "b    apply_instances_found\n"
        "1:\n"
        "mov  x0, x22\n"
        "bl   iokit_metacast_alias_lookup\n"
        "cbz  x0, 2f\n"
        "b    apply_instances_found\n"
        "2:\n"
        "b    apply_instances_miss\n"
    );
}

/*
 * Hook OSMetaClass::getMetaClassWithName(const OSSymbol *sym) right after
 * sAllClassesDict->getObject(x20), restoring the overwritten `ldr x8, [x21, #0xbd0]`.
 */
__attribute__((naked)) void get_metaclass_alias_trampoline(void) {
    __asm__ volatile(
        "cbnz x0, 1f\n"
        "mov  x0, x20\n"
        "bl   iokit_metacast_alias_lookup\n"
        "1:\n"
        "ldr  x8, [x21, #0xbd0]\n"
        "b    get_metaclass_resume\n"
    );
}

/* ============================================================================
 * In-kernel System V Semaphores (#254 semctl, #255 semget, #256 semop)
 *
 * Works across all processes including App Sandbox & Hardened Runtime without
 * touching /tmp or DYLD_INSERT_LIBRARIES. Uses atomic spinlock for state table
 * and XNU bsd_sleep0/bsd_wakeup for blocking semop() waits.
 * ============================================================================ */

#define SYSV_MAX_SETS  16
#define SYSV_MAX_NSEMS 16
#define SYSV_ID_BASE   0x00010000

#define IPC_PRIVATE 0
#define IPC_CREAT   001000
#define IPC_EXCL    002000
#define IPC_NOWAIT  004000
#define IPC_RMID    0
#define IPC_SET     1
#define IPC_STAT    2

#define GETNCNT 3
#define GETPID  4
#define GETVAL  5
#define GETALL  6
#define GETZCNT 7
#define SETVAL  8
#define SETALL  9

struct sembuf_k {
    uint16_t sem_num;
    int16_t  sem_op;
    int16_t  sem_flg;
};

/* Matches Darwin arm64e `struct semid_ds` (sizeof == 72 = 18 x uint32_t, #pragma pack(4)):
 *   ds[0..3] (+0..12): sem_perm.{uid, gid, cuid, cgid}
 *   ds[4]    (+16):    sem_perm.mode (low 16) | sem_perm._seq (high 16)
 *   ds[5]    (+20):    sem_perm._key
 *   ds[6]    (+24):    sem_base (0)
 *   ds[7]    (+28):    sem_nsems (low 16)
 *   ds[8..9] (+32):    sem_otime (int64)
 *   ds[11..12] (+44):  sem_ctime (int64, 4-byte aligned)
 */
struct sysv_sem_set {
    uint8_t  used;
    uint8_t  nsems;
    uint16_t mode;
    int32_t  key;
    int32_t  semid;
    uint32_t gen;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    uint16_t vals[SYSV_MAX_NSEMS];
    int32_t  last_pid[SYSV_MAX_NSEMS];
    uint16_t ncnt[SYSV_MAX_NSEMS];
    uint16_t zcnt[SYSV_MAX_NSEMS];
};

static volatile uint32_t g_sem_lock;
static uint32_t g_sem_next_seq;
static struct sysv_sem_set g_sem_sets[SYSV_MAX_SETS];
static const char k_sem_wmsg[] = "sysvsem";

__attribute__((noinline))
static uint64_t sem_lock(void) {
    uint64_t daif;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_sem_lock, 1u, __ATOMIC_ACQUIRE) != 0) {
        __asm__ volatile("yield");
    }
    return daif;
}

__attribute__((noinline))
static void sem_unlock(uint64_t daif) {
    __atomic_store_n(&g_sem_lock, 0u, __ATOMIC_RELEASE);
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static struct sysv_sem_set *sem_find_by_id(int32_t semid) {
    for (int i = 0; i < SYSV_MAX_SETS; i++) {
        if (g_sem_sets[i].used && g_sem_sets[i].semid == semid) {
            return &g_sem_sets[i];
        }
    }
    return (struct sysv_sem_set *)0;
}

static int32_t proc_pid_of(void *p) {
    if (!p) return 0;
    return *(const int32_t *)((const char *)p + 0x60);
}

/* #255 semget(key_t key, int nsems, int semflg) */
int cave_semget(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t key = (int32_t)args[0];
    int32_t nsems = (int32_t)args[1];
    int32_t semflg = (int32_t)args[2];

    if (nsems < 0 || nsems > SYSV_MAX_NSEMS) return EINVAL;

    const uint8_t *cr = p ? (const uint8_t *)proc_ucred(p) : (const uint8_t *)0;
    uint32_t uid = cr ? *(const uint32_t *)(cr + 0x18) : 0u;
    uint32_t gid = cr ? *(const uint32_t *)(cr + 0x28) : 0u;

    uint64_t daif = sem_lock();
    if (key != IPC_PRIVATE) {
        for (int i = 0; i < SYSV_MAX_SETS; i++) {
            if (g_sem_sets[i].used && g_sem_sets[i].key == key) {
                if ((semflg & (IPC_CREAT | IPC_EXCL)) == (IPC_CREAT | IPC_EXCL)) {
                    sem_unlock(daif);
                    return EEXIST;
                }
                if (nsems > 0 && nsems > g_sem_sets[i].nsems) {
                    sem_unlock(daif);
                    return EINVAL;
                }
                retval[0] = g_sem_sets[i].semid;
                sem_unlock(daif);
                return 0;
            }
        }
        if (!(semflg & IPC_CREAT)) {
            sem_unlock(daif);
            return ENOENT;
        }
    }
    if (nsems <= 0) {
        sem_unlock(daif);
        return EINVAL;
    }

    int slot = -1;
    for (int i = 0; i < SYSV_MAX_SETS; i++) {
        if (!g_sem_sets[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        sem_unlock(daif);
        return ENOSPC;
    }

    struct sysv_sem_set *s = &g_sem_sets[slot];
    g_sem_next_seq++;
    s->used = 1;
    s->nsems = (uint8_t)nsems;
    s->mode = (uint16_t)(semflg & 0777);
    s->key = key;
    s->gen = g_sem_next_seq;
    s->uid = uid;
    s->gid = gid;
    s->cuid = uid;
    s->cgid = gid;
    s->semid = SYSV_ID_BASE + ((int32_t)(g_sem_next_seq & 0x7fff) << 8) + slot;
    for (int j = 0; j < SYSV_MAX_NSEMS; j++) {
        s->vals[j] = 0;
        s->last_pid[j] = 0;
        s->ncnt[j] = 0;
        s->zcnt[j] = 0;
    }
    retval[0] = s->semid;
    sem_unlock(daif);
    return 0;
}

/* #254 semctl(int semid, int semnum, int cmd, union semun arg) */
int cave_semctl(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t semid = (int32_t)args[0];
    int32_t semnum = (int32_t)args[1];
    int32_t cmd = (int32_t)args[2];
    uint64_t arg = args[3];
    int32_t pid = proc_pid_of(p);

    uint64_t daif = sem_lock();
    struct sysv_sem_set *s = sem_find_by_id(semid);
    if (!s) {
        sem_unlock(daif);
        return EINVAL;
    }

    switch (cmd) {
    case IPC_RMID:
        s->used = 0;
        s->gen++;
        sem_unlock(daif);
        bsd_wakeup((void *)s);
        retval[0] = 0;
        return 0;

    case GETVAL:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(daif); return EINVAL; }
        retval[0] = s->vals[semnum];
        sem_unlock(daif);
        return 0;

    case SETVAL: {
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(daif); return EINVAL; }
        int32_t val = (int32_t)arg;
        if (val < 0 || val > 32767) { sem_unlock(daif); return ERANGE; }
        s->vals[semnum] = (uint16_t)val;
        s->last_pid[semnum] = pid;
        sem_unlock(daif);
        bsd_wakeup((void *)s);
        retval[0] = 0;
        return 0;
    }

    case GETPID:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(daif); return EINVAL; }
        retval[0] = s->last_pid[semnum];
        sem_unlock(daif);
        return 0;

    case GETNCNT:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(daif); return EINVAL; }
        retval[0] = (int32_t)s->ncnt[semnum];
        sem_unlock(daif);
        return 0;

    case GETZCNT:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(daif); return EINVAL; }
        retval[0] = (int32_t)s->zcnt[semnum];
        sem_unlock(daif);
        return 0;

    case GETALL: {
        uint16_t tmp[SYSV_MAX_NSEMS];
        int n = s->nsems;
        for (int i = 0; i < n; i++) tmp[i] = (uint16_t)s->vals[i];
        sem_unlock(daif);
        if (!arg) return EFAULT;
        int err = copyout(tmp, arg, (uint64_t)n * sizeof(uint16_t));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    case SETALL: {
        int n = s->nsems;
        sem_unlock(daif);
        if (!arg) return EFAULT;
        uint16_t tmp[SYSV_MAX_NSEMS];
        int err = copyin(arg, tmp, (uint64_t)n * sizeof(uint16_t));
        if (err) return err;
        daif = sem_lock();
        s = sem_find_by_id(semid);
        if (!s) { sem_unlock(daif); return EIDRM; }
        int cnt = (n < s->nsems) ? n : s->nsems;
        for (int i = 0; i < cnt; i++) {
            if (tmp[i] > 32767) { sem_unlock(daif); return ERANGE; }
        }
        for (int i = 0; i < cnt; i++) {
            s->vals[i] = tmp[i];
            s->last_pid[i] = pid;
        }
        sem_unlock(daif);
        bsd_wakeup((void *)s);
        retval[0] = 0;
        return 0;
    }

    case IPC_STAT: {
        uint32_t ds[18];
        for (int i = 0; i < 18; i++) ds[i] = 0;
        ds[0] = s->uid;
        ds[1] = s->gid;
        ds[2] = s->cuid;
        ds[3] = s->cgid;
        ds[4] = (uint32_t)s->mode | ((s->gen & 0xffffu) << 16);
        ds[5] = (uint32_t)s->key;
        ds[7] = (uint32_t)s->nsems;
        sem_unlock(daif);
        if (!arg) return EFAULT;
        int err = copyout(ds, arg, sizeof(ds));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    case IPC_SET: {
        sem_unlock(daif);
        if (!arg) return EFAULT;
        uint32_t ds[18];
        int err = copyin(arg, ds, sizeof(ds));
        if (err) return err;
        daif = sem_lock();
        s = sem_find_by_id(semid);
        if (!s) { sem_unlock(daif); return EIDRM; }
        s->uid = ds[0];
        s->gid = ds[1];
        s->mode = (uint16_t)(ds[4] & 0777u);
        sem_unlock(daif);
        retval[0] = 0;
        return 0;
    }

    default:
        sem_unlock(daif);
        return EINVAL;
    }
}

/* #256 semop(int semid, struct sembuf *sops, size_t nsops) */
int cave_semop(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t semid = (int32_t)args[0];
    uint64_t u_sops = args[1];
    uint64_t nsops = args[2];
    int32_t pid = proc_pid_of(p);

    if (nsops == 0) { retval[0] = 0; return 0; }
    if (nsops > SYSV_MAX_NSEMS) return EINVAL;
    if (!u_sops) return EFAULT;

    struct sembuf_k ops[SYSV_MAX_NSEMS];
    int err = copyin(u_sops, ops, nsops * sizeof(struct sembuf_k));
    if (err) return err;

    int waited = 0;
    for (;;) {
        uint64_t daif = sem_lock();
        struct sysv_sem_set *s = sem_find_by_id(semid);
        if (!s) {
            sem_unlock(daif);
            return waited ? EIDRM : EINVAL;
        }

        int32_t cur_vals[SYSV_MAX_NSEMS];
        for (int j = 0; j < s->nsems; j++) cur_vals[j] = s->vals[j];
        int block_idx = -1;
        int block_zero = 0;
        for (uint64_t i = 0; i < nsops; i++) {
            uint16_t num = ops[i].sem_num;
            if (num >= s->nsems) { sem_unlock(daif); return EINVAL; }
            int32_t cur = cur_vals[num];
            int16_t op = ops[i].sem_op;
            if (op < 0) {
                if (cur < -op) {
                    if (ops[i].sem_flg & IPC_NOWAIT) { sem_unlock(daif); return EAGAIN; }
                    block_idx = (int)num;
                    block_zero = 0;
                    break;
                }
            } else if (op == 0) {
                if (cur != 0) {
                    if (ops[i].sem_flg & IPC_NOWAIT) { sem_unlock(daif); return EAGAIN; }
                    block_idx = (int)num;
                    block_zero = 1;
                    break;
                }
            } else if (cur + op > 32767) {
                sem_unlock(daif);
                return ERANGE;
            }
            cur_vals[num] = cur + op;
        }

        if (block_idx < 0) {
            /* All operations can proceed atomically */
            int changed = 0;
            for (uint64_t i = 0; i < nsops; i++) {
                uint16_t num = ops[i].sem_num;
                if (ops[i].sem_op != 0) {
                    s->vals[num] = (uint16_t)((int32_t)s->vals[num] + ops[i].sem_op);
                    s->last_pid[num] = pid;
                    changed = 1;
                }
            }
            sem_unlock(daif);
            if (changed) bsd_wakeup((void *)s);
            retval[0] = 0;
            return 0;
        }

        if (block_zero) s->zcnt[block_idx]++;
        else s->ncnt[block_idx]++;
        void *chan = (void *)s;
        sem_unlock(daif);
        waited = 1;
        int serr = bsd_tsleep(chan, PCATCH | PZERO, k_sem_wmsg, 10 /* 100 ms */);

        daif = sem_lock();
        if (s->used && s->semid == semid) {
            if (block_zero && s->zcnt[block_idx] > 0) s->zcnt[block_idx]--;
            if (!block_zero && s->ncnt[block_idx] > 0) s->ncnt[block_idx]--;
        }
        sem_unlock(daif);

        if (serr && serr != EAGAIN) return EINTR;
    }
}

/* Sandbox mpo_policy_syscall trampoline moved to kernel_caves/sandbox_ext_cave.c. */

/* ============================================================================
 * Single-volume CarbonCore PreWarmVolumeCache compatibility for statfs64 (#345)
 *
 * CarbonCore's ___FSNodeStorageGetAndLockCurrentUniverse_block_invoke pre-warms
 * FileIDTree by calling statfs("/") followed by statfs("/System/Volumes/Preboot/").
 * On a single-volume macOS rootfs (/dev/disk1s8), both paths resolve to the
 * same APFS device ID, causing CarbonCore's _FSNode_VolumeMounted to abort with:
 *   "FileIDTree: volume for device id 0x%x already exists."
 * Returning ENOENT for the exact literal path "/System/Volumes/Preboot/" causes
 * CarbonCore to skip the duplicate mount registration while leaving all normal
 * paths under /System/Volumes/Preboot/Cryptexes/... untouched.
 * ============================================================================ */
static const char k_preboot_slash[] = "/System/Volumes/Preboot/";

int statfs64_is_preboot_slash(const void *uap) {
    uint64_t upath = *(const uint64_t *)uap;
    if (!upath) return 0;
    char buf[26];
    if (copyin(upath, buf, 25) != 0) return 0;
    for (int i = 0; i < 25; i++) {
        if (buf[i] != k_preboot_slash[i]) return 0;
    }
    return 1;
}

__attribute__((naked)) void statfs64_preboot_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x0, x1\n"
        "bl   statfs64_is_preboot_slash\n"
        "cbnz w0, 1f\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    statfs64_resume\n"
        "1:\n"
        "ldp  x29, x30, [sp], #48\n"
        "mov  w0, #2\n" /* ENOENT */
        "ret\n"
    );
}

/* ============================================================================
 * Early-boot SIGABRT user-space backtrace mirror on pthread_kill (#328)
 * ============================================================================ */
static const char k_fmt_pkill[]     = "[early-pkill pid=%d] sig=%d pc=0x%llx\n";
static const char k_fmt_uframe[]    = "[early-bt pid=%d] #%d lr=0x%llx\n";

/* Darwin arm64 variadic ABI passes all `...` args on the stack (not x1..x7),
 * whereas kcc.py compiles freestanding C with ELF AAPCS64. Put varargs at [sp]. */
__attribute__((noinline))
static void darwin_printf4(const char *fmt, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    __asm__ volatile(
        "sub  sp, sp, #32\n"
        "stp  %1, %2, [sp]\n"
        "stp  %3, %4, [sp, #16]\n"
        "mov  x0, %0\n"
        "bl   k_printf\n"
        "add  sp, sp, #32\n"
        :
        : "r"(fmt), "r"(a0), "r"(a1), "r"(a2), "r"(a3)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "memory"
    );
}

static inline void darwin_printf3(const char *fmt, uint64_t a0, uint64_t a1, uint64_t a2) {
    darwin_printf4(fmt, a0, a1, a2, 0ULL);
}

static void *current_thread_upcb(void) {
    void *upcb;
    __asm__ volatile(
        "mrs  x8, tpidr_el1\n"
        "add  x9, x8, #0x110\n"
        "ldr  %0, [x9]\n"
        "movk x9, #0x1e91, lsl #48\n"
        "autda %0, x9\n"
        : "=r"(upcb)
        :
        : "x8", "x9"
    );
    return upcb;
}

void diag_log_pthread_kill(void *p, const void *uap) {
    int32_t pid = proc_pid_of(p);
    if (pid < 2 || pid > 120) return;
    const uint64_t *args = (const uint64_t *)uap;
    int sig = (int)(int64_t)args[1];
    if (sig != 6) return;
    char *upcb = (char *)current_thread_upcb();
    uint64_t pc = upcb ? *(const uint64_t *)(upcb + 0x108) : 0;
    uint64_t lr = upcb ? *(const uint64_t *)(upcb + 0xf8) : 0;
    uint64_t fp = upcb ? *(const uint64_t *)(upcb + 0xf0) : 0;
    darwin_printf3(k_fmt_pkill, (uint64_t)(uint32_t)pid, (uint64_t)(uint32_t)sig, pc);
    darwin_printf3(k_fmt_uframe, (uint64_t)(uint32_t)pid, 0, lr & 0x0000007fffffffffULL);
    for (int i = 1; i <= 12 && fp && (fp & 7) == 0; i++) {
        uint64_t frame[2] = {0, 0};
        if (copyin(fp, frame, sizeof(frame)) != 0) break;
        darwin_printf3(k_fmt_uframe, (uint64_t)(uint32_t)pid, (uint64_t)i, frame[1] & 0x0000007fffffffffULL);
        if (frame[0] <= fp) break;
        fp = frame[0];
    }
}

__attribute__((naked)) void pthread_kill_diag_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "bl   diag_log_pthread_kill\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    pthread_kill_resume\n"
    );
}

/* ============================================================================
 * EL0 ARMv8.4 / ARMv8.5 / ARMv8.6 Instruction Emulator + Exception Logger
 *
 * macOS targets Apple Silicon M1+ (ARMv8.5-A) and emits ungated
 * FEAT_DIT (`mrs/msr dit`) and FEAT_SB (`sb`) inside libsystem_platform
 * `_timingsafe_enable_if_supported`, plus occasional FEAT_ECV (`cntvctss_el0`),
 * FEAT_FlagM/2, and FEAT_LRCPC2 (`ldapur*`/`stlur*`) instructions across
 * userland. ARMv8.3-A Apple Silicon (Vortex/Tempest), so those trap to EL1 with
 * ESR_EC=0x00 (UNCATEGORIZED) or ESR_EC=0x18 (MSR_TRAP) and kill daemons like
 * logd with SIGILL.
 *
 * Emulate those instructions cleanly on arm_saved_state64_t (`state->ss_64`),
 * advance pc by 4, and return directly to EL0. For any unemulated EL0 SIGILL
 * or early-boot SIGTRAP, print a rate-limited one-line diagnostic to UART so
 * faulting PCs are visible immediately.
 * ============================================================================ */
static const char k_fmt_sigill[]  = "[user-sigill] ec=0x%x pc=0x%llx lr=0x%llx insn=0x%08x\n";
static const char k_fmt_sigtrap[] = "[user-sigtrap] esr=0x%x pc=0x%llx lr=0x%llx x0=0x%llx\n";
static uint32_t g_sigill_log_cnt;
static uint32_t g_sigtrap_log_cnt;
static uint32_t g_unrec_brk_cnt;

static inline uint64_t ss64_get_x(const char *st, uint32_t r, int is_sp) {
    if (r < 31) return *(const uint64_t *)(st + 0x08u + (uint64_t)r * 8u);
    return is_sp ? *(const uint64_t *)(st + 0x100u) : 0ULL;
}

static inline void ss64_set_x(char *st, uint32_t r, uint64_t val) {
    if (r < 31) *(uint64_t *)(st + 0x08u + (uint64_t)r * 8u) = val;
}

union neon_q {
    uint8_t  b[16];
    uint32_t u32[4];
    uint64_t u64[2];
};

static inline void ns64_read_q(const char *st, uint32_t reg, union neon_q *dst) {
    /* XNU fleh_synchronous saves EL0 q0..q31 at arm_context_t + 0x140 and
     * exception_return restores them from the same slot on eret. */
    const volatile uint64_t *src = (const volatile uint64_t *)(st + 0x140u + (uint64_t)(reg & 31u) * 16u);
    dst->u64[0] = src[0];
    dst->u64[1] = src[1];
}

static inline void ns64_write_q(char *st, uint32_t reg, const union neon_q *src) {
    volatile uint64_t *dst = (volatile uint64_t *)(st + 0x140u + (uint64_t)(reg & 31u) * 16u);
    dst[0] = src->u64[0];
    dst[1] = src->u64[1];
}

extern void ml_sign_thread_state(void *st, uint64_t pc, uint64_t cpsr,
                                 uint64_t lr, uint64_t x16, uint64_t x17);
extern void ml_phys_write_data(uint64_t paddr, uint64_t val_lo, uint64_t val_hi, int size);

/* Translate an EL0 VA for write under the thread's active APRR_EL0 (honors
 * pthread_jit_write_protect_np(0)) and store nbytes (1/2/4/8, not across 4K) via physmap.
 * Interrupts stay off until the store is done: preempted in between, the thread would write
 * to a physical page that may belong to someone else by then. */
static int jit_phys_write(uint64_t va, uint64_t v, int nbytes) {
    uint64_t daif, par;
    __asm__ volatile(
        "mrs %0, daif\n"
        "msr daifset, #3\n"
        "at s1e0w, %2\n"
        "isb\n"
        "mrs %1, par_el1\n"
        : "=&r"(daif), "=&r"(par)
        : "r"(va)
        : "memory"
    );
    if (!(par & 1ULL)) {
        ml_phys_write_data((par & 0x0000FFFFFFFFF000ULL) | (va & 0xFFFULL), v, 0ULL, nbytes);
    }
    __asm__ volatile("msr daif, %0\n" : : "r"(daif) : "memory");
    return (par & 1ULL) ? -1 : 0;
}

/* Needed because __bcopyout() uses EL1 stores under APRR_EL1, where MAP_JIT PTEs are
 * read-only and always fail with EFAULT even when EL0 has write access. */
static int stlur_jit_write(uint64_t addr, uint64_t v, uint64_t nbytes) {
    uint64_t probe = 0;
    if (copyin(addr, &probe, nbytes) != 0) return -1;
    uint64_t clean = addr & 0x00FFFFFFFFFFFFFFULL;
    if (((clean & 0xFFFULL) + nbytes) <= 0x1000ULL) return jit_phys_write(clean, v, (int)nbytes);
    for (uint64_t i = 0; i < nbytes; i++) {
        if (jit_phys_write(clean + i, (v >> (i * 8u)) & 0xFFULL, 1) != 0) return -1;
    }
    return 0;
}

/* Overwrites one instruction of MAP_JIT memory. The page is JIT memory if EL0 may write to it
 * once this thread's APRR mask is switched from "no W" (2) to "no X" (1) for the JIT index, as
 * pthread_jit_write_protect_np(0) does; pages of files stay read-only. Interrupts are off from
 * the translation to the store, which is far shorter than reclaiming a page takes. */
int jit_patch_insn(uint64_t pc, uint32_t insn) {
    uint64_t daif, par, mask;
    __asm__ volatile("mrs %0, daif\nmsr daifset, #3\nmrs %1, S3_4_C15_C2_7\n" : "=r"(daif), "=r"(mask));
    if (((mask >> 24) & 0xFu) != 2u) {
        __asm__ volatile("msr daif, %0\n" : : "r"(daif));
        return 0;
    }
    __asm__ volatile(
        "msr S3_4_C15_C2_7, %1\n"
        "isb\n"
        "at s1e0w, %2\n"
        "isb\n"
        "mrs %0, par_el1\n"
        "msr S3_4_C15_C2_7, %3\n"
        "isb\n"
        : "=&r"(par)
        : "r"(mask ^ (3ULL << 24)), "r"(pc), "r"(mask)
        : "memory"
    );
    if (!(par & 1ULL)) {
        ml_phys_write_data((par & 0x0000FFFFFFFFF000ULL) | (pc & 0xFFFULL), insn, 0ULL, 4);
        __asm__ volatile("dsb ish\nic ialluis\ndsb ish\nisb\n" ::: "memory");
    }
    __asm__ volatile("msr daif, %0\n" : : "r"(daif));
    return !(par & 1ULL);
}

static inline void ss64_finish_emulate(char *st, uint64_t new_pc) {
    *(uint64_t *)(st + 0x108u) = new_pc;
    uint32_t cpsr = *(const uint32_t *)(st + 0x110u);
    uint64_t lr   = *(const uint64_t *)(st + 0xF8u);
    uint64_t x16  = *(const uint64_t *)(st + 0x88u);
    uint64_t x17  = *(const uint64_t *)(st + 0x90u);
    ml_sign_thread_state(st, new_pc, (uint64_t)cpsr, lr, x16, x17);
}

int emulate_armv84_el0(void *state_ptr, uint32_t ec) {
    char *st = (char *)state_ptr;
    uint32_t flavor = *(const uint32_t *)st;
    if (flavor != 0x15u) return 0; /* ARM_SAVED_STATE64 only */
    uint32_t cpsr = *(const uint32_t *)(st + 0x110u);
    if ((cpsr & 0x0Cu) != 0u) return 0; /* EL0 userland only */

    uint64_t pc = *(const uint64_t *)(st + 0x108u);
    uint32_t w = 0;
    if (copyin(pc, &w, 4) != 0) return 0;

    /* 1. FEAT_DIT: mrs Xt, dit / msr dit, Xt / msr dit, #imm */
    if ((w & 0xFFFFFFE0u) == 0xD53B42A0u) {
        ss64_set_x(st, w & 31u, 0ULL);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if ((w & 0xFFFFFFE0u) == 0xD51B42A0u || (w & 0xFFFFF0FFu) == 0xD503405Fu) {
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 1b. Apple M1+ pre-AFP S3_6_C15_C2_5 (used by Rosetta runtime when !FEAT_AFP):
     *     mrs Xt, S3_6_C15_C2_5 (0xD53EF2A0 | Rt) -> 0
     *     msr S3_6_C15_C2_5, Xt (0xD51EF2A0 | Rt) -> no-op */
    if ((w & 0xFFFFFFE0u) == 0xD53EF2A0u) {
        ss64_set_x(st, w & 31u, 0ULL);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if ((w & 0xFFFFFFE0u) == 0xD51EF2A0u) {
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 2. FEAT_SB: sb (0xD50330FF) */
    if (w == 0xD50330FFu) {
        __asm__ volatile("dsb sy\nisb\n" ::: "memory");
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 3. FEAT_ECV: mrs Xt, cntvctss_el0 / cntpctss_el0 */
    if ((w & 0xFFFFFFE0u) == 0xD53BE0C0u || (w & 0xFFFFFFE0u) == 0xD53BE0A0u) {
        uint64_t cnt = 0;
        __asm__ volatile("isb\nmrs %0, cntvct_el0\n" : "=r"(cnt));
        ss64_set_x(st, w & 31u, cnt);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 4. FEAT_FlagM / FEAT_FlagM2: cfinv, axflag, xaflag, rmif, setf8, setf16 */
    if (w == 0xD500401Fu) { /* CFINV */
        *(uint32_t *)(st + 0x110u) = cpsr ^ (1u << 29);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if (w == 0xD500405Fu) { /* AXFLAG */
        uint32_t z = (cpsr >> 30) & 1u;
        uint32_t c = (cpsr >> 29) & 1u;
        uint32_t v = (cpsr >> 28) & 1u;
        uint32_t nz = z | v;
        uint32_t nc = c & (v ^ 1u);
        cpsr = (cpsr & 0x0FFFFFFFu) | (nz << 30) | (nc << 29);
        *(uint32_t *)(st + 0x110u) = cpsr;
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if (w == 0xD500403Fu) { /* XAFLAG */
        uint32_t z = (cpsr >> 30) & 1u;
        uint32_t c = (cpsr >> 29) & 1u;
        uint32_t nn = (c ^ 1u) & (z ^ 1u);
        uint32_t nz = z & c;
        uint32_t nc = c | z;
        uint32_t nv = (c ^ 1u) & z;
        cpsr = (cpsr & 0x0FFFFFFFu) | (nn << 31) | (nz << 30) | (nc << 29) | (nv << 28);
        *(uint32_t *)(st + 0x110u) = cpsr;
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if ((w & 0xFFE07C10u) == 0xBA000400u) { /* RMIF Xn, #imm6, #mask4 */
        uint32_t rn = (w >> 5) & 31u;
        uint32_t shift = (w >> 15) & 63u;
        uint32_t mask = w & 15u;
        uint64_t val = ss64_get_x(st, rn, 0);
        uint32_t rot = (uint32_t)((shift == 0) ? val : ((val >> shift) | (val << (64u - shift))));
        uint32_t nzcv = (cpsr >> 28) & 15u;
        nzcv = (nzcv & ~mask) | (rot & mask);
        *(uint32_t *)(st + 0x110u) = (cpsr & 0x0FFFFFFFu) | (nzcv << 28);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if ((w & 0xFFFFBC1Fu) == 0x3A00080Du) { /* SETF8 / SETF16 Wn */
        uint32_t rn = (w >> 5) & 31u;
        int is16 = (int)((w >> 14) & 1u);
        uint32_t v = (uint32_t)ss64_get_x(st, rn, 0);
        uint32_t bits = is16 ? 16u : 8u;
        uint32_t lo = v & ((1u << bits) - 1u);
        uint32_t nn = (lo >> (bits - 1u)) & 1u;
        uint32_t nz = (lo == 0u) ? 1u : 0u;
        uint32_t nv = (((v >> bits) ^ nn) & 1u);
        cpsr = (cpsr & 0x2FFFFFFFu) | (nn << 31) | (nz << 30) | (nv << 28);
        *(uint32_t *)(st + 0x110u) = cpsr;
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 5. FEAT_LRCPC2: STLUR* / LDAPUR* (size 0..3, opc 0..3 != invalid) */
    if ((w & 0x3F200C00u) == 0x19000000u) {
        uint32_t size = (w >> 30) & 3u;
        uint32_t opc = (w >> 22) & 3u;
        if (!(size == 3u && opc >= 2u) && !(size == 2u && opc == 3u)) {
            int64_t imm9 = (int64_t)((w >> 12) & 0x1FFu);
            if (imm9 & 0x100) imm9 -= 0x200;
            uint32_t rn = (w >> 5) & 31u;
            uint32_t rt = w & 31u;
            uint64_t addr = ss64_get_x(st, rn, 1) + (uint64_t)imm9;
            uint64_t nbytes = 1ULL << size;
            if (opc == 0u) {
                /* STLUR{B,H, , } */
                uint64_t v = ss64_get_x(st, rt, 0);
                __asm__ volatile("dmb ish\n" ::: "memory");
                if (copyout(&v, addr, nbytes) != 0) {
                    if (stlur_jit_write(addr, v, nbytes) != 0) return 0;
                }
            } else {
                /* LDAPUR{B,H, , ,SB,SH,SW} */
                uint64_t v = 0;
                if (copyin(addr, &v, nbytes) != 0) return 0;
                __asm__ volatile("dmb ish\n" ::: "memory");
                if (opc == 2u) {
                    /* sign-extend to 64-bit */
                    uint32_t sh = 64u - (uint32_t)(nbytes * 8u);
                    v = (uint64_t)((int64_t)(v << sh) >> sh);
                } else if (opc == 3u) {
                    /* sign-extend to 32-bit (zero-extended into Xreg) */
                    uint32_t sh = 32u - (uint32_t)(nbytes * 8u);
                    v = (uint64_t)(uint32_t)((int32_t)((uint32_t)v << sh) >> sh);
                }
                ss64_set_x(st, rt, v);
            }
            ss64_finish_emulate(st, pc + 4u);
            return 1;
        }
    }

    /* 6. FEAT_DotProd (SDOT/UDOT + batched LDP-Q) is handled first in the EC=0x00
     * chain by arm64_emu_fhm_cave.c to minimize EL1 trap overhead and keep
     * macos_compat_cave.c well within its 0x2FC0-byte com.apple.kernel slot. */

    /* 7. FEAT_SHA3: EOR3, BCAX, RAX1, XAR (ARMv8.2-SHA3; absent on ARMv8.3-A) */
    if ((w & 0xFF000000u) == 0xCE000000u) {
        int is_eor3 = ((w & 0xFFE08000u) == 0xCE000000u);
        int is_bcax = ((w & 0xFFE08000u) == 0xCE200000u);
        int is_rax1 = ((w & 0xFFE0FC00u) == 0xCE608C00u);
        int is_xar  = ((w & 0xFFE00000u) == 0xCE800000u);
        if (is_eor3 || is_bcax || is_rax1 || is_xar) {
            uint32_t rd = w & 31u;
            uint32_t rn = (w >> 5) & 31u;
            uint32_t rm = (w >> 16) & 31u;
            union neon_q vn, vm, vd;
            ns64_read_q(st, rn, &vn);
            ns64_read_q(st, rm, &vm);
            if (is_eor3 || is_bcax) {
                uint32_t ra = (w >> 10) & 31u;
                union neon_q va;
                ns64_read_q(st, ra, &va);
                for (uint32_t i = 0; i < 2u; i++) {
                    vd.u64[i] = is_eor3 ? (vn.u64[i] ^ vm.u64[i] ^ va.u64[i])
                                        : (vn.u64[i] ^ (vm.u64[i] & ~va.u64[i]));
                }
            } else if (is_rax1) {
                for (uint32_t i = 0; i < 2u; i++) {
                    uint64_t rot = (vm.u64[i] << 1u) | (vm.u64[i] >> 63u);
                    vd.u64[i] = vn.u64[i] ^ rot;
                }
            } else {
                uint32_t imm6 = (w >> 10) & 63u;
                for (uint32_t i = 0; i < 2u; i++) {
                    uint64_t x = vn.u64[i] ^ vm.u64[i];
                    vd.u64[i] = imm6 ? ((x >> imm6) | (x << (64u - imm6))) : x;
                }
            }
            ns64_write_q(st, rd, &vd);
            ss64_finish_emulate(st, pc + 4u);
            return 1;
        }
    }

    /* Unhandled EL0 SIGILL: print rate-limited diagnostic and fall through to XNU */
    if (g_sigill_log_cnt < 40u) {
        g_sigill_log_cnt++;
        uint64_t lr = *(const uint64_t *)(st + 0xF8u);
        darwin_printf4(k_fmt_sigill, (uint64_t)ec, pc, lr & 0x0000007FFFFFFFFFULL, (uint64_t)w);
    }
    return 0;
}

void diag_log_sigtrap(void *state_ptr, uint32_t esr) {
    uint32_t imm = esr & 0xffffu;
    int do_log = 0;
    if (g_sigtrap_log_cnt < 30u) {
        g_sigtrap_log_cnt++;
        do_log = 1;
    } else if (imm >= 0xb000u && (g_unrec_brk_cnt++ & 0xfu) == 0u) {
        do_log = 1;
    }
    if (!do_log) return;
    const char *st = (const char *)state_ptr;
    if (*(const uint32_t *)st != 0x15u) return;
    if ((*(const uint32_t *)(st + 0x110u) & 0x0Cu) != 0u) return;
    uint64_t x0 = *(const uint64_t *)(st + 0x08u);
    uint64_t pc = *(const uint64_t *)(st + 0x108u);
    uint64_t lr = *(const uint64_t *)(st + 0xF8u);
    darwin_printf4(k_fmt_sigtrap, (uint64_t)esr, pc, lr & 0x0000007FFFFFFFFFULL, x0);
}

__attribute__((naked)) void sleh_undef_emulate_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-32]!\n"
        "str  x0, [sp, #16]\n"
        "mov  w1, #0\n"
        "bl   emulate_armv84_el0\n"
        "cbnz w0, 1f\n"
        "ldr  x0, [sp, #16]\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_undef_orig\n"
        "1:\n"
        "ldp  x29, x30, [sp], #32\n"
        "ret\n"
    );
}

__attribute__((naked)) void sleh_msr_trap_trampoline(void) {
    __asm__ volatile(
        "mov  x0, x19\n"
        "mov  w1, #0x18\n"
        "bl   emulate_armv84_el0\n"
        "cbnz w0, 1f\n"
        "ldr  x0, [x19, #0x108]\n"
        "b    sleh_msr_trap_resume\n"
        "1:\n"
        "b    sleh_sync_clean_exit\n"
    );
}

__attribute__((naked)) void sleh_brk_diag_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-32]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "bl   diag_log_sigtrap\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_brk_orig\n"
    );
}

/* ============================================================================
 * Block userspace RB_PANIC (0x0800) in sys_reboot (#55) so no daemon can halt
 * the live kernel during bring-up; log to UART and return EPERM instead.
 * ============================================================================ */
static const char k_fmt_up[] = "[blocked-userspace-panic] pid=%d opt=0x%x\n";

int reboot_is_userspace_panic(void *p, const void *uap) {
    uint32_t opt = *(const uint32_t *)uap;
    if ((opt & 0x0800u) == 0u) return 0; /* RB_PANIC = 0x0800 */
    int32_t pid = proc_pid_of(p);
    darwin_printf3(k_fmt_up, (uint64_t)(uint32_t)pid, (uint64_t)opt, 0ULL);
    return 1;
}

__attribute__((naked)) void reboot_block_panic_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "bl   reboot_is_userspace_panic\n"
        "cbnz w0, 1f\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    reboot_resume\n"
        "1:\n"
        "ldp  x29, x30, [sp], #48\n"
        "mov  w0, #1\n" /* EPERM */
        "ret\n"
    );
}

/* ============================================================================
 * Minimal macOS "Quarantine" MAC policy compatibility shim on __mac_syscall (#381).
 *
 * iPadOS does not include Quarantine.kext. macOS daemons call:
 *   - _qtn_proc_apply_to_self() -> __mac_syscall("Quarantine", 0x57, ...) [cfprefsd exits 254 on ENOENT!]
 *   - responsibility_init()     -> __mac_syscall("Quarantine", 0xb5, ...) [launchd/opendirectoryd ENOPOLICY 103]
 *   - responsibility_set_*()    -> __mac_syscall("Quarantine", 0xb7..0xbb, ...)
 *   - qtn_*_getinfo / getproc   -> __mac_syscall("Quarantine", 0x50/52/54/55/58, ...) -> ENOENT ("not quarantined")
 *   - responsibility_get*()     -> __mac_syscall("Quarantine", 0xb4, ...) -> ENOENT
 * Returns -1 for any non-"Quarantine" policy so Sandbox/AMFI fall through untouched.
 * ============================================================================ */
int mac_syscall_handle_quarantine(const void *uap, int32_t *retval) {
    uint64_t u_policy = *(const uint64_t *)uap;
    if (!u_policy) return -1;
    char first = 0;
    if (copyin(u_policy, &first, 1) != 0 || first != 'Q') return -1;
    char pol[12];
    if (copyin(u_policy, pol, 11) != 0) return -1;
    if (pol[0] != 'Q' || pol[1] != 'u' || pol[2] != 'a' || pol[3] != 'r' ||
        pol[4] != 'a' || pol[5] != 'n' || pol[6] != 't' || pol[7] != 'i' ||
        pol[8] != 'n' || pol[9] != 'e' || pol[10] != '\0') {
        return -1;
    }
    int32_t raw_call = *(const int32_t *)((const char *)uap + 8);
    uint32_t call = (raw_call < 0) ? (uint32_t)(-(int64_t)raw_call) : (uint32_t)raw_call;
    uint64_t u_arg = *(const uint64_t *)((const char *)uap + 16);
    /*
     * 0xb4: ___qtn_syscall_responsibility_get(pid, &out_pid, &out_flags)
     *   a[0] = sxtw(pid), a[1] = uint64_t *out_pid, a[2] = uint64_t *out_flags
     *   Report every process as self-responsible with flags = 0.
     */
    if (call == 0xb4) {
        if (!u_arg) return 14; /* EFAULT */
        uint64_t a[3];
        if (copyin(u_arg, a, sizeof(a)) != 0) return 14;
        uint64_t rpid = a[0];
        uint64_t zero = 0;
        if (a[1] && copyout(&rpid, a[1], sizeof(rpid)) != 0) return 14;
        if (a[2] && copyout(&zero, a[2], sizeof(zero)) != 0) return 14;
        if (retval) retval[0] = 0;
        return 0;
    }
    /*
     * 0xb6: ___qtn_syscall_responsibility_get3(in_tok, out_tok, out_flags, ...)
     *   a[0] = pid (u32), a[1] = pidversion (u32), a[2] = audit_token_t *out_tok,
     *   a[3] = uint64_t *out_flags (must be zeroed on success; stub stores x2 there).
     *   tccd rejects ENOENT with "Failed to create attribution chain from message."
     *   Return the target process's own 32-byte audit_token_t matching
     *   set_security_token_task_internal so TCC / screencapture work natively.
     */
    if (call == 0xb6) {
        if (!u_arg) return 14; /* EFAULT */
        uint64_t a[24];
        if (copyin(u_arg, a, 4 * sizeof(uint64_t)) != 0) return 14;
        /*
         * responsibility_get_attribution_for_audittoken also invokes 0xb6, passing
         * a[2] == NULL and 24 qwords including output length pointers at indices
         * 3, 6, 8, 12 (&entitlement_len, init 0x4000), 14, and 22.
         * Zero those lengths and return 0 so tccd constructs a valid attribution
         * chain without deserializing 16 KB of zeroed "entitlements" (and without
         * failing on ENOENT).
         */
        int is_attr = (a[2] == 0);
        if (is_attr && copyin(u_arg, a, 24 * sizeof(uint64_t)) != 0) return 14;
        int pid = (int)(uint32_t)a[0];
        uint32_t req_pv = (uint32_t)a[1];
        void *tp = k_proc_find(pid);
        if (!tp) return 3; /* ESRCH */
        uint32_t pv = (uint32_t)k_proc_pidversion(tp);
        if (req_pv != 0 && pv != req_pv) {
            k_proc_rele(tp);
            return 3; /* ESRCH */
        }
        uint64_t zero = 0;
        if (is_attr) {
            k_proc_rele(tp);
            /* Zero team/entitlement/hosted lengths; populate empty NUL strings (len=1)
             * for binary_path (a[3]/a[4]) and signing_id (a[8]/a[9]) so callers like
             * replayd do not pass NULL to +[NSString stringWithUTF8String:]. */
            static const uint8_t zero_idx[4] = { 6, 12, 14, 22 };
            for (int i = 0; i < 4; i++) {
                uint64_t ptr = a[zero_idx[i]];
                if (ptr && copyout(&zero, ptr, sizeof(zero)) != 0) return 14;
            }
            uint64_t one = 1;
            char nul = '\0';
            if (a[3] && a[4]) {
                if (copyout(&nul, a[4], 1) != 0 || copyout(&one, a[3], sizeof(one)) != 0) return 14;
            } else if (a[3] && copyout(&zero, a[3], sizeof(zero)) != 0) {
                return 14;
            }
            if (a[8] && a[9]) {
                if (copyout(&nul, a[9], 1) != 0 || copyout(&one, a[8], sizeof(one)) != 0) return 14;
            } else if (a[8] && copyout(&zero, a[8], sizeof(zero)) != 0) {
                return 14;
            }
            if (retval) retval[0] = 0;
            return 0;
        }
        const uint8_t *cr = (const uint8_t *)proc_ucred(tp);
        const uint8_t *aia = cr ? *(const uint8_t *const *)(cr + 0x80) : (const uint8_t *)0;
        uint32_t auid = aia ? *(const uint32_t *)(aia + 0x00) : DEFAULT_AUID;
        uint32_t asid = aia ? *(const uint32_t *)(aia + 0x24) : 0u;
        if (asid == 0u || auid == DEFAULT_AUID) {
            uint32_t c_auid = DEFAULT_AUID, c_asid = INITIAL_ASID;
            proc_get_audit(tp, &c_auid, &c_asid, (uint64_t *)0);
            if (asid == 0u) asid = c_asid;
            if (auid == DEFAULT_AUID) auid = c_auid;
        }
        uint32_t tok[8];
        tok[0] = auid;
        tok[1] = cr ? *(const uint32_t *)(cr + 0x18) : 0u; /* euid */
        tok[2] = cr ? *(const uint32_t *)(cr + 0x28) : 0u; /* egid */
        tok[3] = cr ? *(const uint32_t *)(cr + 0x1c) : 0u; /* ruid */
        tok[4] = cr ? *(const uint32_t *)(cr + 0x68) : 0u; /* rgid */
        tok[5] = (uint32_t)pid;
        tok[6] = asid;
        tok[7] = pv;
        k_proc_rele(tp);
        if (a[2] && copyout(tok, a[2], sizeof(tok)) != 0) return 14;
        if (a[3] && copyout(&zero, a[3], sizeof(zero)) != 0) return 14;
        if (retval) retval[0] = 0;
        return 0;
    }
    /*
     * 0x54 / 0x55: _qtn_proc_init_with_self / _pid (getprocinfo).
     *   Caller pre-zeroes its stack output struct; returning 0 yields a clean
     *   unquarantined qtn_proc_t so iconservicesagent enables quarantine cleanly.
     * 0x50/0x52/0x58: file/path/fd quarantine getinfo -> ENOATTR (93, "not
     *   quarantined", matching Quarantine.kext _quarantine_getinfo and
     *   libquarantine.dylib). Returning ENOENT (2) here caused _qtn_file_init_with_path
     *   to surface NSFileReadNoSuchFileError (breaking Safari .zip auto-open).
     */
    if (call == 0x50 || call == 0x52 || call == 0x58) {
        return ENOATTR;
    }
    if (retval) retval[0] = 0;
    return 0;
}

__attribute__((naked)) void mac_syscall_quarantine_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x0, x1\n"
        "mov  x1, x2\n"
        "bl   mac_syscall_handle_quarantine\n"
        "cmn  w0, #1\n"
        "b.ne 1f\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    mac_syscall_resume\n"
        "1:\n"
        "ldp  x29, x30, [sp], #48\n"
        "ret\n"
    );
}

/* ============================================================================
 * Minimal macOS identitysvc (#293) syscall (CONFIG_EXT_RESOLVER).
 *
 * Without #293, opendirectoryd tight-loops trying to register/poll external
 * identity lookups, saturating CPU and flooding logd. KAUTH_EXTLOOKUP_WORKER
 * blocks interruptibly via bsd_sleep0 until deregistered or signaled.
 * ============================================================================ */
static uint32_t g_idsvc_chan;
static uint32_t g_idsvc_cache_sizes[2]; /* [0]=group_size, [1]=id_size */

int cave_identitysvc(void *p, void *uap, int32_t *retval) {
    (void)p;
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t opcode = (uint32_t)args[0];
    uint64_t u_msg  = args[1];

    if (opcode == 0u /* KAUTH_EXTLOOKUP_REGISTER */ ||
        opcode == 1u /* KAUTH_EXTLOOKUP_RESULT */ ||
        opcode == 32u /* KAUTH_CLEAR_CACHES */) {
        if (retval) retval[0] = 0;
        return 0;
    }
    if (opcode == 2u /* KAUTH_EXTLOOKUP_WORKER */) {
        /* Sleep interruptibly at 0% CPU until deregister or termination signal. */
        int err = bsd_sleep0(&g_idsvc_chan, PZERO | PCATCH, "kauth_idsvc", 0, (void *)0, (void *)0);
        if (retval) retval[0] = 0;
        return err ? err : 4 /* EINTR */;
    }
    if (opcode == 4u /* KAUTH_EXTLOOKUP_DEREGISTER */) {
        bsd_wakeup(&g_idsvc_chan);
        if (retval) retval[0] = 0;
        return 0;
    }
    if (opcode == 8u /* KAUTH_GET_CACHE_SIZES */) {
        if (!u_msg) return EFAULT;
        uint32_t sz[2];
        sz[0] = g_idsvc_cache_sizes[0] ? g_idsvc_cache_sizes[0] : 512u;
        sz[1] = g_idsvc_cache_sizes[1] ? g_idsvc_cache_sizes[1] : 1024u;
        int err = copyout(sz, u_msg, sizeof(sz));
        if (err) return err;
        if (retval) retval[0] = 0;
        return 0;
    }
    if (opcode == 16u /* KAUTH_SET_CACHE_SIZES */) {
        if (!u_msg) return EFAULT;
        uint32_t sz[2];
        int err = copyin(u_msg, sz, sizeof(sz));
        if (err) return err;
        g_idsvc_cache_sizes[0] = sz[0];
        g_idsvc_cache_sizes[1] = sz[1];
        if (retval) retval[0] = 0;
        return 0;
    }
    return EINVAL;
}

/* ============================================================================
 * AppleSEPKeyStore session keybag handle (-3) helper.
 *
 * Returns the calling process's BSM audit UID (auid) so AKS maps handle -3 to
 * -auid (matching macOS libaks) instead of iOS persona_id (-1 -> 0xe00002c2).
 * Returns 0 for root/system daemons (unset auid) so AKS falls back to device bag 0.
 * ============================================================================ */
uint32_t aks_get_session_auid(void) {
    void *thread;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(thread));
    if (!thread) return 0u;
    void *task = k_get_threadtask(thread);
    if (!task || task == k_kernel_task_ptr[0]) return 0u;
    void *p = k_get_bsdtask_info(task);
    if (!p) return 0u;
    uint32_t auid = DEFAULT_AUID;
    proc_get_audit(p, &auid, (uint32_t *)0, (uint64_t *)0);
    if (auid == DEFAULT_AUID || auid == 0u) return 0u;
    return auid;
}

/* ============================================================================
 * IOAccessoryManagerUserClient::extConfigurePower wrapper.
 *
 * Port-USB-C@1 (AppleTCControllerType1, IOAccessoryManagerType == 0x4003) stays
 * stuck in IOPM transition (busy > 0) while wired to a host Mac, so calling
 * configureAccessoryPower() on it blocks accessoryd forever in uninterruptible
 * sleep (Us) before it reaches Port-Smart Connector@1 (0x2002 / Magic Keyboard).
 * Return kIOReturnSuccess (0) for 0x4003 and forward all other managers.
 * ============================================================================ */
int ioacc_configure_power_wrap(void *mgr, uint32_t mode) {
    if (!mgr) return 0;
    uint64_t vt = *(volatile uint64_t *)mgr;
    uint64_t vt_ctx = ((uint64_t)mgr & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
    __asm__ volatile("autda %0, %1" : "+r"(vt) : "r"(vt_ctx));
    uint64_t slot = vt + 0x620ULL;
    uint64_t fn = *(volatile uint64_t *)slot;
    uint64_t fn_ctx = (slot & 0x0000ffffffffffffULL) | (0xdf7fULL << 48);
    register uint64_t x0_val __asm__("x0") = (uint64_t)mgr;
    register uint64_t x16_val __asm__("x16") = fn;
    register uint64_t x17_val __asm__("x17") = fn_ctx;
    __asm__ volatile("blraa %1, %2"
                     : "+r"(x0_val)
                     : "r"(x16_val), "r"(x17_val)
                     : "x1", "x2", "x3", "x4", "x5", "x6", "x7",
                       "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                       "x30", "memory");
    /* Skip Port-USB-C@1 (0x4003) while idle/sink OR while IOPM busy > 0 (e.g. wired to a host Mac),
     * so accessoryd never wedges in uninterruptible sleep (Us) before reaching Port-Smart Connector@1
     * (0x2002 / Magic Keyboard). Allow mode 3 (VBUS source) once USB-C is not busy (unplugged host). */
    uint32_t busy = *(const volatile uint32_t *)((const uint8_t *)mgr + 0x4cu) & 0x3ffu;
    if ((uint32_t)x0_val == 0x4003u && (mode != 3u || busy != 0u)) return 0;
    int r = ioacc_configure_power_orig(mgr, mode);
    if (r != 0) return r;
    return ioacc_configure_power_post(mgr, mode != 1u ? 1u : 0u);
}

static uint32_t g_corpse_log_cnt;
static const char k_fmt_abort[] = "[user-abort] pid=%d ns=%llu code=%llu msg=%s\n";

int diag_corpse_pid_wrap(void *proc) {
    int pid = diag_corpse_pid_orig(proc);
    uint32_t idx = g_corpse_log_cnt++;
    if (idx < 12u || (idx & 0x7u) == 0u) {
        const char *u = (const char *)current_thread_upcb();
        if ((int64_t)(uintptr_t)u < 0 && *(const uint32_t *)u == 0x15u) {
            uint32_t esr = *(const uint32_t *)(u + 0x120u);
            if (esr == 0x56000080u) {
                uint64_t ns = *(const uint64_t *)(u + 0x08u);
                uint64_t code = *(const uint64_t *)(u + 0x10u);
                uint64_t umsg = *(const uint64_t *)(u + 0x28u);
                char msg[96];
                msg[0] = '\0';
                if (umsg >= 0x10000u && umsg < 0x0000800000000000ULL) {
                    if (copyin(umsg, msg, sizeof(msg) - 1u) == 0) {
                        msg[sizeof(msg) - 1u] = '\0';
                    } else {
                        msg[0] = '\0';
                    }
                }
                darwin_printf4(k_fmt_abort, (uint64_t)(uint32_t)pid, ns, code, (uint64_t)(uintptr_t)msg);
            } else {
                darwin_printf4(k_fmt_sigtrap,
                               (uint64_t)esr,
                               *(const uint64_t *)(u + 0x108u),
                               *(const uint64_t *)(u + 0xf8u) & 0x0000007fffffffffULL,
                               *(const uint64_t *)(u + 0x118u));
            }
        }
    }
    return pid;
}
