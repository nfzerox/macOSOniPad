/*
 * sysv_shm_cave.c — In-kernel System V Shared Memory (#253 shmsys, #262 shmat,
 * #263 shmctl, #264 shmdt, #265 shmget) for iPadOS XNU.
 *
 * Backs every segment with a real XNU VM memory entry created via
 * mach_make_memory_entry_64(NULL, &size, 0, MAP_MEM_NAMED_CREATE|RW, &entry, NULL)
 * and maps it into callers via mach_vm_map(current_map(), ..., VM_INHERIT_SHARE),
 * matching Apple's bsd/kern/sysv_shm.c architecture so multiple processes
 * (PostgreSQL, Qt QSharedMemory, X11/MIT-SHM, GIMP, OBS, Java, Electron, DAWs)
 * share real physical pages across App Sandbox and Hardened Runtime.
 *
 * Compiled with -mgeneral-regs-only -Oz via patcher/kcc.py.
 */

#include <stdint.h>

#ifndef P_PID_OFF
#define P_PID_OFF 0x60u
#endif

#define ENOENT  2
#define ENOMEM  12
#define EFAULT  14
#define EEXIST  17
#define EINVAL  22
#define ENOSPC  28

#define IPC_PRIVATE 0
#define IPC_CREAT   0x0200
#define IPC_EXCL    0x0400

#define IPC_RMID    0
#define IPC_SET     1
#define IPC_STAT    2

#define SHM_RDONLY  0x1000
#define SHM_RND     0x2000
#define SHM_PAGE    0x4000ULL       /* 16 KiB Apple Silicon page size */
#define SHM_MAX_SZ  (256ULL << 20)  /* 256 MiB per segment */
#define SHM_ID_BASE 0x00030000

#define SHM_MAX_SEGS     16
#define SHM_MAX_ATTACHES 32

#define VM_PROT_READ         1u
#define VM_PROT_WRITE        2u
#define MAP_MEM_NAMED_CREATE 0x00020000u
#define VM_FLAGS_FIXED       0u
#define VM_FLAGS_ANYWHERE    1u
#define VM_INHERIT_SHARE     0u

extern int   copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int   copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern void *k_current_map(void);
extern int   k_mach_make_memory_entry_64(void *target_map, uint64_t *size,
                                         uint64_t offset, uint32_t perm,
                                         void **object_handle, void *parent);
extern int   k_mach_vm_deallocate(void *map, uint64_t addr, uint64_t size);
extern void  k_ipc_port_release_send(void *port);
extern void *k_proc_ucred(void *proc);
extern void *k_proc_find(int pid);
extern int   k_proc_rele(void *proc);

struct shm_seg {
    uint8_t  used;
    uint8_t  removed;
    uint16_t mode;
    uint16_t seq;
    uint16_t nattch;
    int32_t  key;
    int32_t  shmid;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    int32_t  cpid;
    int32_t  lpid;
    uint64_t segsz;
    uint64_t rounded;
    void    *mem_entry;
};

struct shm_attach {
    uint64_t addr;
    uint64_t size;
    int32_t  pid;
    int32_t  shmid;
};

static volatile uint32_t g_shm_lock;
static uint64_t g_shm_saved_daif;
static uint32_t g_shm_next_seq;
static struct shm_seg    g_shm_segs[SHM_MAX_SEGS];
static struct shm_attach g_shm_att[SHM_MAX_ATTACHES];

__attribute__((noinline))
static void shm_lock(void) {
    uint64_t daif;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_shm_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("yield");
    }
    g_shm_saved_daif = daif;
}

__attribute__((noinline))
static void shm_unlock(void) {
    uint64_t daif = g_shm_saved_daif;
    __atomic_store_n(&g_shm_lock, 0u, __ATOMIC_RELEASE);
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static inline int32_t shm_cur_pid(void *p) {
    return p ? *(const int32_t *)((const uint8_t *)p + P_PID_OFF) : 0;
}

static struct shm_seg *shm_find_locked(int32_t shmid) {
    for (int i = 0; i < SHM_MAX_SEGS; i++) {
        if (g_shm_segs[i].used && g_shm_segs[i].shmid == shmid) {
            return &g_shm_segs[i];
        }
    }
    return (struct shm_seg *)0;
}

/*
 * Darwin arm64 packs narrow stack arguments (uint32_t cur_prot, max_prot, inherit)
 * at [sp+0], [sp+4], [sp+8] (verified in _mach_vm_map:
 * `ldr w10, [x29, #0x10]; ldp w9, w8, [x29, #0x14]`), whereas freestanding ELF
 * AAPCS64 pads each stack arg to 8 bytes. Call _mach_vm_map via explicit asm.
 */
__attribute__((noinline))
static int darwin_mach_vm_map(void *map, uint64_t *addr, uint64_t size,
                              uint32_t flags, void *mem_entry, uint32_t prot) {
    register void     *r0 __asm__("x0") = map;
    register uint64_t *r1 __asm__("x1") = addr;
    register uint64_t  r2 __asm__("x2") = size;
    register uint64_t  r3 __asm__("x3") = 0;
    register uint32_t  r4 __asm__("w4") = flags;
    register void     *r5 __asm__("x5") = mem_entry;
    register uint64_t  r6 __asm__("x6") = 0;
    register uint32_t  r7 __asm__("w7") = 0; /* copy = FALSE (shared) */
    register uint32_t  r9 __asm__("w9") = prot;
    int ret;
    __asm__ volatile(
        "sub  sp, sp, #16\n"
        "stp  %w9, %w9, [sp, #0]\n"  /* cur_prot, max_prot */
        "str  wzr, [sp, #8]\n"       /* VM_INHERIT_SHARE = 0 */
        "bl   k_mach_vm_map\n"
        "add  sp, sp, #16\n"
        "mov  %w0, w0\n"
        : "=r"(ret), "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3),
          "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7)
        : "r"(r9)
        : "x8", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "cc", "memory"
    );
    return ret;
}

/* Reap attach entries belonging to exited PIDs so crashed processes never pin
 * IPC_RMID memory entries or exhaust g_shm_att[]. Must be called unlocked. */
__attribute__((noinline))
static void shm_reap_dead_pids(void) {
    for (int i = 0; i < SHM_MAX_ATTACHES; i++) {
        shm_lock();
        int32_t pid = g_shm_att[i].pid;
        int32_t shmid = g_shm_att[i].shmid;
        shm_unlock();
        if (pid <= 0) continue;

        void *tp = k_proc_find(pid);
        if (tp) {
            k_proc_rele(tp);
            continue;
        }

        void *drop_port = (void *)0;
        shm_lock();
        if (g_shm_att[i].pid == pid && g_shm_att[i].shmid == shmid) {
            g_shm_att[i].pid = 0;
            g_shm_att[i].addr = 0;
            g_shm_att[i].size = 0;
            g_shm_att[i].shmid = 0;
            struct shm_seg *s = shm_find_locked(shmid);
            if (s && s->nattch > 0) {
                s->nattch--;
                if (s->removed && s->nattch == 0) {
                    drop_port = s->mem_entry;
                    s->mem_entry = (void *)0;
                    s->used = 0;
                }
            }
        }
        shm_unlock();
        if (drop_port) k_ipc_port_release_send(drop_port);
    }
}

/* #265 shmget(key_t key, size_t size, int shmflg) */
int cave_shmget(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t  key    = (int32_t)args[0];
    uint64_t size   = args[1];
    int32_t  shmflg = (int32_t)args[2];

    shm_lock();
    if (key != IPC_PRIVATE) {
        for (int i = 0; i < SHM_MAX_SEGS; i++) {
            if (g_shm_segs[i].used && !g_shm_segs[i].removed && g_shm_segs[i].key == key) {
                if ((shmflg & (IPC_CREAT | IPC_EXCL)) == (IPC_CREAT | IPC_EXCL)) {
                    shm_unlock();
                    return EEXIST;
                }
                if (size > g_shm_segs[i].segsz) {
                    shm_unlock();
                    return EINVAL;
                }
                retval[0] = g_shm_segs[i].shmid;
                shm_unlock();
                return 0;
            }
        }
        if (!(shmflg & IPC_CREAT)) {
            shm_unlock();
            return ENOENT;
        }
    }
    shm_unlock();

    if (size == 0 || size > SHM_MAX_SZ) return EINVAL;
    uint64_t rounded = (size + (SHM_PAGE - 1ULL)) & ~(SHM_PAGE - 1ULL);
    uint64_t req_sz = rounded;
    void *mem_entry = (void *)0;
    int kr = k_mach_make_memory_entry_64(
        (void *)0, &req_sz, 0ULL,
        MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE,
        &mem_entry, (void *)0);
    if (kr != 0 || !mem_entry) return ENOMEM;

    const uint8_t *cr = (const uint8_t *)k_proc_ucred(p);
    uint32_t uid = cr ? *(const uint32_t *)(cr + 0x18) : 0u;
    uint32_t gid = cr ? *(const uint32_t *)(cr + 0x28) : 0u;
    int32_t  pid = shm_cur_pid(p);

    for (int pass = 0; pass < 2; pass++) {
        shm_lock();
        if (key != IPC_PRIVATE) {
            for (int i = 0; i < SHM_MAX_SEGS; i++) {
                if (g_shm_segs[i].used && !g_shm_segs[i].removed && g_shm_segs[i].key == key) {
                    int err = ((shmflg & (IPC_CREAT | IPC_EXCL)) == (IPC_CREAT | IPC_EXCL))
                              ? EEXIST
                              : (size > g_shm_segs[i].segsz ? EINVAL : 0);
                    int32_t id = g_shm_segs[i].shmid;
                    shm_unlock();
                    k_ipc_port_release_send(mem_entry);
                    if (!err) retval[0] = id;
                    return err;
                }
            }
        }
        int slot = -1;
        for (int i = 0; i < SHM_MAX_SEGS; i++) {
            if (!g_shm_segs[i].used) { slot = i; break; }
        }
        if (slot >= 0) {
            uint16_t seq = (uint16_t)((++g_shm_next_seq) & 0x7fffu);
            if (seq == 0) seq = (uint16_t)((++g_shm_next_seq) & 0x7fffu);
            struct shm_seg *s = &g_shm_segs[slot];
            s->used = 1;
            s->removed = 0;
            s->mode = (uint16_t)(shmflg & 0x01ff);
            s->seq = seq;
            s->nattch = 0;
            s->key = key;
            s->shmid = SHM_ID_BASE | ((int32_t)seq << 5) | slot;
            s->uid = uid;
            s->gid = gid;
            s->cuid = uid;
            s->cgid = gid;
            s->cpid = pid;
            s->lpid = 0;
            s->segsz = size;
            s->rounded = rounded;
            s->mem_entry = mem_entry;
            retval[0] = s->shmid;
            shm_unlock();
            return 0;
        }
        shm_unlock();
        if (pass == 0) shm_reap_dead_pids();
    }

    k_ipc_port_release_send(mem_entry);
    return ENOSPC;
}

/* #262 shmat(int shmid, const void *shmaddr, int shmflg) -> rtype=4 (u64 addr) */
int cave_shmat(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t  shmid   = (int32_t)args[0];
    uint64_t shmaddr = args[1];
    int32_t  shmflg  = (int32_t)args[2];

    uint32_t flags = VM_FLAGS_ANYWHERE;
    uint64_t addr = 0;
    if (shmaddr != 0) {
        if (shmflg & SHM_RND) {
            shmaddr &= ~(SHM_PAGE - 1ULL);
        } else if (shmaddr & (SHM_PAGE - 1ULL)) {
            return EINVAL;
        }
        addr = shmaddr;
        flags = VM_FLAGS_FIXED;
    }

    shm_lock();
    struct shm_seg *s = shm_find_locked(shmid);
    if (!s || !s->mem_entry) {
        shm_unlock();
        return EINVAL;
    }
    void    *mem_entry = s->mem_entry;
    uint64_t rounded   = s->rounded;
    s->nattch++; /* pin mem_entry across darwin_mach_vm_map */
    shm_unlock();

    uint32_t prot = (shmflg & SHM_RDONLY) ? VM_PROT_READ : (VM_PROT_READ | VM_PROT_WRITE);
    void *map = k_current_map();
    int kr = map ? darwin_mach_vm_map(map, &addr, rounded, flags, mem_entry, prot) : 4;
    if (kr != 0) {
        void *drop_port = (void *)0;
        shm_lock();
        s = shm_find_locked(shmid);
        if (s && s->nattch > 0) {
            s->nattch--;
            if (s->removed && s->nattch == 0) {
                drop_port = s->mem_entry;
                s->mem_entry = (void *)0;
                s->used = 0;
            }
        }
        shm_unlock();
        if (drop_port) k_ipc_port_release_send(drop_port);
        return (kr == 3) ? ENOMEM : EINVAL;
    }

    int32_t pid = shm_cur_pid(p);
    for (int pass = 0; pass < 2; pass++) {
        shm_lock();
        int aslot = -1;
        for (int i = 0; i < SHM_MAX_ATTACHES; i++) {
            if (g_shm_att[i].pid == 0) { aslot = i; break; }
        }
        if (aslot >= 0) {
            g_shm_att[aslot].pid = pid;
            g_shm_att[aslot].addr = addr;
            g_shm_att[aslot].size = rounded;
            g_shm_att[aslot].shmid = shmid;
            s = shm_find_locked(shmid);
            if (s) s->lpid = pid;
            shm_unlock();
            *(uint64_t *)retval = addr;
            return 0;
        }
        shm_unlock();
        if (pass == 0) shm_reap_dead_pids();
    }

    /* Attach table full: undo mapping cleanly */
    (void)k_mach_vm_deallocate(map, addr, rounded);
    void *drop_port = (void *)0;
    shm_lock();
    s = shm_find_locked(shmid);
    if (s && s->nattch > 0) {
        s->nattch--;
        if (s->removed && s->nattch == 0) {
            drop_port = s->mem_entry;
            s->mem_entry = (void *)0;
            s->used = 0;
        }
    }
    shm_unlock();
    if (drop_port) k_ipc_port_release_send(drop_port);
    return ENOMEM;
}

/* #264 shmdt(const void *shmaddr) */
int cave_shmdt(void *p, void *uap, int32_t *retval) {
    uint64_t shmaddr = *(const uint64_t *)uap;
    int32_t  pid = shm_cur_pid(p);

    uint64_t size = 0;
    void *drop_port = (void *)0;
    shm_lock();
    int found = -1;
    for (int i = 0; i < SHM_MAX_ATTACHES; i++) {
        if (g_shm_att[i].pid == pid && g_shm_att[i].addr == shmaddr) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        shm_unlock();
        return EINVAL;
    }
    size = g_shm_att[found].size;
    int32_t shmid = g_shm_att[found].shmid;
    g_shm_att[found].pid = 0;
    g_shm_att[found].addr = 0;
    g_shm_att[found].size = 0;
    g_shm_att[found].shmid = 0;
    struct shm_seg *s = shm_find_locked(shmid);
    if (s) {
        s->lpid = pid;
        if (s->nattch > 0) s->nattch--;
        if (s->removed && s->nattch == 0) {
            drop_port = s->mem_entry;
            s->mem_entry = (void *)0;
            s->used = 0;
        }
    }
    shm_unlock();

    void *map = k_current_map();
    if (map && size) (void)k_mach_vm_deallocate(map, shmaddr, size);
    if (drop_port) k_ipc_port_release_send(drop_port);
    retval[0] = 0;
    return 0;
}

/* #263 shmctl(int shmid, int cmd, struct shmid_ds *buf) */
int cave_shmctl(void *p, void *uap, int32_t *retval) {
    (void)p;
    const uint64_t *args = (const uint64_t *)uap;
    int32_t  shmid = (int32_t)args[0];
    int32_t  cmd   = (int32_t)args[1];
    uint64_t ubuf  = args[2];

    if (cmd == IPC_RMID) {
        void *drop_port = (void *)0;
        int need_reap = 0;
        shm_lock();
        struct shm_seg *s = shm_find_locked(shmid);
        if (!s) {
            shm_unlock();
            return EINVAL;
        }
        s->removed = 1;
        s->key = IPC_PRIVATE;
        if (s->nattch == 0) {
            drop_port = s->mem_entry;
            s->mem_entry = (void *)0;
            s->used = 0;
        } else {
            need_reap = 1;
        }
        shm_unlock();
        if (drop_port) k_ipc_port_release_send(drop_port);
        if (need_reap) shm_reap_dead_pids();
        retval[0] = 0;
        return 0;
    }

    if (cmd == IPC_STAT || cmd == IPC_SET) {
        if (!ubuf) return EFAULT;
        /* Reap exited PIDs before IPC_STAT so shm_nattch reflects live attaches
         * (PostgreSQL / Qt crash recovery relies on shm_nattch == 0 after a crash). */
        if (cmd == IPC_STAT) shm_reap_dead_pids();
        /* Exact Darwin arm64e struct shmid_ds (76 bytes = 19 x uint32_t). */
        uint32_t ds[19];
        if (cmd == IPC_SET) {
            if (copyin(ubuf, ds, sizeof(ds)) != 0) return EFAULT;
        } else {
            for (int i = 0; i < 19; i++) ds[i] = 0;
        }
        shm_lock();
        struct shm_seg *s = shm_find_locked(shmid);
        if (!s) {
            shm_unlock();
            return EINVAL;
        }
        if (cmd == IPC_STAT) {
            ds[0]  = s->uid;
            ds[1]  = s->gid;
            ds[2]  = s->cuid;
            ds[3]  = s->cgid;
            ds[4]  = (uint32_t)s->mode | ((uint32_t)s->seq << 16);
            ds[5]  = (uint32_t)s->key;
            ds[6]  = (uint32_t)(s->segsz & 0xffffffffULL);
            ds[7]  = (uint32_t)(s->segsz >> 32);
            ds[8]  = (uint32_t)s->lpid;
            ds[9]  = (uint32_t)s->cpid;
            ds[10] = (uint32_t)s->nattch;
            shm_unlock();
            if (copyout(ds, ubuf, sizeof(ds)) != 0) return EFAULT;
        } else {
            s->uid  = ds[0];
            s->gid  = ds[1];
            s->mode = (uint16_t)(ds[4] & 0x01ffu);
            shm_unlock();
        }
        retval[0] = 0;
        return 0;
    }

    return EINVAL;
}

/* #253 shmsys(int which, int a2, int a3, int a4) */
int cave_shmsys(void *p, void *uap, int32_t *retval) {
    uint32_t which = *(const uint32_t *)uap;
    void *sub = (uint8_t *)uap + 8;
    if (which == 0u) return cave_shmat(p, sub, retval);
    if (which == 1u) return cave_shmctl(p, sub, retval);
    if (which == 2u) return cave_shmdt(p, sub, retval);
    if (which == 3u) return cave_shmget(p, sub, retval);
    return EINVAL;
}
