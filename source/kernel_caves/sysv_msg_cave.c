/*
 * sysv_msg_cave.c — In-kernel System V Message Queues & legacy IPC multiplexers
 *
 * Implements macOS BSD syscalls missing from iPadOS:
 *   #251 semsys(which, ...)   -> semctl / semget / semop
 *   #252 msgsys(which, ...)   -> msgctl / msgget / msgsnd / msgrcv
 *   #258 msgctl(msqid, cmd, buf)
 *   #259 msgget(key, msgflg)
 *   #260 msgsnd(msqid, msgp, msgsz, msgflg)
 *   #261 msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)
 *   #418 msgsnd_nocancel(...)
 *   #419 msgrcv_nocancel(...)
 *
 * Works across all processes (including App Sandbox & Hardened Runtime).
 * Queue/node metadata lives in a small static .bss pool; raw message payloads
 * are allocated from XNU's KHEAP_DATA_BUFFERS via kalloc_data/kfree_data
 * strictly outside the spinlock (respecting kalloc_type data isolation).
 *
 * Compiled with -mgeneral-regs-only -Oz.
 */

#include <stdint.h>

#ifndef P_PID_OFF
#define P_PID_OFF 0x60u
#endif

#define ENOENT  2
#define EINTR   4
#define E2BIG   7
#define ENOMEM  12
#define EFAULT  14
#define EEXIST  17
#define EINVAL  22
#define ENOSPC  28
#define EAGAIN  35
#define EIDRM   90
#define ENOMSG  91

#define IPC_PRIVATE 0
#define IPC_CREAT   0x0200
#define IPC_EXCL    0x0400
#define IPC_NOWAIT  0x0800
#define MSG_NOERROR 0x1000

#define IPC_RMID    0
#define IPC_SET     1
#define IPC_STAT    2

#define PZERO       22
#define PCATCH      0x100

#define MSG_MAX_QUEUES     16
#define MSG_MAX_NODES      64
#define MSG_MAX_SIZE       4096u
#define MSG_DEFAULT_QBYTES 8192u
#define MSG_MAX_QBYTES     65536u
#define MSG_ID_BASE        0x00020000

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern int bsd_tsleep(void *chan, int pri, const char *wmsg, int timo);
extern void bsd_wakeup(void *chan);
extern void *k_kalloc_data(uint64_t size, uint32_t flags);
extern void k_kfree_data(void *addr, uint64_t size);
extern void *k_proc_ucred(void *p);
extern int cave_semctl(void *p, void *uap, int32_t *retval);
extern int cave_semget(void *p, void *uap, int32_t *retval);
extern int cave_semop(void *p, void *uap, int32_t *retval);

/*
 * Matches Darwin arm64e `struct msqid_ds` (sizeof == 116 = 29 x uint32_t):
 *   +16 (ds[4]): msg_perm.mode (low 16)
 *   +20 (ds[5]): msg_perm._key
 *   +32 (ds[8]): msg_cbytes (u64 LE, high word ds[9]=0)
 *   +40 (ds[10]): msg_qnum (u64 LE)
 *   +48 (ds[12]): msg_qbytes (u64 LE)
 *   +56 (ds[14]): msg_lspid
 *   +60 (ds[15]): msg_lrpid
 */

struct msg_node {
    int64_t  mtype;
    void    *data;
    uint32_t size;
    int16_t  next;
    uint16_t used;
};

struct msg_queue {
    uint8_t  used;
    uint8_t  _pad;
    uint16_t mode;
    uint16_t seq;
    int16_t  head;
    int16_t  tail;
    uint16_t _pad2;
    int32_t  key;
    int32_t  msqid;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    int32_t  lspid;
    int32_t  lrpid;
    uint32_t qnum;
    uint32_t cbytes;
    uint32_t qbytes;
};

static volatile uint32_t g_msg_lock;
static uint64_t g_msg_saved_daif;
static uint32_t g_msg_next_seq;
static struct msg_queue g_msg_queues[MSG_MAX_QUEUES];
static struct msg_node  g_msg_nodes[MSG_MAX_NODES];
static const char k_msg_wmsg[] = "sysvmsg";

__attribute__((noinline)) static void msg_lock(void) {
    uint64_t daif;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_msg_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("yield");
    }
    g_msg_saved_daif = daif;
}

__attribute__((noinline)) static void msg_unlock(void) {
    uint64_t daif = g_msg_saved_daif;
    __atomic_store_n(&g_msg_lock, 0u, __ATOMIC_RELEASE);
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static inline int32_t cur_pid(void *p) {
    if (!p) return 0;
    return *(const int32_t *)((const uint8_t *)p + P_PID_OFF);
}

static void zero_bytes(void *dst, uint32_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (uint32_t i = 0; i < n; i++) d[i] = 0;
}

static struct msg_queue *msg_find(int32_t msqid) {
    for (int i = 0; i < MSG_MAX_QUEUES; i++) {
        if (g_msg_queues[i].used && g_msg_queues[i].msqid == msqid) {
            return &g_msg_queues[i];
        }
    }
    return (struct msg_queue *)0;
}

static int msg_alloc_node(void) {
    for (int i = 0; i < MSG_MAX_NODES; i++) {
        if (!g_msg_nodes[i].used) {
            g_msg_nodes[i].used = 1;
            g_msg_nodes[i].next = -1;
            return i;
        }
    }
    return -1;
}

/* #259 msgget(key_t key, int msgflg) */
int cave_msgget(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t key = (int32_t)args[0];
    int32_t flg = (int32_t)args[1];
    const uint8_t *cr = p ? (const uint8_t *)k_proc_ucred(p) : (const uint8_t *)0;
    uint32_t uid = cr ? *(const uint32_t *)(cr + 0x18u) : 0u;
    uint32_t gid = cr ? *(const uint32_t *)(cr + 0x28u) : 0u;

    msg_lock();
    if (key != IPC_PRIVATE) {
        for (int i = 0; i < MSG_MAX_QUEUES; i++) {
            if (g_msg_queues[i].used && g_msg_queues[i].key == key) {
                if ((flg & (IPC_CREAT | IPC_EXCL)) == (IPC_CREAT | IPC_EXCL)) {
                    msg_unlock();
                    return EEXIST;
                }
                int32_t id = g_msg_queues[i].msqid;
                msg_unlock();
                retval[0] = id;
                return 0;
            }
        }
        if (!(flg & IPC_CREAT)) {
            msg_unlock();
            return ENOENT;
        }
    }

    int slot = -1;
    for (int i = 0; i < MSG_MAX_QUEUES; i++) {
        if (!g_msg_queues[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        msg_unlock();
        return ENOSPC;
    }

    uint32_t seq = (++g_msg_next_seq) & 0x7fffu;
    if (seq == 0u) seq = ++g_msg_next_seq;
    int32_t id = MSG_ID_BASE | (int32_t)((seq << 4) | (uint32_t)slot);

    struct msg_queue *q = &g_msg_queues[slot];
    zero_bytes(q, (uint32_t)sizeof(*q));
    q->used = 1;
    q->mode = (uint16_t)(flg & 0x01ff);
    q->seq = (uint16_t)seq;
    q->key = key;
    q->msqid = id;
    q->uid = uid;
    q->gid = gid;
    q->cuid = uid;
    q->cgid = gid;
    q->qbytes = MSG_DEFAULT_QBYTES;
    q->head = -1;
    q->tail = -1;
    msg_unlock();

    retval[0] = id;
    return 0;
}

/* #258 msgctl(int msqid, int cmd, struct msqid_ds *buf) */
int cave_msgctl(void *p, void *uap, int32_t *retval) {
    (void)p;
    const uint64_t *args = (const uint64_t *)uap;
    int32_t msqid = (int32_t)args[0];
    int32_t cmd = (int32_t)args[1];
    uint64_t ubuf = args[2];

    if (cmd == IPC_RMID) {
        msg_lock();
        struct msg_queue *q = msg_find(msqid);
        if (!q) {
            msg_unlock();
            return EINVAL;
        }
        int16_t cur = q->head;
        q->used = 0;
        q->msqid = 0;
        q->head = -1;
        q->tail = -1;
        q->qnum = 0;
        q->cbytes = 0;
        msg_unlock();
        bsd_wakeup((void *)q);

        int freed_any = (cur >= 0);
        while (cur >= 0) {
            msg_lock();
            struct msg_node *nd = &g_msg_nodes[cur];
            int16_t nxt = nd->next;
            void *data = nd->data;
            uint32_t sz = nd->size;
            nd->data = (void *)0;
            nd->size = 0;
            nd->next = -1;
            nd->used = 0;
            msg_unlock();
            if (data && sz) k_kfree_data(data, sz);
            cur = nxt;
        }
        if (freed_any) bsd_wakeup((void *)g_msg_nodes);
        retval[0] = 0;
        return 0;
    }

    if (cmd == IPC_STAT || cmd == IPC_SET) {
        if (!ubuf) return EFAULT;
        uint32_t ds[29];
        if (cmd == IPC_SET) {
            if (copyin(ubuf, ds, sizeof(ds)) != 0) return EFAULT;
        } else {
            zero_bytes(ds, (uint32_t)sizeof(ds));
        }
        msg_lock();
        struct msg_queue *q = msg_find(msqid);
        if (!q) {
            msg_unlock();
            return EINVAL;
        }
        if (cmd == IPC_STAT) {
            ds[0] = q->uid;
            ds[1] = q->gid;
            ds[2] = q->cuid;
            ds[3] = q->cgid;
            ds[4] = (uint32_t)q->mode | ((uint32_t)q->seq << 16);
            ds[5] = (uint32_t)q->key;
            ds[8] = q->cbytes;
            ds[10] = q->qnum;
            ds[12] = q->qbytes;
            ds[14] = (uint32_t)q->lspid;
            ds[15] = (uint32_t)q->lrpid;
            msg_unlock();
            if (copyout(ds, ubuf, sizeof(ds)) != 0) return EFAULT;
        } else {
            uint64_t qb64 = (uint64_t)ds[12] | ((uint64_t)ds[13] << 32);
            uint32_t qb = (qb64 > MSG_MAX_QBYTES) ? MSG_MAX_QBYTES : (uint32_t)qb64;
            if (qb == 0u) qb = MSG_DEFAULT_QBYTES;
            q->uid = ds[0];
            q->gid = ds[1];
            q->mode = (uint16_t)(ds[4] & 0x01ffu);
            q->qbytes = qb;
            msg_unlock();
            bsd_wakeup((void *)q);
        }
        retval[0] = 0;
        return 0;
    }

    return EINVAL;
}

/* #260 msgsnd / #418 msgsnd_nocancel */
int cave_msgsnd(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t msqid = (int32_t)args[0];
    uint64_t msgp = args[1];
    uint64_t msgsz = args[2];
    int32_t flg = (int32_t)args[3];

    if (msgsz > MSG_MAX_SIZE) return EINVAL;
    if (!msgp) return EFAULT;

    int64_t mtype = 0;
    if (copyin(msgp, &mtype, sizeof(mtype)) != 0) return EFAULT;
    if (mtype <= 0) return EINVAL;

    void *buf = (void *)0;
    if (msgsz > 0u) {
        buf = k_kalloc_data(msgsz, 0u);
        if (!buf) return ENOMEM;
        if (copyin(msgp + 8u, buf, msgsz) != 0) {
            k_kfree_data(buf, msgsz);
            return EFAULT;
        }
    }

    int32_t pid = cur_pid(p);
    int waited = 0;
    for (;;) {
        msg_lock();
        struct msg_queue *q = msg_find(msqid);
        if (!q) {
            msg_unlock();
            if (buf) k_kfree_data(buf, msgsz);
            return waited ? EIDRM : EINVAL;
        }
        int pool_full = 0;
        if (q->cbytes + (uint32_t)msgsz <= q->qbytes) {
            int ni = msg_alloc_node();
            if (ni >= 0) {
                struct msg_node *nd = &g_msg_nodes[ni];
                nd->mtype = mtype;
                nd->data = buf;
                nd->size = (uint32_t)msgsz;
                nd->next = -1;
                if (q->tail < 0) {
                    q->head = (int16_t)ni;
                } else {
                    g_msg_nodes[q->tail].next = (int16_t)ni;
                }
                q->tail = (int16_t)ni;
                q->qnum++;
                q->cbytes += (uint32_t)msgsz;
                q->lspid = pid;
                msg_unlock();
                bsd_wakeup((void *)q);
                retval[0] = 0;
                return 0;
            }
            pool_full = 1;
        }
        if (flg & IPC_NOWAIT) {
            msg_unlock();
            if (buf) k_kfree_data(buf, msgsz);
            return EAGAIN;
        }
        void *chan = pool_full ? (void *)g_msg_nodes : (void *)q;
        msg_unlock();
        waited = 1;
        int serr = bsd_tsleep(chan, PCATCH | PZERO, k_msg_wmsg, 10 /* 100 ms */);
        if (serr && serr != EAGAIN) {
            if (buf) k_kfree_data(buf, msgsz);
            return EINTR;
        }
    }
}

/* #261 msgrcv / #419 msgrcv_nocancel */
int cave_msgrcv(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t msqid = (int32_t)args[0];
    uint64_t msgp = args[1];
    uint64_t msgsz = args[2];
    int64_t msgtyp = (int64_t)args[3];
    int32_t flg = (int32_t)args[4];

    if (!msgp) return EFAULT;

    int32_t pid = cur_pid(p);
    int waited = 0;
    for (;;) {
        msg_lock();
        struct msg_queue *q = msg_find(msqid);
        if (!q) {
            msg_unlock();
            return waited ? EIDRM : EINVAL;
        }

        int16_t best_prev = -1;
        int16_t best = -1;
        int16_t prev = -1;
        int16_t cur = q->head;
        while (cur >= 0) {
            int64_t mt = g_msg_nodes[cur].mtype;
            if (msgtyp == 0 || mt == msgtyp) {
                best_prev = prev;
                best = cur;
                break;
            }
            if (msgtyp < 0) {
                uint64_t lim = (uint64_t)(-(msgtyp + 1)) + 1u;
                if ((uint64_t)mt <= lim && (best < 0 || mt < g_msg_nodes[best].mtype)) {
                    best_prev = prev;
                    best = cur;
                }
            }
            prev = cur;
            cur = g_msg_nodes[cur].next;
        }

        if (best >= 0) {
            struct msg_node *nd = &g_msg_nodes[best];
            if ((uint64_t)nd->size > msgsz && !(flg & MSG_NOERROR)) {
                msg_unlock();
                return E2BIG;
            }
            if (best_prev < 0) q->head = nd->next;
            else g_msg_nodes[best_prev].next = nd->next;
            if (q->tail == best) q->tail = best_prev;

            int64_t out_mtype = nd->mtype;
            void *data = nd->data;
            uint32_t sz = nd->size;
            q->qnum--;
            q->cbytes -= sz;
            q->lrpid = pid;

            nd->data = (void *)0;
            nd->size = 0;
            nd->next = -1;
            nd->used = 0;
            msg_unlock();
            bsd_wakeup((void *)q);
            bsd_wakeup((void *)g_msg_nodes);

            uint32_t copy_len = ((uint64_t)sz < msgsz) ? sz : (uint32_t)msgsz;
            int err = copyout(&out_mtype, msgp, sizeof(out_mtype));
            if (!err && copy_len > 0u && data) {
                err = copyout(data, msgp + 8u, copy_len);
            }
            if (data && sz) k_kfree_data(data, sz);
            if (err) return EFAULT;

            retval[0] = (int32_t)copy_len;
            retval[1] = 0;
            return 0;
        }

        if (flg & IPC_NOWAIT) {
            msg_unlock();
            return ENOMSG;
        }
        void *chan = (void *)q;
        msg_unlock();
        waited = 1;
        int serr = bsd_tsleep(chan, PCATCH | PZERO, k_msg_wmsg, 10 /* 100 ms */);
        if (serr && serr != EAGAIN) return EINTR;
    }
}

/* #251 semsys(which, a2, a3, a4, a5) */
int cave_semsys(void *p, void *uap, int32_t *retval) {
    uint32_t which = *(const uint32_t *)uap;
    void *sub = (uint8_t *)uap + 8;
    if (which == 0u) return cave_semctl(p, sub, retval);
    if (which == 1u) return cave_semget(p, sub, retval);
    if (which == 2u) return cave_semop(p, sub, retval);
    return EINVAL;
}

/* #252 msgsys(which, a2, a3, a4, a5) */
int cave_msgsys(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t which = (uint32_t)args[0];
    void *sub = (uint8_t *)uap + 8;
    if (which == 0u) return cave_msgctl(p, sub, retval);
    if (which == 1u) return cave_msgget(p, sub, retval);
    if (which == 2u) return cave_msgsnd(p, sub, retval);
    if (which == 3u) {
        /* sysent[252] has narg=5; zero-pad the 5th msgrcv arg (msgflg) so uap[5] is never read. */
        uint64_t a[5] = {args[1], args[2], args[3], args[4], 0u};
        return cave_msgrcv(p, a, retval);
    }
    return EINVAL;
}
