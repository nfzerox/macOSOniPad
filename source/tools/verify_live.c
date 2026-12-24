/*
 * verify_live.c — Comprehensive live-boot macOS-on-iPad parity verification suite.
 *
 * Build (on host):
 *   clang -arch arm64 -Wall -Wextra -O2 source/tools/verify_live.c -o /tmp/verify_live -ldl
 *   codesign -f -s - /tmp/verify_live
 *
 * Runs cleanly on both booted macOS-on-iPad (iPad) and a reference real Mac.
 */

#include <bsm/audit.h>
#include <bsm/audit_session.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/task_policy.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>

extern int csr_get_active_config(uint32_t *config);
extern int csr_check(uint32_t mask);

struct mbuf {
    long mtype;
    char text[32];
};

static int g_pass = 0;
static int g_fail = 0;
static int g_info = 0;

static void record(const char *tag, int ok, const char *detail) {
    if (ok) {
        g_pass++;
        printf("[PASS] %-22s %s\n", tag, detail);
    } else {
        g_fail++;
        printf("[FAIL] %-22s %s\n", tag, detail);
    }
}

static void record_info(const char *tag, const char *detail) {
    g_info++;
    printf("[INFO] %-22s %s\n", tag, detail);
}

static int read_sysctl_str(const char *name, char *buf, size_t cap) {
    size_t sz = cap;
    if (sysctlbyname(name, buf, &sz, NULL, 0) != 0) return -1;
    buf[cap - 1] = '\0';
    return 0;
}

static int read_sysctl_i64(const char *name, int64_t *out) {
    int64_t v64 = 0;
    size_t sz = sizeof(v64);
    if (sysctlbyname(name, &v64, &sz, NULL, 0) == 0) {
        if (sz == 4) {
            int32_t v32 = 0;
            memcpy(&v32, &v64, 4);
            *out = (int64_t)v32;
        } else {
            *out = v64;
        }
        return 0;
    }
    return -1;
}

static void test_sysv_msg(void) {
    int qid = msgget(IPC_PRIVATE, 0600 | IPC_CREAT);
    if (qid < 0) {
        char buf[128];
        snprintf(buf, sizeof(buf), "msgget failed errno=%d (%s)", errno, strerror(errno));
        record("sysv.msg", 0, buf);
        return;
    }
    struct mbuf s = { 7, "hello_sysv_msg" };
    struct mbuf r = { 0 };
    int s1 = msgsnd(qid, &s, 14, 0);
    ssize_t n = msgrcv(qid, &r, sizeof(r.text), 7, 0);
    struct msqid_ds ds = { 0 };
    int st = msgctl(qid, IPC_STAT, &ds);
    int rm = msgctl(qid, IPC_RMID, NULL);
    int ok = (s1 == 0 && n == 14 && r.mtype == 7 && memcmp(r.text, "hello_sysv_msg", 14) == 0 && st == 0 && ds.msg_qnum == 0 && rm == 0);
    char buf[160];
    snprintf(buf, sizeof(buf), "qid=%d snd=%d rcv=%zd mtype=%ld stat=%d(qnum=%lu) rmid=%d",
             qid, s1, n, r.mtype, st, (unsigned long)ds.msg_qnum, rm);
    record("sysv.msg", ok, buf);
}

static void test_sysv_sem(void) {
    int sid = semget(IPC_PRIVATE, 2, 0600 | IPC_CREAT);
    if (sid < 0) {
        char buf[128];
        snprintf(buf, sizeof(buf), "semget failed errno=%d (%s)", errno, strerror(errno));
        record("sysv.sem", 0, buf);
        return;
    }
    union semun arg;
    arg.val = 3;
    int sv = semctl(sid, 0, SETVAL, arg);
    struct sembuf op = { .sem_num = 0, .sem_op = -2, .sem_flg = 0 };
    int sop = semop(sid, &op, 1);
    int gv = semctl(sid, 0, GETVAL);
    struct semid_ds ds = { 0 };
    arg.buf = &ds;
    int st = semctl(sid, 0, IPC_STAT, arg);
    int rm = semctl(sid, 0, IPC_RMID);
    int ok = (sv == 0 && sop == 0 && gv == 1 && st == 0 && ds.sem_nsems == 2 && rm == 0);
    char buf[160];
    snprintf(buf, sizeof(buf), "sid=%d set=%d op=%d val=%d(expect 1) nsems=%d rmid=%d",
             sid, sv, sop, gv, (int)ds.sem_nsems, rm);
    record("sysv.sem", ok, buf);
}

static void test_sysv_shm(void) {
    int id = shmget(IPC_PRIVATE, 4096, 0600 | IPC_CREAT);
    if (id < 0) {
        char buf[128];
        snprintf(buf, sizeof(buf), "shmget failed errno=%d (%s)", errno, strerror(errno));
        record("sysv.shm", 0, buf);
        return;
    }
    void *p1 = shmat(id, NULL, 0);
    void *p2 = shmat(id, NULL, SHM_RDONLY);
    int rw_ok = 0;
    if (p1 != (void *)-1 && p2 != (void *)-1) {
        strcpy((char *)p1, "sysv_shm_parity_ok");
        rw_ok = (strcmp((const char *)p2, "sysv_shm_parity_ok") == 0);
    }
    struct shmid_ds ds = { 0 };
    int st = shmctl(id, IPC_STAT, &ds);
    int d1 = (p1 != (void *)-1) ? shmdt(p1) : -1;
    int d2 = (p2 != (void *)-1) ? shmdt(p2) : -1;
    int rm = shmctl(id, IPC_RMID, NULL);
    int ok = (rw_ok && st == 0 && ds.shm_segsz >= 4096 && d1 == 0 && d2 == 0 && rm == 0);
    char buf[160];
    snprintf(buf, sizeof(buf), "id=%d rw=%d stat=%d(segsz=%zu,nattch=%d) dt=%d/%d rmid=%d",
             id, rw_ok, st, ds.shm_segsz, (int)ds.shm_nattch, d1, d2, rm);
    record("sysv.shm", ok, buf);
}

static int run_sendfile_case(int fd, off_t req_len, const char *hdr, const char *trl,
                             const char *expect, off_t expect_len) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    struct iovec hiov = { .iov_base = (void *)hdr, .iov_len = hdr ? strlen(hdr) : 0 };
    struct iovec tiov = { .iov_base = (void *)trl, .iov_len = trl ? strlen(trl) : 0 };
    struct sf_hdtr hdtr = {
        .headers = hdr ? &hiov : NULL,
        .hdr_cnt = hdr ? 1 : 0,
        .trailers = trl ? &tiov : NULL,
        .trl_cnt = trl ? 1 : 0,
    };
    off_t len = req_len;
    int rc = sendfile(fd, sv[0], 0, &len, (hdr || trl) ? &hdtr : NULL, 0);
    close(sv[0]);
    char buf[128] = { 0 };
    ssize_t got = read(sv[1], buf, sizeof(buf) - 1);
    close(sv[1]);
    return (rc == 0 && len == expect_len && got == (ssize_t)strlen(expect) && strcmp(buf, expect) == 0);
}

static void test_sendfile(void) {
    char path[] = "/tmp/verify_live_sf.XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        record("sendfile", 0, "mkstemp failed");
        return;
    }
    const char payload[] = "0123456789ABCDEF";
    (void)write(fd, payload, 16);

    int sv[2];
    int bad_ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        off_t slen = 0;
        errno = 0;
        int bad = sendfile(fd, sv[0], 0, &slen, NULL, 1);
        bad_ok = (bad == -1 && errno == EINVAL);
        close(sv[0]);
        close(sv[1]);
    }
    int c1 = run_sendfile_case(fd, 0, NULL, NULL, "0123456789ABCDEF", 16);
    int c2 = run_sendfile_case(fd, 6, NULL, NULL, "012345", 6);
    int c3 = run_sendfile_case(fd, 0, "HDR:", ":TRL", "HDR:0123456789ABCDEF:TRL", 24);
    int c4 = run_sendfile_case(fd, 10, "HDR:", ":TRL", "HDR:012345:TRL", 14);
    int c5 = run_sendfile_case(fd, 2, "HDR:", ":TRL", "HDR::TRL", 8);
    close(fd);
    unlink(path);

    char buf[160];
    snprintf(buf, sizeof(buf), "flags=1:%d plain=%d/%d hdtr(0/10/2)=%d/%d/%d",
             bad_ok, c1, c2, c3, c4, c5);
    record("sendfile", bad_ok && c1 && c2 && c3 && c4 && c5, buf);
}

static void test_volfs(void) {
    char path[] = "/tmp/verify_live_volfs.XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        record("volfs", 0, "mkstemp failed");
        return;
    }
    (void)write(fd, "volfs_ok", 8);
    struct stat st = { 0 };
    int s1 = fstat(fd, &st);
    close(fd);

    char vpath[128];
    snprintf(vpath, sizeof(vpath), "/.vol/%u/%llu",
             (unsigned)st.st_dev, (unsigned long long)st.st_ino);
    int vfd = open(vpath, O_RDONLY);
    char rbuf[16] = { 0 };
    ssize_t rn = (vfd >= 0) ? read(vfd, rbuf, sizeof(rbuf) - 1) : -1;
    if (vfd >= 0) close(vfd);

    /* Exercise Spotlight mds _oidParentForOid path: getattrlist("/.vol/<dev>/<ino>") */
    struct attrlist al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_OBJID | ATTR_CMN_PAROBJID | ATTR_CMN_FULLPATH;
    struct {
        uint32_t len;
        fsobj_id_t objid;
        fsobj_id_t parid;
        attrreference_t fullpath;
        char pathbuf[512];
    } __attribute__((aligned(4))) abuf;
    memset(&abuf, 0, sizeof(abuf));
    int ga = getattrlist(vpath, &al, &abuf, sizeof(abuf), FSOPT_NOFOLLOW);
    unlink(path);

    int ok = (s1 == 0 && vfd >= 0 && rn == 8 && strcmp(rbuf, "volfs_ok") == 0 && ga == 0 && abuf.parid.fid_objno != 0);
    char buf[180];
    snprintf(buf, sizeof(buf), "path=%s open=%d read=%zd getattrlist=%d(par=%u)",
             vpath, vfd >= 0 ? 1 : 0, rn, ga, (unsigned)abuf.parid.fid_objno);
    record("volfs", ok, buf);
}

static void test_audit_and_token(void) {
    auditinfo_addr_t ai;
    memset(&ai, 0, sizeof(ai));
    int ga = getaudit_addr(&ai, sizeof(ai));
    mach_port_name_t sp = audit_session_self();

    audit_token_t tok;
    mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&tok, &cnt);
    if (sp != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), sp);
    }

    int ok = (ga == 0 && sp != MACH_PORT_NULL && kr == KERN_SUCCESS &&
              tok.val[5] == (uint32_t)getpid() &&
              tok.val[6] == (uint32_t)ai.ai_asid &&
              tok.val[0] == (uint32_t)ai.ai_auid);
    char buf[160];
    snprintf(buf, sizeof(buf), "ga=%d auid=%u(tok=%u) asid=%u(tok=%u) self_port=0x%x",
             ga, (unsigned)ai.ai_auid, tok.val[0], (unsigned)ai.ai_asid, tok.val[6], sp);
    record("audit.token", ok, buf);
}

static void test_task_policy_set(void) {
    /* struct task_suppression_policy_data_t (16 x integer_t, private SDK header) */
    integer_t sup[16];
    memset(sup, 0, sizeof(sup));
    kern_return_t kr3 = task_policy_set(mach_task_self(), 3 /* TASK_SUPPRESSION_POLICY */,
                                        (task_policy_t)sup, 16);
    struct task_qos_policy qos;
    memset(&qos, 0, sizeof(qos));
    qos.task_latency_qos_tier = LATENCY_QOS_TIER_UNSPECIFIED;
    qos.task_throughput_qos_tier = THROUGHPUT_QOS_TIER_UNSPECIFIED;
    kern_return_t kr4 = task_policy_set(mach_task_self(), TASK_BASE_QOS_POLICY,
                                        (task_policy_t)&qos, TASK_QOS_POLICY_COUNT);
    int ok = (kr3 == KERN_SUCCESS && kr4 == KERN_SUCCESS);
    char buf[128];
    snprintf(buf, sizeof(buf), "suppression=%d base_qos=%d (expect 0/0)", kr3, kr4);
    record("task_policy_set", ok, buf);
}

static void test_m1_isa(void) {
    /* Exercise M1 baseline ARMv8.4/8.5/8.6 instructions via raw .inst encodings
     * so this binary builds for generic arm64 without -mcpu=apple-m1. */
    uint64_t dit_val = 0xdeadbeefULL;
    __asm__ volatile(
        ".inst 0xd503405f\n" /* msr dit, #0 */
        ".inst 0xd53b42a0\n" /* mrs x0, dit */
        "mov %0, x0\n"
        ".inst 0xd50330ff\n" /* sb */
        : "=r"(dit_val)
        :
        : "x0", "memory"
    );

    uint64_t cnt1 = 0, cnt2 = 0;
    __asm__ volatile(
        ".inst 0xd53be0c0\n" /* mrs x0, cntvctss_el0 */
        "mov %0, x0\n"
        ".inst 0xd53be0c0\n" /* mrs x0, cntvctss_el0 */
        "mov %1, x0\n"
        : "=r"(cnt1), "=r"(cnt2)
        :
        : "x0"
    );

    /* FEAT_LRCPC2: stlur / ldapur */
    uint64_t slot = 0, loaded = 0;
    uint64_t magic = 0x1122334455667788ULL;
    __asm__ volatile(
        "mov x0, %1\n"
        "mov x1, %2\n"
        ".inst 0xd9000020\n" /* stlur x0, [x1] */
        ".inst 0xd9400022\n" /* ldapur x2, [x1] */
        "mov %0, x2\n"
        : "=r"(loaded)
        : "r"(magic), "r"(&slot)
        : "x0", "x1", "x2", "memory"
    );

    /* FEAT_FlagM: cfinv (flip C flag twice -> restore) */
    uint64_t nzcv0 = 0, nzcv1 = 0;
    __asm__ volatile(
        "mrs %0, nzcv\n"
        ".inst 0xd500401f\n" /* cfinv */
        "mrs %1, nzcv\n"
        ".inst 0xd500401f\n" /* cfinv */
        : "=r"(nzcv0), "=r"(nzcv1)
        :
        : "cc"
    );

    /* FEAT_DotProd: udot v0.4s, v1.16b, v2.16b */
    uint8_t a16[16], b16[16];
    uint32_t acc[4] = { 10, 20, 30, 40 };
    for (int i = 0; i < 16; i++) { a16[i] = 2; b16[i] = 3; }
    __asm__ volatile(
        "ldr q0, [%0]\n"
        "ldr q1, [%1]\n"
        "ldr q2, [%2]\n"
        ".inst 0x6e829420\n" /* udot v0.4s, v1.16b, v2.16b */
        "str q0, [%0]\n"
        :
        : "r"(acc), "r"(a16), "r"(b16)
        : "v0", "v1", "v2", "memory"
    );

    /* FEAT_SHA3: eor3 v0.16b, v1.16b, v2.16b, v3.16b */
    uint64_t x1[2] = { 0x0f0f0f0f0f0f0f0fULL, 0x123456789abcdef0ULL };
    uint64_t x2[2] = { 0xf0f0f0f0f0f0f0f0ULL, 0x0fedcba987654321ULL };
    uint64_t x3[2] = { 0xaaaaaaaaaaaaaaaaULL, 0x5555555555555555ULL };
    uint64_t xo[2] = { 0, 0 };
    __asm__ volatile(
        "ldr q1, [%1]\n"
        "ldr q2, [%2]\n"
        "ldr q3, [%3]\n"
        ".inst 0xce020c20\n" /* eor3 v0.16b, v1.16b, v2.16b, v3.16b */
        "str q0, [%0]\n"
        :
        : "r"(xo), "r"(x1), "r"(x2), "r"(x3)
        : "v0", "v1", "v2", "v3", "memory"
    );

    /* FEAT_FRINTTS: frint32z d0, d1 (3.75 -> 3.0) */
    double fin = 3.75, fout = 0.0;
    __asm__ volatile(
        "ldr d1, [%1]\n"
        ".inst 0x1e684020\n" /* frint32z d0, d1 */
        "str d0, [%0]\n"
        :
        : "r"(&fout), "r"(&fin)
        : "v0", "v1", "memory"
    );

    /* FEAT_FHM: fmlal v0.2s, v1.2h, v2.2h (1.0 + 2.0*3.0 = 7.0) */
    float fhm_acc[4] = { 1.0f, 2.0f, 0.0f, 0.0f };
    uint16_t fhm_a[8] = { 0x4000, 0x4000, 0, 0, 0, 0, 0, 0 }; /* 2.0h */
    uint16_t fhm_b[8] = { 0x4200, 0x4400, 0, 0, 0, 0, 0, 0 }; /* 3.0h, 4.0h */
    __asm__ volatile(
        "ldr q0, [%0]\n"
        "ldr q1, [%1]\n"
        "ldr q2, [%2]\n"
        ".inst 0x0e22ec20\n" /* fmlal v0.2s, v1.2h, v2.2h */
        "str q0, [%0]\n"
        :
        : "r"(fhm_acc), "r"(fhm_a), "r"(fhm_b)
        : "v0", "v1", "v2", "memory"
    );

    int ok_dit = (dit_val == 0ULL);
    int ok_ecv = (cnt2 >= cnt1 && cnt1 != 0ULL);
    int ok_rcpc2 = (loaded == magic && slot == magic);
    int ok_flagm = (((nzcv0 ^ nzcv1) & (1ULL << 29)) != 0ULL);
    int ok_dot = (acc[0] == 34 && acc[1] == 44 && acc[2] == 54 && acc[3] == 64);
    int ok_sha3 = (xo[0] == (x1[0] ^ x2[0] ^ x3[0]) && xo[1] == (x1[1] ^ x2[1] ^ x3[1]));
    int ok_frint = (fout == 3.0);
    int ok_fhm = (fhm_acc[0] == 7.0f && fhm_acc[1] == 10.0f);

    char buf[180];
    snprintf(buf, sizeof(buf), "dit=%d ecv=%d rcpc2=%d flagm=%d dot=%d sha3=%d frint=%d fhm=%d",
             ok_dit, ok_ecv, ok_rcpc2, ok_flagm, ok_dot, ok_sha3, ok_frint, ok_fhm);
    record("isa.m1_baseline", ok_dit && ok_ecv && ok_rcpc2 && ok_flagm && ok_dot && ok_sha3 && ok_frint && ok_fhm, buf);
}

static void test_sysctls_and_mounts(void) {
    char model[64] = "", bootuuid[64] = "", prebootuuid[64] = "", volgrpuuid[64] = "";
    read_sysctl_str("hw.model", model, sizeof(model));
    int has_bootuuid = (read_sysctl_str("kern.bootuuid", bootuuid, sizeof(bootuuid)) == 0 && bootuuid[0] != '\0');
    int has_preboot = (read_sysctl_str("kern.apfsprebootuuid", prebootuuid, sizeof(prebootuuid)) == 0 && prebootuuid[0] != '\0');
    int has_volgrp = (read_sysctl_str("kern.targetsystemvolgroupuuid", volgrpuuid, sizeof(volgrpuuid)) == 0 && volgrpuuid[0] != '\0');

    int64_t maxfiles = 0, maxproc = 0, maxvnodes = 0;
    read_sysctl_i64("kern.maxfiles", &maxfiles);
    read_sysctl_i64("kern.maxproc", &maxproc);
    read_sysctl_i64("kern.maxvnodes", &maxvnodes);

    char buf[220];
    snprintf(buf, sizeof(buf), "model=%s maxfiles=%lld maxproc=%lld maxvnodes=%lld",
             model, (long long)maxfiles, (long long)maxproc, (long long)maxvnodes);
    record("sysctl.ceilings", maxfiles >= 49152 && maxproc >= 1000, buf);

    snprintf(buf, sizeof(buf), "bootuuid=%d prebootuuid=%d volgrpuuid=%d",
             has_bootuuid, has_preboot, has_volgrp);
    record("sysctl.apfs_uuids", has_bootuuid && has_preboot, buf);

    struct statfs sf_root = { 0 }, sf_data = { 0 }, sf_users = { 0 };
    int r_root = statfs("/", &sf_root);
    int r_data = statfs("/System/Volumes/Data", &sf_data);
    int r_users = statfs("/Users", &sf_users);
    int root_ro = (r_root == 0 && (sf_root.f_flags & MNT_RDONLY) != 0);
    int data_flag = (r_data == 0 && (sf_data.f_flags_ext & 1u) != 0);
    int firmlink_ok = (r_data == 0 && r_users == 0 &&
                       sf_data.f_fsid.val[0] == sf_users.f_fsid.val[0] &&
                       sf_data.f_fsid.val[1] == sf_users.f_fsid.val[1]);
    snprintf(buf, sizeof(buf), "root_ro=%d data_root_ext=%d /Users_on_Data=%d (%s -> %s)",
             root_ro, data_flag, firmlink_ok, sf_root.f_mntfromname, sf_data.f_mntfromname);
    record("apfs.split_firmlink", root_ro && data_flag && firmlink_ok, buf);
}

static void test_iokit_services(void) {
    void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (!iok) {
        record_info("iokit.services", "dlopen(IOKit) unavailable");
        return;
    }
    typedef void *(*match_fn)(const char *);
    typedef int (*get_fn)(uint32_t, void *, uint32_t *);
    typedef uint32_t (*next_fn)(uint32_t);
    typedef int (*rel_fn)(uint32_t);
    match_fn fn_match = (match_fn)dlsym(iok, "IOServiceMatching");
    get_fn fn_get = (get_fn)dlsym(iok, "IOServiceGetMatchingServices");
    next_fn fn_next = (next_fn)dlsym(iok, "IOIteratorNext");
    rel_fn fn_rel = (rel_fn)dlsym(iok, "IOObjectRelease");
    if (!fn_match || !fn_get || !fn_next || !fn_rel) {
        record_info("iokit.services", "IOKit symbols missing");
        return;
    }

    const char *classes[] = { "IOAccelerator", "AppleAVD", "AppleAVE2", "AppleSEPKeyStore", "AppleSPU" };
    char buf[256] = "";
    size_t pos = 0;
    int gpu_found = 0;
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        uint32_t it = 0;
        int cnt = 0;
        if (fn_get(0, fn_match(classes[i]), &it) == 0 && it) {
            uint32_t obj;
            while ((obj = fn_next(it)) != 0) {
                cnt++;
                fn_rel(obj);
            }
            fn_rel(it);
        }
        if (i == 0 && cnt > 0) gpu_found = 1;
        pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "%s%s=%d", i ? " " : "", classes[i], cnt);
    }
    record("iokit.accelerators", gpu_found, buf);
}

int main(void) {
    struct utsname u;
    memset(&u, 0, sizeof(u));
    uname(&u);
    char hdr[180];
    snprintf(hdr, sizeof(hdr), "pid=%d %s %s %s", getpid(), u.sysname, u.release, u.machine);
    record("exec.basic", getpid() > 0, hdr);

    uint32_t cfg = 0;
    int rc = csr_get_active_config(&cfg);
    int c10 = csr_check(0x10);
    int c02 = csr_check(0x02);
    errno = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    long bad_op = syscall(483, 99, &cfg, sizeof(cfg));
#pragma clang diagnostic pop
    char cbuf[160];
    snprintf(cbuf, sizeof(cbuf), "rc=%d cfg=0x%08x check(0x10)=%d check(0x02)=%d bad_op=%ld(errno=%d)",
             rc, cfg, c10, c02, bad_op, errno);
    record("csrctl", rc == 0 && bad_op == -1 && (errno == ENOSYS || errno == EINVAL), cbuf);

    test_sysv_msg();
    test_sysv_sem();
    test_sysv_shm();
    test_sendfile();
    test_volfs();
    test_audit_and_token();
    test_task_policy_set();
    test_m1_isa();
    test_sysctls_and_mounts();
    test_iokit_services();

    void *lq = dlopen("/usr/lib/system/libquarantine.dylib", RTLD_LAZY);
    if (lq) {
        void *(*qalloc)(void) = dlsym(lq, "_qtn_file_alloc");
        int (*qinit)(void *, const char *) = dlsym(lq, "_qtn_file_init_with_path");
        void (*qfree)(void *) = dlsym(lq, "_qtn_file_free");
        if (qalloc && qinit && qfree) {
            void *qf = qalloc();
            errno = 0;
            int qrc = qinit(qf, "/sbin/launchd");
            char qbuf[128];
            snprintf(qbuf, sizeof(qbuf), "rc=%d errno=%d (expect -1, 93 ENOATTR)", qrc, errno);
            record("quarantine", qrc == -1 && errno == ENOATTR, qbuf);
            qfree(qf);
        }
    }

    void *mkb = dlopen("/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag", RTLD_LAZY);
    if (mkb) {
        int (*usb)(void) = dlsym(mkb, "MKBDeviceUnlockedSinceBoot");
        if (usb) {
            int v = usb();
            char mbuf[64];
            snprintf(mbuf, sizeof(mbuf), "MKBDeviceUnlockedSinceBoot=%d (expect 1)", v);
            record("mobilekeybag", v == 1, mbuf);
        }
    }

    printf("\nSummary: %d passed, %d failed, %d info\n", g_pass, g_fail, g_info);
    return g_fail ? 1 : 0;
}
