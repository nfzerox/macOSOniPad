/*
 * kpatch_cli.c - On-device CLI for opt-in debug kernel hot-reload syscall (#437).
 *
 * Commands:
 *   kpatch_cli info
 *   kpatch_cli read  <hex_va> <len> [out_file]
 *   kpatch_cli write <hex_va> <in_file>
 *   kpatch_cli insn  <hex_va> <hex_u32>
 *   kpatch_cli multi <va1:u32> [<va2:u32> ...]
 *   kpatch_cli pac   <slot_va> <target_va> <key:0-3> <addr_div:0-1> <div_hex>
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SYS_HOTRELOAD 437
#define MAX_RW_LEN    (128U * 1024U)
#define MAX_MULTI     32U

struct hotreload_info {
    uint64_t magic;
    uint64_t live_fn_va;
    uint64_t unslid_fn_va;
    uint64_t kernel_slide;
    uint64_t scratch_va;
    uint64_t scratch_size;
    uint64_t ktrr_lock_el1;
    uint64_t aprr_el1;
};

struct multi_insn_entry {
    uint64_t kva;
    uint32_t insn;
    uint32_t pad;
};

struct kexec_info_out {
    uint64_t magic;
    uint64_t carveout_base;
    uint64_t boot_args_phys;
    uint64_t kernel_phys_base;
    uint64_t top_of_kdata;
    uint64_t xnu_start_phys;
    uint64_t kc_size;
    uint64_t region_a_phys;
    uint64_t region_b_phys;
    uint64_t region_b_len;
    uint64_t region_b_ready;
    uint64_t boot_count;
};

static int call_hr(uint64_t op, uint64_t a1, uint64_t a2, uint64_t a3) {
    /* Direct ARM64 BSD syscall invocation (syscall() is deprecated in headers). */
    register uint64_t x0 __asm__("x0") = op;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x16 __asm__("x16") = SYS_HOTRELOAD;
    uint64_t cflag = 0;
    __asm__ volatile(
        "svc #0x80\n"
        "cset %1, cs\n"
        : "+r"(x0), "=r"(cflag)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x16)
        : "memory", "cc"
    );
    if (cflag) {
        errno = (int)x0;
        return -1;
    }
    return 0;
}

static uint64_t parse_u64(const char *s) {
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (!s[0] || (end && *end != '\0')) {
        fprintf(stderr, "invalid integer: %s\n", s);
        exit(2);
    }
    return (uint64_t)v;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: kpatch_cli <info|read|write|insn|multi|pac> ...\n");
        return 2;
    }
    const char *cmd = argv[1];

    if (strcmp(cmd, "info") == 0) {
        struct hotreload_info info;
        memset(&info, 0, sizeof(info));
        if (call_hr(0, (uint64_t)(uintptr_t)&info, 0, 0) != 0) {
            perror("hotreload(INFO)");
            return 1;
        }
        printf("{\"magic\":\"0x%016llx\",\"live_fn_va\":\"0x%016llx\","
               "\"unslid_fn_va\":\"0x%016llx\",\"kernel_slide\":\"0x%016llx\","
               "\"scratch_va\":\"0x%016llx\",\"scratch_size\":%llu,"
               "\"ktrr_lock_el1\":%llu,\"aprr_el1\":\"0x%016llx\"}\n",
               (unsigned long long)info.magic,
               (unsigned long long)info.live_fn_va,
               (unsigned long long)info.unslid_fn_va,
               (unsigned long long)info.kernel_slide,
               (unsigned long long)info.scratch_va,
               (unsigned long long)info.scratch_size,
               (unsigned long long)info.ktrr_lock_el1,
               (unsigned long long)info.aprr_el1);
        return 0;
    }

    if (strcmp(cmd, "read") == 0) {
        if (argc < 4) {
            fprintf(stderr, "usage: kpatch_cli read <hex_va> <len> [out_file]\n");
            return 2;
        }
        uint64_t kva = parse_u64(argv[2]);
        uint64_t len = parse_u64(argv[3]);
        if (len == 0 || len > MAX_RW_LEN) {
            fprintf(stderr, "len must be 1..%u\n", MAX_RW_LEN);
            return 2;
        }
        uint8_t *buf = malloc((size_t)len);
        if (!buf) return 1;
        if (call_hr(1, kva, (uint64_t)(uintptr_t)buf, len) != 0) {
            perror("hotreload(KREAD)");
            free(buf);
            return 1;
        }
        if (argc >= 5) {
            FILE *f = fopen(argv[4], "wb");
            if (!f) { perror(argv[4]); free(buf); return 1; }
            fwrite(buf, 1, (size_t)len, f);
            fclose(f);
        } else {
            for (uint64_t i = 0; i < len; i += 16) {
                printf("0x%016llx:", (unsigned long long)(kva + i));
                for (uint64_t j = 0; j < 16 && i + j < len; j++) {
                    printf(" %02x", buf[i + j]);
                }
                printf("\n");
            }
        }
        free(buf);
        return 0;
    }

    if (strcmp(cmd, "write") == 0) {
        if (argc < 4) {
            fprintf(stderr, "usage: kpatch_cli write <hex_va> <in_file>\n");
            return 2;
        }
        uint64_t kva = parse_u64(argv[2]);
        FILE *f = fopen(argv[3], "rb");
        if (!f) { perror(argv[3]); return 1; }
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (sz <= 0 || (uint64_t)sz > MAX_RW_LEN) {
            fprintf(stderr, "file size %ld out of range 1..%u\n", sz, MAX_RW_LEN);
            fclose(f);
            return 2;
        }
        uint8_t *buf = malloc((size_t)sz);
        if (!buf) { fclose(f); return 1; }
        if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
            perror("fread");
            free(buf);
            fclose(f);
            return 1;
        }
        fclose(f);
        if (call_hr(2, kva, (uint64_t)(uintptr_t)buf, (uint64_t)sz) != 0) {
            perror("hotreload(KWRITE)");
            free(buf);
            return 1;
        }
        free(buf);
        printf("ok wrote %ld bytes @ 0x%016llx\n", sz, (unsigned long long)kva);
        return 0;
    }

    if (strcmp(cmd, "insn") == 0) {
        if (argc < 4) {
            fprintf(stderr, "usage: kpatch_cli insn <hex_va> <hex_u32>\n");
            return 2;
        }
        uint64_t kva = parse_u64(argv[2]);
        uint32_t insn = (uint32_t)parse_u64(argv[3]);
        if (call_hr(2, kva, (uint64_t)(uintptr_t)&insn, 4ULL) != 0) {
            perror("hotreload(INSN)");
            return 1;
        }
        printf("ok insn 0x%08x @ 0x%016llx\n", insn, (unsigned long long)kva);
        return 0;
    }

    if (strcmp(cmd, "multi") == 0) {
        int n = argc - 2;
        if (n <= 0 || (uint64_t)n > MAX_MULTI) {
            fprintf(stderr, "usage: kpatch_cli multi <va:u32> ... (1..%u)\n", MAX_MULTI);
            return 2;
        }
        struct multi_insn_entry ents[MAX_MULTI];
        memset(ents, 0, sizeof(ents));
        for (int i = 0; i < n; i++) {
            char *colon = strchr(argv[2 + i], ':');
            if (!colon) {
                fprintf(stderr, "expected va:u32, got %s\n", argv[2 + i]);
                return 2;
            }
            *colon = '\0';
            ents[i].kva = parse_u64(argv[2 + i]);
            ents[i].insn = (uint32_t)parse_u64(colon + 1);
        }
        if (call_hr(3, (uint64_t)(uintptr_t)ents, (uint64_t)n, 0) != 0) {
            perror("hotreload(MULTI)");
            return 1;
        }
        printf("ok patched %d insns atomically\n", n);
        return 0;
    }

    if (strcmp(cmd, "pac") == 0) {
        if (argc < 7) {
            fprintf(stderr, "usage: kpatch_cli pac <slot_va> <target_va> <key:0-3> <addr_div:0-1> <div_hex>\n");
            return 2;
        }
        uint64_t slot_va = parse_u64(argv[2]);
        uint64_t target_va = parse_u64(argv[3]);
        uint64_t key = parse_u64(argv[4]) & 3ULL;
        uint64_t addr_div = parse_u64(argv[5]) & 1ULL;
        uint64_t div = parse_u64(argv[6]) & 0xFFFFULL;
        uint64_t flags = key | (addr_div << 2) | (div << 16);
        if (call_hr(4, slot_va, target_va, flags) != 0) {
            perror("hotreload(PAC)");
            return 1;
        }
        printf("ok pac-signed 0x%016llx -> [0x%016llx] (key=%llu addr_div=%llu div=0x%04llx)\n",
               (unsigned long long)target_va, (unsigned long long)slot_va,
               (unsigned long long)key, (unsigned long long)addr_div, (unsigned long long)div);
        return 0;
    }

    if (strcmp(cmd, "kexec-info") == 0) {
        struct kexec_info_out ki;
        memset(&ki, 0, sizeof(ki));
        if (call_hr(5, (uint64_t)(uintptr_t)&ki, 0, 0) != 0) {
            perror("hotreload(KEXEC_INFO)");
            return 1;
        }
        printf("{\"magic\":\"0x%016llx\",\"carveout_base\":\"0x%016llx\","
               "\"boot_args_phys\":\"0x%016llx\",\"kernel_phys_base\":\"0x%016llx\","
               "\"top_of_kdata\":\"0x%016llx\",\"xnu_start_phys\":\"0x%016llx\","
               "\"kc_size\":%llu,\"region_a_phys\":\"0x%016llx\","
               "\"region_b_phys\":\"0x%016llx\",\"region_b_len\":%llu,"
               "\"region_b_ready\":%llu,\"boot_count\":%llu}\n",
               (unsigned long long)ki.magic,
               (unsigned long long)ki.carveout_base,
               (unsigned long long)ki.boot_args_phys,
               (unsigned long long)ki.kernel_phys_base,
               (unsigned long long)ki.top_of_kdata,
               (unsigned long long)ki.xnu_start_phys,
               (unsigned long long)ki.kc_size,
               (unsigned long long)ki.region_a_phys,
               (unsigned long long)ki.region_b_phys,
               (unsigned long long)ki.region_b_len,
               (unsigned long long)ki.region_b_ready,
               (unsigned long long)ki.boot_count);
        return 0;
    }

    if (strcmp(cmd, "pread") == 0) {
        if (argc < 4) {
            fprintf(stderr, "usage: kpatch_cli pread <hex_pa> <len>\n");
            return 2;
        }
        uint64_t pa = parse_u64(argv[2]);
        uint64_t len = parse_u64(argv[3]);
        if (len == 0 || len > 4096) return 2;
        uint8_t *buf = malloc((size_t)len);
        if (!buf) return 1;
        if (call_hr(8, pa, (uint64_t)(uintptr_t)buf, len) != 0) {
            perror("hotreload(PHYS_READ)");
            free(buf);
            return 1;
        }
        for (uint64_t i = 0; i < len; i += 16) {
            printf("0x%016llx:", (unsigned long long)(pa + i));
            for (uint64_t j = 0; j < 16 && i + j < len; j++) {
                printf(" %02x", buf[i + j]);
            }
            printf("\n");
        }
        free(buf);
        return 0;
    }

    if (strcmp(cmd, "pwrite") == 0) {
        if (argc < 4) {
            fprintf(stderr, "usage: kpatch_cli pwrite <hex_pa> <in_file>\n");
            return 2;
        }
        uint64_t pa = parse_u64(argv[2]);
        FILE *f = fopen(argv[3], "rb");
        if (!f) { perror(argv[3]); return 1; }
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (sz <= 0 || sz > 4096) { fclose(f); return 2; }
        uint8_t *buf = malloc((size_t)sz);
        if (!buf) { fclose(f); return 1; }
        if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return 1; }
        fclose(f);
        if (call_hr(9, pa, (uint64_t)(uintptr_t)buf, (uint64_t)sz) != 0) {
            perror("hotreload(PHYS_WRITE)");
            free(buf);
            return 1;
        }
        free(buf);
        printf("ok pwrote %ld bytes @ pa 0x%016llx\n", sz, (unsigned long long)pa);
        return 0;
    }

    if (strcmp(cmd, "softreboot") == 0 || strcmp(cmd, "softreboot-fallback") == 0) {
        uint64_t stage_len = 0;
        if (strcmp(cmd, "softreboot") == 0) {
            if (argc < 3) {
                fprintf(stderr, "usage: kpatch_cli softreboot <kernelcache.raw>\n");
                return 2;
            }
            FILE *f = fopen(argv[2], "rb");
            if (!f) { perror(argv[2]); return 1; }
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            fseek(f, 0, SEEK_SET);
            if (sz <= 0 || (uint64_t)sz > (80ULL * 1024ULL * 1024ULL)) {
                fprintf(stderr, "kernelcache size %ld out of range (max 80 MiB)\n", sz);
                fclose(f);
                return 2;
            }
            uint8_t *buf = malloc(MAX_RW_LEN);
            if (!buf) { fclose(f); return 1; }
            uint64_t off = 0;
            while (off < (uint64_t)sz) {
                size_t want = (uint64_t)sz - off > MAX_RW_LEN ? MAX_RW_LEN : (size_t)((uint64_t)sz - off);
                if (fread(buf, 1, want, f) != want) {
                    perror("fread");
                    free(buf);
                    fclose(f);
                    return 1;
                }
                if (call_hr(6, off, (uint64_t)(uintptr_t)buf, (uint64_t)want) != 0) {
                    perror("hotreload(KEXEC_STAGE)");
                    free(buf);
                    fclose(f);
                    return 1;
                }
                off += want;
            }
            free(buf);
            fclose(f);
            stage_len = (uint64_t)sz;
            fprintf(stderr, "[kexec] staged %llu bytes into Region B; syncing filesystems...\n",
                    (unsigned long long)stage_len);
        } else {
            fprintf(stderr, "[kexec] warm-rebooting Region A fallback; syncing filesystems...\n");
        }
        sync();
        sync();
        usleep(300000);
        fprintf(stderr, "[kexec] triggering core-reset EL1 soft-reboot now!\n");
        fflush(stderr);
        if (call_hr(7, stage_len, 0, 0) != 0) {
            perror("hotreload(KEXEC_GO)");
            return 1;
        }
        return 0;
    }

    fprintf(stderr, "unknown command: %s\n", cmd);
    return 2;
}
