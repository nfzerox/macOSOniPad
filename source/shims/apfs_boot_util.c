/*
 * apfs_boot_util.c - Dual-mode (single-volume & split-volume) APFS boot helper
 * for macOS on iPad.
 *
 * macOS launchd invokes:
 *   /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util 1
 *   /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util 2
 *
 * Reads IODeviceTree:/filesystems/fstab:
 *   - Split-volume mode (when `data-vol` entry exists with `vol.fs_spec`):
 *     Leaves `/` (Macintosh HD, Role: System) read-only, ensures `/dev` is
 *     mounted, and mounts ONLY the explicit macOS `preboot-vol`, `vm-vol`, and
 *     `data-vol` slices onto `/System/Volumes/{Preboot,VM,Data}` via mount_apfs
 *     (never touching stock iPadOS slices on disk1s1..disk1s7). Mounting Data
 *     triggers the in-kernel firmlink cave (MNT_EXT_ROOT_DATA_VOL + 18 firmlinks).
 *   - Single-volume mode (no `data-vol` entry):
 *     Upgrades `/` to read-write and ensures `/dev` is mounted (unchanged).
 */

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#ifndef SBC_SKIP_AUTH
#define SBC_SKIP_AUTH 0x0040  /* macOS 27/XNU 26C91 _graftdmg bit 6 (com.apple.private.vfs.graftdmg-skip-auth) */
#endif
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static bool dt_read_cstr(const char *dt_path, CFStringRef prop, char *out, size_t out_sz) {
    io_registry_entry_t entry = IORegistryEntryFromPath(kIOMainPortDefault, dt_path);
    if (!entry) return false;
    CFTypeRef val = IORegistryEntryCreateCFProperty(entry, prop, kCFAllocatorDefault, 0);
    IOObjectRelease(entry);
    if (!val) return false;

    bool ok = false;
    if (CFGetTypeID(val) == CFDataGetTypeID()) {
        CFIndex len = CFDataGetLength((CFDataRef)val);
        if (len > 0) {
            size_t copy = (size_t)len < out_sz - 1 ? (size_t)len : out_sz - 1;
            memcpy(out, CFDataGetBytePtr((CFDataRef)val), copy);
            out[copy] = '\0';
            ok = (out[0] != '\0');
        }
    } else if (CFGetTypeID(val) == CFStringGetTypeID()) {
        ok = CFStringGetCString((CFStringRef)val, out, (CFIndex)out_sz, kCFStringEncodingUTF8) &&
             (out[0] != '\0');
    }
    CFRelease(val);
    return ok;
}

static bool is_mounted_at(const char *mntpoint) {
    struct statfs sfs;
    if (statfs(mntpoint, &sfs) != 0) return false;
    return strcmp(sfs.f_mntonname, mntpoint) == 0;
}

static int run_mount_apfs(const char *dev_spec, const char *mntpoint, const char *opts) {
    if (is_mounted_at(mntpoint)) return 0;

    const char *bin = "/System/Library/Filesystems/apfs.fs/Contents/Resources/mount_apfs";
    if (access(bin, X_OK) != 0) bin = "/sbin/mount_apfs";

    char *argv[8];
    int argc = 0;
    argv[argc++] = (char *)bin;
    if (opts && opts[0]) {
        argv[argc++] = "-o";
        argv[argc++] = (char *)opts;
    }
    argv[argc++] = (char *)dev_spec;
    argv[argc++] = (char *)mntpoint;
    argv[argc] = NULL;

    /* Wait briefly if the APFS BSD device node is still attaching. */
    for (int i = 0; i < 40 && access(dev_spec, F_OK) != 0; i++) {
        usleep(100000);
    }

    pid_t pid = 0;
    int rc = posix_spawn(&pid, bin, NULL, NULL, argv, environ);
    if (rc != 0) return rc;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static void mount_dt_vol(const char *node_name, const char *default_opts) {
    char dt_path[128];
    char spec[128];
    char mnt[256];
    char opts[128];

    snprintf(dt_path, sizeof(dt_path), "IODeviceTree:/filesystems/fstab/%s", node_name);
    if (!dt_read_cstr(dt_path, CFSTR("vol.fs_spec"), spec, sizeof(spec))) return;
    if (!dt_read_cstr(dt_path, CFSTR("vol.fs_file"), mnt, sizeof(mnt))) return;
    if (!dt_read_cstr(dt_path, CFSTR("vol.fs_mntopts"), opts, sizeof(opts))) {
        strlcpy(opts, default_opts ? default_opts : "nobrowse", sizeof(opts));
    }

    (void)run_mount_apfs(spec, mnt, opts);
}

static void graft_cryptex_if_present(
    const char *dmg_path,
    const char *hash_path,
    const char *mount_dir,
    uint32_t fcc
) {
    if (access(dmg_path, R_OK) != 0 || access(hash_path, R_OK) != 0) return;

    /* Skip if already grafted (or populated directly on Preboot in legacy symlink mode). */
    char probe[320];
    snprintf(probe, sizeof(probe), "%s/System", mount_dir);
    if (access(probe, F_OK) == 0) return;

    (void)mkdir("/System/Volumes/Preboot/Cryptexes", 0755);
    (void)mkdir(mount_dir, 0755);

    int dmg_fd = open(dmg_path, O_RDONLY);
    if (dmg_fd < 0) return;
    int hash_fd = open(hash_path, O_RDONLY);
    if (hash_fd < 0) {
        close(dmg_fd);
        return;
    }

    graftdmg_args_un args;
    memset(&args, 0, sizeof(args));
    args.sbc_args.sbc_version = GRAFTDMG_SECURE_BOOT_CRYPTEX_ARGS_VERSION;
    args.sbc_args.sbc_4cc = fcc;
    args.sbc_args.sbc_authentic_manifest_fd = -1;
    args.sbc_args.sbc_user_manifest_fd = -1;
    args.sbc_args.sbc_payload_fd = hash_fd;
    /* Note: omit SBC_PRESERVE_MOUNT (0x1), which requires on-disk APFS_VOL_ROLE_PREBOOT (0x10). */
    args.sbc_args.sbc_flags = SBC_SKIP_AUTH | SBC_SYSTEM_CONTENT | SBC_PRESERVE_GRAFT;

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    (void)syscall(SYS_graftdmg, dmg_fd, mount_dir, GRAFTDMG_CRYPTEX_BOOT, &args);
#pragma clang diagnostic pop

    close(hash_fd);
    close(dmg_fd);
}

static void mount_native_cryptexes(void) {
    if (!is_mounted_at("/System/Volumes/Preboot")) return;
    graft_cryptex_if_present(
        "/System/Volumes/Preboot/cryptex1/current/app.dmg",
        "/System/Volumes/Preboot/cryptex1/current/app.dmg.root_hash",
        "/System/Volumes/Preboot/Cryptexes/App",
        0x63617379U /* 'casy' */
    );
    graft_cryptex_if_present(
        "/System/Volumes/Preboot/cryptex1/current/os.dmg",
        "/System/Volumes/Preboot/cryptex1/current/os.dmg.root_hash",
        "/System/Volumes/Preboot/Cryptexes/OS",
        0x63737973U /* 'csys' */
    );
}

static void configure_external_storage_sysctls(void) {
    int one = 1;
    /* iPadOS apfs.kext blocks external USB APFS container synthesis (Disk Utility -69499)
     * unless nx_allow_all_external_mounts=1. */
    (void)sysctlbyname("vfs.generic.apfs.nx_allow_all_external_mounts", NULL, NULL, &one, sizeof(one));
    /* iPadOS lifs.kext (FSKit FAT32/ExFAT) defaults force_vfs_xattr_emulation=0, returning
     * ENOTSUP on xattr writes and failing Finder copies to FAT32/ExFAT with error -50. */
    (void)sysctlbyname("vfs.generic.lifs.force_vfs_xattr_emulation", NULL, NULL, &one, sizeof(one));
}

int main(int argc, char **argv) {
    int phase = (argc > 1) ? atoi(argv[1]) : 1;

    configure_external_storage_sysctls();

    char data_spec[128];
    bool split_mode = dt_read_cstr(
        "IODeviceTree:/filesystems/fstab/data-vol",
        CFSTR("vol.fs_spec"),
        data_spec,
        sizeof(data_spec)
    );

    if (phase == 1) {
        /* Ensure /dev is a live devfs mount */
        struct statfs devfs;
        if (statfs("/dev", &devfs) != 0 || strcmp(devfs.f_fstypename, "devfs") != 0) {
            (void)mkdir("/dev", 0755);
            (void)mount("devfs", "/dev", MNT_DONTBROWSE, NULL);
        }

        if (split_mode) {
            /* Split-volume mode: keep `/` (Macintosh HD) read-only; mount Preboot, VM, Data,
             * and natively APFS-graft Cryptex1 App + OS DMGs if staged on Preboot. */
            mount_dt_vol("preboot-vol", "nosuid,nodev,nobrowse");
            mount_native_cryptexes();
            mount_dt_vol("vm-vol", "noexec,noatime,nobrowse");
            mount_dt_vol("data-vol", "nodev,nobrowse");
        } else {
            /* Single-volume mode: upgrade `/` to read-write */
            struct statfs sfs;
            if (statfs("/", &sfs) == 0 && (sfs.f_flags & MNT_RDONLY)) {
                char dev_copy[MNAMELEN];
                strlcpy(dev_copy, sfs.f_mntfromname, sizeof(dev_copy));
                void *mnt_data = dev_copy;
                (void)mount("apfs", "/", MNT_UPDATE, &mnt_data);
            }
        }
    } else if (phase == 2 && split_mode) {
        /* Idempotent retry in case BSD nodes finished attaching after phase 1 */
        mount_dt_vol("preboot-vol", "nosuid,nodev,nobrowse");
        mount_native_cryptexes();
        mount_dt_vol("vm-vol", "noexec,noatime,nobrowse");
        mount_dt_vol("data-vol", "nodev,nobrowse");
    }

    return 0;
}
