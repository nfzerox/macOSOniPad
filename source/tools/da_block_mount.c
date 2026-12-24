/*
 * da_block_mount.c - macOS DiskArbitration mount blocker for safe internal NVMe dual-boot.
 *
 * Adapted from a12z-linux/scripts/install/da_block_mount.c.
 * While running, refuses every new volume mount on the host Mac EXCEPT the volume
 * named by ALLOW_VOLNAME (e.g., ALLOW_VOLNAME=macOS-iPad). Prevents macOS from ever
 * mounting or modifying stock iPadOS System/Data/Preboot/VM APFS volumes when the
 * iPad's internal NVMe is exposed over USB mass storage.
 */

#include <DiskArbitration/DiskArbitration.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int vol_is_allowed(const char *vol, const char *allow_list) {
    if (!vol || !*vol || !allow_list || !*allow_list) return 0;
    const char *p = allow_list;
    size_t vlen = strlen(vol);
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == vlen && strncmp(p, vol, len) == 0) return 1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static DADissenterRef approve_mount(DADiskRef disk, void *ctx) {
    (void)ctx;
    const char *bsd = DADiskGetBSDName(disk);
    CFDictionaryRef desc = DADiskCopyDescription(disk);
    char vol[256] = "";
    const char *allow = getenv("ALLOW_VOLNAME");
    int block = 1;

    if (desc) {
        CFStringRef name = CFDictionaryGetValue(desc, kDADiskDescriptionVolumeNameKey);
        if (name) {
            CFStringGetCString(name, vol, sizeof(vol), kCFStringEncodingUTF8);
        }
        CFRelease(desc);
    }

    if (vol_is_allowed(vol, allow)) {
        block = 0;
    }

    printf("[da_block_mount] mount request %s (%s) -> %s\n",
           bsd ? bsd : "?", vol[0] ? vol : "<unnamed>", block ? "DENIED" : "ALLOWED");
    fflush(stdout);

    if (block) {
        return DADissenterCreate(kCFAllocatorDefault, kDAReturnNotPermitted,
                                 CFSTR("da_block_mount: protecting iPadOS APFS volumes"));
    }
    return NULL;
}

int main(void) {
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (!session) {
        fprintf(stderr, "Error: DASessionCreate failed\n");
        return 1;
    }
    DARegisterDiskMountApprovalCallback(session, NULL, approve_mount, NULL);
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);

    const char *allow = getenv("ALLOW_VOLNAME");
    printf("[da_block_mount] Active — denying all new mounts%s%s\n",
           (allow && *allow) ? " except volume: " : "",
           (allow && *allow) ? allow : "");
    fflush(stdout);

    CFRunLoopRun();
    return 0;
}
