/*
 * bt_btsync_j317.c — Enable Broadcom BD_VSC_OP_BT_SYNC (0x16) and BCM4377B2
 * (2018 A12X iPad Pro) chipset ID mapping in macOS bluetoothd.
 *
 * On 2018 A12X (J317/J318/J320/J321, BCM4377B2), macOS bluetoothd's LMP
 * subversion switch only maps BCM4377B3 (0x92 -> 0x13 BCM_4377), leaving the
 * global chipset ID at default 1 (BCM_4350C2), which causes
 * BTChipController::setChipsetID() to abort with "Unable to get macOS chipset ID"
 * and terminate the core stack right after HCI/ACL/SCO/A2DP bring-up.
 *
 * Dynamically locates both BTChipController::getInstance()'s singleton pointer
 * and the global chipset ID cell in __DATA (zero hardcoded build offsets),
 * keeping /usr/sbin/bluetoothd untouched on disk.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <os/log.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { \
        const void *replacement; \
        const void *replacee; \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, \
        (const void *)(unsigned long)&_replacee \
    };

static IOReturn my_IOPMAssertionDeclareUserActivity(CFStringRef AssertionName,
                                                    IOPMUserActiveType userType,
                                                    IOPMAssertionID *AssertionID) {
    if (AssertionName && CFEqual(AssertionName, CFSTR("Bluetooth LE HID Activity"))) {
        if (AssertionID) *AssertionID = 0;
        return kIOReturnSuccess;
    }
    return IOPMAssertionDeclareUserActivity(AssertionName, userType, AssertionID);
}
DYLD_INTERPOSE(my_IOPMAssertionDeclareUserActivity, IOPMAssertionDeclareUserActivity)

#define BTD_CHIP_ID_OFF       0x368ULL
#define BTD_VSC_TABLE_DEF_OFF 0xa8ULL
#define BTD_VSC_OP_BT_SYNC    0x16u
#define BTD_CHIPSET_BCM_4377  0x13u

static bool is_a12x_board(void) {
    io_service_t plat = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"));
    if (!plat) return false;
    bool match = false;
    CFTypeRef compat = IORegistryEntryCreateCFProperty(plat, CFSTR("compatible"), kCFAllocatorDefault, 0);
    if (compat && CFGetTypeID(compat) == CFDataGetTypeID()) {
        const char *p = (const char *)CFDataGetBytePtr((CFDataRef)compat);
        CFIndex len = CFDataGetLength((CFDataRef)compat);
        for (CFIndex off = 0; off < len; ) {
            size_t slen = strnlen(p + off, (size_t)(len - off));
            /* Board names only: "iPad8,1" is also a prefix of the A12Z models iPad8,10-12. */
            if (strncmp(p + off, "J317", 4) == 0 || strncmp(p + off, "J318", 4) == 0 ||
                strncmp(p + off, "J320", 4) == 0 || strncmp(p + off, "J321", 4) == 0) {
                match = true;
                break;
            }
            off += (CFIndex)slen + 1;
        }
    }
    if (compat) CFRelease(compat);
    IOObjectRelease(plat);
    return match;
}

static int64_t decode_adrp_page(uintptr_t pc, uint32_t insn) {
    uint32_t immlo = (insn >> 29) & 3u;
    uint32_t immhi = (insn >> 5) & 0x7ffffu;
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);
    return (int64_t)(pc & ~0xfffULL) + (imm << 12);
}

static volatile uintptr_t *find_chip_ctrl_singleton(const struct mach_header_64 *mh) {
    unsigned long text_sz = 0;
    const uint8_t *text = getsectiondata(mh, "__TEXT", "__text", &text_sz);
    if (!text || text_sz < 64) return NULL;

    uintptr_t text_lo = (uintptr_t)text;
    uintptr_t text_hi = text_lo + (uintptr_t)text_sz;
    const uint32_t *insns = (const uint32_t *)text;
    size_t n = text_sz / 4;

    for (size_t i = 0; i + 1 < n; i++) {
        uint32_t w0 = insns[i];
        uint32_t w1 = insns[i + 1];
        if ((w0 & 0xfc000000u) != 0x94000000u) continue;
        if ((w1 & 0xffffffe0u) != 0xb9436800u) continue;

        int64_t imm26 = (int64_t)(w0 & 0x03ffffffu);
        if (imm26 & (1LL << 25)) imm26 -= (1LL << 26);
        uintptr_t callee = text_lo + (uintptr_t)(i * 4) + (uintptr_t)(imm26 * 4);
        if (callee < text_lo || callee + 28 > text_hi) continue;

        const uint32_t *c = (const uint32_t *)callee;
        if ((c[0] & 0x9f00001fu) != 0x90000008u) continue;
        if ((c[1] & 0xffc003ffu) != 0xf9400108u) continue;
        if (c[2] != 0xb100051fu) continue;
        if ((c[3] & 0xff00001fu) != 0x54000001u) continue;
        if ((c[4] & 0x9f00001fu) != 0x90000008u) continue;
        if ((c[5] & 0xffc003ffu) != 0xf9400100u) continue;
        if (c[6] != 0xd65f03c0u) continue;

        int64_t page = decode_adrp_page(callee + 16, c[4]);
        uint64_t off = (uint64_t)((c[5] >> 10) & 0xfffu) * 8ULL;
        return (volatile uintptr_t *)(uintptr_t)(page + (int64_t)off);
    }
    return NULL;
}

/*
 * Dynamically locate the global macOS chipset ID cell read by getChipsetID():
 *   sub  w8, w1, #0xfa0   (0x513e8028)
 *   cmp  w8, #0x3e8       (0x710fa11f)
 *   b.lo ...              ((w & 0xff00001f) == 0x54000003)
 *   bl   getChipsetID     ((w & 0xfc000000) == 0x94000000)
 *   cmp  w0, #1           (0x7100041f)
 * where getChipsetID is: adrp x8, page ; ldr w0, [x8, #imm] ; ret
 */
static volatile uint32_t *find_global_chipset_id(const struct mach_header_64 *mh) {
    unsigned long text_sz = 0;
    const uint8_t *text = getsectiondata(mh, "__TEXT", "__text", &text_sz);
    if (!text || text_sz < 64) return NULL;

    uintptr_t text_lo = (uintptr_t)text;
    uintptr_t text_hi = text_lo + (uintptr_t)text_sz;
    const uint32_t *insns = (const uint32_t *)text;
    size_t n = text_sz / 4;

    for (size_t i = 0; i + 4 < n; i++) {
        if (insns[i] != 0x513e8028u) continue;
        if (insns[i + 1] != 0x710fa11fu) continue;
        if ((insns[i + 2] & 0xff00001fu) != 0x54000003u) continue;
        if ((insns[i + 3] & 0xfc000000u) != 0x94000000u) continue;
        if (insns[i + 4] != 0x7100041fu) continue;

        int64_t imm26 = (int64_t)(insns[i + 3] & 0x03ffffffu);
        if (imm26 & (1LL << 25)) imm26 -= (1LL << 26);
        uintptr_t callee = text_lo + (uintptr_t)((i + 3) * 4) + (uintptr_t)(imm26 * 4);
        if (callee < text_lo || callee + 12 > text_hi) continue;

        const uint32_t *c = (const uint32_t *)callee;
        if ((c[0] & 0x9f00001fu) != 0x90000008u) continue;
        if ((c[1] & 0xffc003ffu) != 0xb9400100u) continue;
        if (c[2] != 0xd65f03c0u) continue;

        int64_t page = decode_adrp_page(callee, c[0]);
        uint64_t off = (uint64_t)((c[1] >> 10) & 0xfffu) * 4ULL;
        return (volatile uint32_t *)(uintptr_t)(page + (int64_t)off);
    }
    return NULL;
}

static void *btsync_thread(void *arg) {
    (void)arg;
    os_log_t log = os_log_create("com.macosonipad.btsync", "init");

    const struct mach_header_64 *bt_mh = NULL;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "/bluetoothd")) {
            bt_mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
            break;
        }
    }
    if (!bt_mh) return NULL;

    bool a12x = is_a12x_board();
    volatile uint32_t *global_chip_id = a12x ? find_global_chipset_id(bt_mh) : NULL;
    if (global_chip_id) {
        os_log(log, "A12X BCM4377B2 mode: resolved global chipset ID at +0x%llx (cur=%u)",
               (unsigned long long)((uintptr_t)global_chip_id - (uintptr_t)bt_mh),
               *global_chip_id);
    }

    volatile uintptr_t *singleton_ptr = find_chip_ctrl_singleton(bt_mh);
    if (!singleton_ptr) {
        os_log_error(log, "Could not dynamically locate BTChipController singleton in bluetoothd");
        return NULL;
    }
    os_log(log, "Resolved BTChipController singleton at +0x%llx",
           (unsigned long long)((uintptr_t)singleton_ptr - (uintptr_t)bt_mh));

    int wait_iters = 0, fast_iters = 0;
    for (;;) {
        if (global_chip_id && *global_chip_id == 1u) {
            *global_chip_id = BTD_CHIPSET_BCM_4377;
            os_log(log, "Mapped A12X BCM4377B2 default chipset ID 1 -> 0x%x (BCM_4377)",
                   BTD_CHIPSET_BCM_4377);
        }

        uintptr_t ctrl = *singleton_ptr;
        if (ctrl > 0x100000000ULL) {
            volatile uint32_t *chip_id = (volatile uint32_t *)(ctrl + BTD_CHIP_ID_OFF);
            volatile uint8_t *vsc_table = (volatile uint8_t *)(ctrl + BTD_VSC_TABLE_DEF_OFF);
            if (*chip_id != 0 && vsc_table[1] == 1) {
                if (vsc_table[BTD_VSC_OP_BT_SYNC] == 0) {
                    vsc_table[BTD_VSC_OP_BT_SYNC] = 1;
                    os_log(log, "Enabled BD_VSC_OP_BT_SYNC on BTChipController (chip_id=%u)",
                           *chip_id);
                }
                if (!a12x) {
                    /* Already enabled: monitor at very low cadence (5 s) in case controller resets after sleep. */
                    wait_iters = 0;
                    sleep(5);
                    continue;
                }
                if (fast_iters >= 20000) {
                    sleep(2);
                    continue;
                }
            }
        }
        if (!a12x) {
            /* Fast 50 ms poll for first 30 s of bringup, then back off to 500 ms when Bluetooth is off. */
            if (wait_iters < 600) {
                wait_iters++;
                usleep(50000);
            } else {
                usleep(500000);
            }
            continue;
        }
        /* A12X: poll at 500 us during first 10 s of chip bring-up so BCM4377B2 chipset ID
         * is mapped before setChipsetID() runs, then back off to 100 ms. */
        if (fast_iters < 20000) {
            fast_iters++;
            usleep(500);
        } else {
            usleep(100000);
        }
    }
    return NULL;
}

__attribute__((constructor))
static void init_btsync(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, btsync_thread, NULL) == 0) {
        pthread_detach(th);
    }
}
