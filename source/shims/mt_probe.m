/*
 * mt_probe.m - Minimal multi-layer touchscreen diagnostic tool for macOS.
 *
 * Probes:
 *   1. MultitouchSupport.framework MTDevice list, power state, dimensions
 *   2. Raw contact frame callbacks (MTRegisterContactFrameCallback + MTDeviceStart)
 *   3. IOHIDManager raw input reports on Digitizer (page 0x0D) devices
 *   4. IOHIDEventSystemClient Admin property inspection + HostStateNotification
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOMessage.h>
#include <IOKit/hid/IOHIDManager.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void *MTDeviceRef;
typedef CFArrayRef (*MTDeviceCreateList_fn)(void);
typedef int (*MTDeviceGetDeviceID_fn)(MTDeviceRef, uint64_t *);
typedef int (*MTDevicePowerGetState_fn)(MTDeviceRef, int *);
typedef int (*MTDevicePowerSetState_fn)(MTDeviceRef, int);
typedef int (*MTDevicePowerSetEnabled_fn)(MTDeviceRef, int);
typedef int (*MTDeviceGetFamilyID_fn)(MTDeviceRef, int *);
typedef int (*MTDeviceGetParserType_fn)(MTDeviceRef, int *);
typedef int (*MTDeviceGetSensorSurfaceDimensions_fn)(MTDeviceRef, int *, int *);
typedef int (*MTDeviceStart_fn)(MTDeviceRef, int);
typedef int (*MTDeviceStop_fn)(MTDeviceRef);
typedef void (*MTContactCallback)(MTDeviceRef, void *, int, double, int);
typedef void (*MTRegisterContactFrameCallback_fn)(MTDeviceRef, MTContactCallback);
typedef void (*MTFullFrameCallback)(MTDeviceRef, uint8_t *, uint32_t, void *);
typedef int (*MTRegisterFullFrameCallback_fn)(MTDeviceRef, MTFullFrameCallback, void *);

typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;
typedef void (*IOHIDEventSystemClientDeviceMatchingCallback)(void *target, void *refcon, IOHIDServiceClientRef service);
typedef void (*IOHIDEventSystemClientResetCallback)(void *target, void *refcon);
extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreateWithType(CFAllocatorRef, int, CFDictionaryRef) __attribute__((weak_import));
extern CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef) __attribute__((weak_import));
extern CFTypeRef IOHIDServiceClientCopyProperty(IOHIDServiceClientRef, CFStringRef) __attribute__((weak_import));
extern Boolean IOHIDServiceClientSetProperty(IOHIDServiceClientRef, CFStringRef, CFTypeRef) __attribute__((weak_import));
extern CFTypeRef IOHIDServiceClientGetRegistryID(IOHIDServiceClientRef) __attribute__((weak_import));
extern Boolean IOHIDServiceClientConformsTo(IOHIDServiceClientRef, uint32_t, uint32_t) __attribute__((weak_import));
extern void IOHIDEventSystemClientSetMatchingMultiple(
    IOHIDEventSystemClientRef, CFArrayRef) __attribute__((weak_import));
extern void IOHIDEventSystemClientRegisterDeviceMatchingCallback(
    IOHIDEventSystemClientRef, IOHIDEventSystemClientDeviceMatchingCallback, void *, void *) __attribute__((weak_import));
extern void IOHIDEventSystemClientRegisterResetCallback(
    IOHIDEventSystemClientRef, IOHIDEventSystemClientResetCallback, void *, void *) __attribute__((weak_import));
extern void IOHIDEventSystemClientScheduleWithRunLoop(
    IOHIDEventSystemClientRef, CFRunLoopRef, CFStringRef) __attribute__((weak_import));

static volatile int g_mt_frames = 0;
static volatile int g_mt_full_frames = 0;
static volatile int g_hid_reports = 0;
static IOHIDEventSystemClientRef g_daemon_client = NULL;
static io_connect_t g_pm_root = 0;
static int g_daemon_touch_mode = 0;

static int apply_touch_mode_to_service(IOHIDServiceClientRef s, int touch_mode) {
    if (!s || !IOHIDServiceClientConformsTo || !IOHIDServiceClientSetProperty) return 0;
    if (!IOHIDServiceClientConformsTo(s, 0x0d, 0x04) && !IOHIDServiceClientConformsTo(s, 0x0d, 0x20))
        return 0;
    int16_t tm = (int16_t)touch_mode;
    CFNumberRef tmn = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt16Type, &tm);
    Boolean ok1 = IOHIDServiceClientSetProperty(s, CFSTR("InputDetectionMode"), tmn);
    Boolean ok2 = IOHIDServiceClientSetProperty(s, CFSTR("TouchDetectionMode"), tmn);
    Boolean ok3 = IOHIDServiceClientSetProperty(s, CFSTR("ScreenOn"), kCFBooleanTrue);
    CFRelease(tmn);
    uint64_t r = 0;
    CFNumberRef rid = IOHIDServiceClientGetRegistryID ? IOHIDServiceClientGetRegistryID(s) : NULL;
    if (rid) CFNumberGetValue(rid, kCFNumberSInt64Type, &r);
    fprintf(stderr, "mt_probe: svc 0x%llx InputDetectionMode=%d -> %d, TouchDetectionMode=%d -> %d, ScreenOn=1 -> %d\n",
            (unsigned long long)r, touch_mode, ok1, touch_mode, ok2, ok3);
    fflush(stderr);
    return ok1 ? 1 : 0;
}

static int apply_touch_mode_all(IOHIDEventSystemClientRef client, int touch_mode) {
    if (!client || !IOHIDEventSystemClientCopyServices) return 0;
    CFArrayRef svcs = IOHIDEventSystemClientCopyServices(client);
    if (!svcs) return 0;
    int applied = 0;
    CFIndex sn = CFArrayGetCount(svcs);
    for (CFIndex i = 0; i < sn; i++) {
        IOHIDServiceClientRef s = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, i);
        applied += apply_touch_mode_to_service(s, touch_mode);
    }
    CFRelease(svcs);
    return applied;
}

static void on_daemon_device_match(void *target, void *refcon, IOHIDServiceClientRef service) {
    (void)target; (void)refcon;
    (void)apply_touch_mode_to_service(service, g_daemon_touch_mode);
}

static void on_daemon_hid_reset(void *target, void *refcon) {
    (void)target; (void)refcon;
    /* WindowServer / hidd restarted: exit cleanly so launchd (KeepAlive=true)
     * respawns mt_probe on the fresh HID session and re-enables touch immediately. */
    fprintf(stderr, "mt_probe: IOHIDEventSystem reset detected; exiting for clean launchd respawn\n");
    fflush(stderr);
    CFRunLoopStop(CFRunLoopGetMain());
}

static void on_daemon_power_msg(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon; (void)service;
    switch (msg_type) {
    case kIOMessageCanSystemSleep:
    case kIOMessageSystemWillSleep:
        IOAllowPowerChange(g_pm_root, (long)msg_arg);
        break;
    case kIOMessageSystemHasPoweredOn:
        (void)apply_touch_mode_all(g_daemon_client, g_daemon_touch_mode);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(600 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            (void)apply_touch_mode_all(g_daemon_client, g_daemon_touch_mode);
        });
        break;
    default:
        break;
    }
}

static int run_touch_daemon(int touch_mode) {
    if (!IOHIDEventSystemClientCreateWithType || !IOHIDEventSystemClientCopyServices) {
        fprintf(stderr, "mt_probe: IOHIDEventSystemClient SPI unavailable\n");
        return 1;
    }
    g_daemon_touch_mode = touch_mode;

    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    dispatch_source_t sig_int = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, dispatch_get_main_queue());
    dispatch_source_t sig_term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(sig_int, ^{ CFRunLoopStop(CFRunLoopGetMain()); });
    dispatch_source_set_event_handler(sig_term, ^{ CFRunLoopStop(CFRunLoopGetMain()); });
    dispatch_resume(sig_int);
    dispatch_resume(sig_term);

    /* Build digitizer matching criteria (0x0D:0x04 finger touch + 0x0D:0x20 stylus). */
    CFMutableArrayRef matches = NULL;
    if (IOHIDEventSystemClientSetMatchingMultiple) {
        matches = CFArrayCreateMutable(kCFAllocatorDefault, 2, &kCFTypeArrayCallBacks);
        const int32_t pairs[2][2] = { { 0x0D, 0x04 }, { 0x0D, 0x20 } };
        for (int p = 0; p < 2; p++) {
            CFMutableDictionaryRef m = CFDictionaryCreateMutable(
                kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            CFNumberRef n_up = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pairs[p][0]);
            CFNumberRef n_u  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pairs[p][1]);
            CFDictionarySetValue(m, CFSTR("PrimaryUsagePage"), n_up);
            CFDictionarySetValue(m, CFSTR("PrimaryUsage"), n_u);
            CFRelease(n_up);
            CFRelease(n_u);
            CFArrayAppendValue(matches, m);
            CFRelease(m);
        }
    }

    /* Wait until WindowServer / IOHIDEventSystem has checked in and enumerated >= 1 digitizer
     * service (up to 90 s on cold boot). Recreating the client on empty attempts avoids staying
     * pinned to a pre-WindowServer Mach port that never delivers device-matching callbacks. */
    IOHIDEventSystemClientRef client = NULL;
    CFIndex matched_svcs = 0;
    for (int attempt = 0; attempt < 90; attempt++) {
        IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(kCFAllocatorDefault, 0, NULL);
        if (!c) c = IOHIDEventSystemClientCreateWithType(kCFAllocatorDefault, 1, NULL);
        if (c) {
            if (matches) IOHIDEventSystemClientSetMatchingMultiple(c, matches);
            CFArrayRef svcs = IOHIDEventSystemClientCopyServices(c);
            matched_svcs = svcs ? CFArrayGetCount(svcs) : 0;
            if (svcs) CFRelease(svcs);
            if (matched_svcs > 0 || attempt == 89) {
                client = c;
                break;
            }
            CFRelease(c);
        }
        sleep(1);
    }
    if (matches) CFRelease(matches);
    if (!client) {
        fprintf(stderr, "mt_probe: failed to create Admin IOHIDEventSystemClient\n");
        dispatch_source_cancel(sig_int);
        dispatch_source_cancel(sig_term);
        return 1;
    }
    g_daemon_client = client;

    if (IOHIDEventSystemClientRegisterDeviceMatchingCallback) {
        IOHIDEventSystemClientRegisterDeviceMatchingCallback(client, on_daemon_device_match, NULL, NULL);
    }
    if (IOHIDEventSystemClientRegisterResetCallback) {
        IOHIDEventSystemClientRegisterResetCallback(client, on_daemon_hid_reset, NULL, NULL);
    }
    if (IOHIDEventSystemClientScheduleWithRunLoop) {
        IOHIDEventSystemClientScheduleWithRunLoop(client, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    }

    IONotificationPortRef pm_port = NULL;
    io_object_t pm_notifier = 0;
    g_pm_root = IORegisterForSystemPower(NULL, &pm_port, on_daemon_power_msg, &pm_notifier);
    if (g_pm_root && pm_port) {
        CFRunLoopAddSource(CFRunLoopGetMain(),
                           IONotificationPortGetRunLoopSource(pm_port),
                           kCFRunLoopDefaultMode);
    }

    int initial = apply_touch_mode_all(client, touch_mode);
    /* Always re-apply once more 2s later to catch WindowServer/MultitouchHID late initialization. */
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (g_daemon_client) {
            (void)apply_touch_mode_all(g_daemon_client, g_daemon_touch_mode);
        }
    });

    fprintf(stderr, "mt_probe: daemon active (touch_mode=%d, matched=%ld, initial=%d, event-driven)\n",
            touch_mode, (long)matched_svcs, initial);
    fflush(stderr);
    CFRunLoopRun();

    dispatch_source_cancel(sig_int);
    dispatch_source_cancel(sig_term);
    if (g_pm_root) {
        IODeregisterForSystemPower(&pm_notifier);
        IOServiceClose(g_pm_root);
        if (pm_port) IONotificationPortDestroy(pm_port);
        g_pm_root = 0;
    }
    g_daemon_client = NULL;
    CFRelease(client);
    return 0;
}

static void print_cf_short(CFTypeRef v) {
    if (!v) {
        printf("(null)");
        return;
    }
    CFTypeID tid = CFGetTypeID(v);
    if (tid == CFBooleanGetTypeID()) {
        printf("%s", CFBooleanGetValue((CFBooleanRef)v) ? "true" : "false");
    } else if (tid == CFNumberGetTypeID()) {
        long long n = 0;
        CFNumberGetValue((CFNumberRef)v, kCFNumberLongLongType, &n);
        printf("%lld", n);
    } else if (tid == CFStringGetTypeID()) {
        char buf[128];
        if (CFStringGetCString((CFStringRef)v, buf, sizeof(buf), kCFStringEncodingUTF8))
            printf("\"%s\"", buf);
        else
            printf("\"<utf8-err>\"");
    } else {
        printf("<cf:%lu>", (unsigned long)tid);
    }
}

static void on_mt_contact(MTDeviceRef dev, void *data, int n_fingers, double ts, int frame) {
    (void)dev;
    (void)data;
    g_mt_frames++;
    if (g_mt_frames <= 10 || (g_mt_frames % 50) == 0) {
        printf("[MT-CONTACT] frame=%d total=%d fingers=%d ts=%.3f\n", frame, g_mt_frames, n_fingers, ts);
        fflush(stdout);
    }
}

static void on_mt_full_frame(MTDeviceRef dev, uint8_t *buf, uint32_t len, void *ctx) {
    (void)dev;
    (void)ctx;
    g_mt_full_frames++;
    if (g_mt_full_frames <= 10 || (g_mt_full_frames % 50) == 0) {
        printf("[MT-RAW] total=%d len=%u bytes=", g_mt_full_frames, len);
        for (uint32_t i = 0; buf && i < len && i < 16; i++) printf("%02x", buf[i]);
        printf("\n");
        fflush(stdout);
    }
}

static uint8_t g_rep_buf[8192];
static void on_hid_report(void *ctx, IOReturn res, void *sender, IOHIDReportType type,
                          uint32_t reportID, uint8_t *report, CFIndex len) {
    (void)ctx;
    (void)sender;
    g_hid_reports++;
    if (g_hid_reports <= 10 || (g_hid_reports % 50) == 0) {
        printf("[HID] cnt=%d res=0x%x type=%d id=0x%x len=%ld bytes=",
               g_hid_reports, res, type, reportID, (long)len);
        for (CFIndex i = 0; i < len && i < 16; i++) printf("%02x", report[i]);
        printf("\n");
        fflush(stdout);
    }
}

int main(int argc, char **argv) {
    int do_start = 0, do_power = 0, do_host = 0, do_reports = 0, skip_mt = 0, daemon_mode = 0;
    int touch_mode = -1;
    int watch_sec = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--start") == 0) do_start = 1;
        else if (strcmp(argv[i], "--power-on") == 0) do_power = 1;
        else if (strcmp(argv[i], "--host-state") == 0) do_host = 1;
        else if (strcmp(argv[i], "--reports") == 0) do_reports = 1;
        else if (strcmp(argv[i], "--skip-mt") == 0) skip_mt = 1;
        else if (strcmp(argv[i], "--daemon") == 0) daemon_mode = 1;
        else if (strcmp(argv[i], "--touch-mode") == 0 && i + 1 < argc) {
            touch_mode = atoi(argv[++i]);
            skip_mt = 1;
        }
        else if (strcmp(argv[i], "--watch") == 0 && i + 1 < argc) watch_sec = atoi(argv[++i]);
    }
    if (daemon_mode) {
        return run_touch_daemon(touch_mode >= 0 ? touch_mode : 0);
    }

    if (!skip_mt) {
    printf("=== Layer 1: MultitouchSupport.framework ===\n");
    void *mt = dlopen("/System/Library/PrivateFrameworks/MultitouchSupport.framework/MultitouchSupport", RTLD_LAZY);
    if (!mt) {
        printf("dlopen MultitouchSupport failed: %s\n", dlerror());
    } else {
        MTDeviceCreateList_fn create_list = dlsym(mt, "MTDeviceCreateList");
        MTDeviceGetDeviceID_fn get_id = dlsym(mt, "MTDeviceGetDeviceID");
        MTDevicePowerGetState_fn get_pwr = dlsym(mt, "MTDevicePowerGetState");
        MTDevicePowerSetState_fn set_pwr_state = dlsym(mt, "MTDevicePowerSetState");
        MTDevicePowerSetEnabled_fn set_pwr = dlsym(mt, "MTDevicePowerSetEnabled");
        MTDeviceGetFamilyID_fn get_fam = dlsym(mt, "MTDeviceGetFamilyID");
        MTDeviceGetParserType_fn get_pt = dlsym(mt, "MTDeviceGetParserType");
        MTDeviceGetSensorSurfaceDimensions_fn get_dim = dlsym(mt, "MTDeviceGetSensorSurfaceDimensions");
        MTDeviceStart_fn mt_start = dlsym(mt, "MTDeviceStart");
        MTRegisterContactFrameCallback_fn reg_cb = dlsym(mt, "MTRegisterContactFrameCallback");
        MTRegisterFullFrameCallback_fn reg_full = dlsym(mt, "MTRegisterFullFrameCallback");
        CFArrayRef list = create_list ? create_list() : NULL;
        CFIndex n = list ? CFArrayGetCount(list) : 0;
        printf("MTDeviceCreateList count=%ld\n", (long)n);
        for (CFIndex i = 0; i < n; i++) {
            MTDeviceRef d = (MTDeviceRef)CFArrayGetValueAtIndex(list, i);
            uint64_t did = 0;
            int pwr = -1, fam = -1, pt = -1, w = 0, h = 0;
            if (get_id) get_id(d, &did);
            int pr = get_pwr ? get_pwr(d, &pwr) : -1;
            if (get_fam) get_fam(d, &fam);
            if (get_pt) get_pt(d, &pt);
            if (get_dim) get_dim(d, &w, &h);
            printf("  [%ld] dev=%p id=0x%llx fam=0x%x parser=%d pwr=%d (rc=0x%x) dim=%dx%d\n",
                   (long)i, d, (unsigned long long)did, fam, pt, pwr, pr, w, h);
            if (do_power) {
                if (set_pwr_state) {
                    int sr = set_pwr_state(d, 1);
                    printf("       MTDevicePowerSetState(1) -> 0x%x\n", sr);
                } else if (set_pwr) {
                    int sr = set_pwr(d, 1);
                    printf("       MTDevicePowerSetEnabled(1) -> 0x%x\n", sr);
                }
            }
            if (do_start && mt_start) {
                if (reg_cb) reg_cb(d, on_mt_contact);
                if (reg_full) {
                    int fr = reg_full(d, on_mt_full_frame, NULL);
                    printf("       MTRegisterFullFrameCallback -> 0x%x\n", fr);
                }
                int sr = mt_start(d, 0x30000000);
                printf("       MTDeviceStart(0x30000000) -> 0x%x\n", sr);
                if (sr != 0) {
                    int sr2 = mt_start(d, 0);
                    printf("       MTDeviceStart(0) -> 0x%x\n", sr2);
                }
            }
        }
        if (list) CFRelease(list);
    }
    }

    if (do_reports) {
        printf("=== Layer 1b: IOHIDManager (page 0x0D) ===\n");
        IOHIDManagerRef mgr = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        int page = 0x0d;
        CFNumberRef pnum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &page);
        CFStringRef pkey = CFSTR(kIOHIDDeviceUsagePageKey);
        CFDictionaryRef match = CFDictionaryCreate(kCFAllocatorDefault, (const void **)&pkey,
            (const void **)&pnum, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        IOHIDManagerSetDeviceMatching(mgr, match);
        IOHIDManagerScheduleWithRunLoop(mgr, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        IOReturn or = IOHIDManagerOpen(mgr, kIOHIDOptionsTypeNone);
        CFSetRef devs = IOHIDManagerCopyDevices(mgr);
        CFIndex dn = devs ? CFSetGetCount(devs) : 0;
        printf("IOHIDManagerOpen rc=0x%x devices=%ld\n", or, (long)dn);
        if (devs && dn > 0) {
            IOHIDDeviceRef *arr = calloc((size_t)dn, sizeof(IOHIDDeviceRef));
            CFSetGetValues(devs, (const void **)arr);
            for (CFIndex i = 0; i < dn; i++) {
                CFNumberRef u = IOHIDDeviceGetProperty(arr[i], CFSTR(kIOHIDPrimaryUsageKey));
                int uv = -1;
                if (u) CFNumberGetValue(u, kCFNumberIntType, &uv);
                IOReturn dor = IOHIDDeviceOpen(arr[i], kIOHIDOptionsTypeNone);
                IOHIDDeviceRegisterInputReportCallback(arr[i], g_rep_buf, sizeof(g_rep_buf), on_hid_report, NULL);
                IOHIDDeviceScheduleWithRunLoop(arr[i], CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
                printf("  hid[%ld] usage=0x%x open=0x%x\n", (long)i, uv, dor);
            }
            free(arr);
        }
        if (devs) CFRelease(devs);
        CFRelease(match);
        CFRelease(pnum);
    }

    printf("=== Layer 2: IOHIDEventSystemClient (Admin=1) ===\n");
    if (IOHIDEventSystemClientCreateWithType && IOHIDEventSystemClientCopyServices) {
        IOHIDEventSystemClientRef client = IOHIDEventSystemClientCreateWithType(kCFAllocatorDefault, 1, NULL);
        if (!client) {
            printf("IOHIDEventSystemClientCreateWithType(1) returned NULL\n");
        } else {
            CFArrayRef svcs = IOHIDEventSystemClientCopyServices(client);
            CFIndex sn = svcs ? CFArrayGetCount(svcs) : 0;
            for (CFIndex i = 0; i < sn; i++) {
                IOHIDServiceClientRef s = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, i);
                if (!IOHIDServiceClientConformsTo(s, 0x0d, 0x04) && !IOHIDServiceClientConformsTo(s, 0x0d, 0x20))
                    continue;
                CFNumberRef rid = IOHIDServiceClientGetRegistryID(s);
                uint64_t r = 0;
                if (rid) CFNumberGetValue(rid, kCFNumberSInt64Type, &r);
                CFTypeRef nhs = IOHIDServiceClientCopyProperty(s, CFSTR("NeedsHostState"));
                CFTypeRef duuid = IOHIDServiceClientCopyProperty(s, CFSTR("displayUUID"));
                CFTypeRef dint = IOHIDServiceClientCopyProperty(s, CFSTR("DisplayIntegrated"));
                CFTypeRef pup = IOHIDServiceClientCopyProperty(s, CFSTR("PrimaryUsagePage"));
                CFTypeRef pu = IOHIDServiceClientCopyProperty(s, CFSTR("PrimaryUsage"));
                printf("  svc 0x%llx usage=", (unsigned long long)r);
                print_cf_short(pup); printf("/"); print_cf_short(pu);
                printf(" NeedsHostState="); print_cf_short(nhs);
                printf(" DisplayIntegrated="); print_cf_short(dint);
                printf(" displayUUID="); print_cf_short(duuid);
                printf("\n");
                if (do_host) {
                    CFStringRef keys[3] = { CFSTR("ScreenOn"), CFSTR("GraphicsOrientation"), CFSTR("DeviceOrientation") };
                    int ori = 3;
                    CFNumberRef orin = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &ori);
                    CFTypeRef vals[3] = { kCFBooleanTrue, orin, orin };
                    CFDictionaryRef hs = CFDictionaryCreate(kCFAllocatorDefault, (const void **)keys, vals, 3,
                        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
                    Boolean ok = IOHIDServiceClientSetProperty(s, CFSTR("HostStateNotification"), hs);
                    printf("       set HostStateNotification(ScreenOn=1) -> %d\n", ok);
                    CFRelease(hs);
                    CFRelease(orin);
                }
                if (touch_mode >= 0) {
                    int16_t tm = (int16_t)touch_mode;
                    CFNumberRef tmn = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt16Type, &tm);
                    Boolean ok1 = IOHIDServiceClientSetProperty(s, CFSTR("InputDetectionMode"), tmn);
                    Boolean ok2 = IOHIDServiceClientSetProperty(s, CFSTR("TouchDetectionMode"), tmn);
                    Boolean ok3 = IOHIDServiceClientSetProperty(s, CFSTR("ScreenOn"), kCFBooleanTrue);
                    printf("       set InputDetectionMode=%d -> %d, TouchDetectionMode=%d -> %d, ScreenOn=1 -> %d\n",
                           touch_mode, ok1, touch_mode, ok2, ok3);
                    CFRelease(tmn);
                }
                if (nhs) CFRelease(nhs);
                if (duuid) CFRelease(duuid);
                if (dint) CFRelease(dint);
                if (pup) CFRelease(pup);
                if (pu) CFRelease(pu);
            }
            if (svcs) CFRelease(svcs);
            CFRelease(client);
        }
    }

    if (watch_sec > 0) {
        printf("Watching for %d seconds (tap screen now)...\n", watch_sec);
        fflush(stdout);
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, watch_sec, false);
        printf("Done: mt_frames=%d mt_full_frames=%d hid_reports=%d\n", g_mt_frames, g_mt_full_frames, g_hid_reports);
    }
    return 0;
}
