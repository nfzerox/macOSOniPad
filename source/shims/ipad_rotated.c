/*
 * ipad_rotated.c — Dynamic auto-rotation daemon for macOS on iPad Pro.
 *
 * Reads live gravity vectors from the AOP BMI282 accelerometer
 * (AppleSPUHIDDriver Product="accel" -> grandparent AppleSPUHIDDevice),
 * applies flat-table deadzone + 30-deg diagonal hysteresis + 450 ms dwell
 * debounce, and synchronizes:
 *   1. Display orientation via SkyLight SLSSetDisplayRotation()
 *      (SkyLight _WSDisplayRenderSpaceReferenceToScreenTransform handles touch)
 *   2. Quad-speaker stereo routing (AURotationShading AudioUnit in coreaudiod)
 *      and Apple Pencil digitizer rotation (pencil_hid_bridge) via Darwin
 *      notification "com.macosonipad.orientation" with state = (0x100 | oren).
 *   3. Manual rotations made in System Settings -> Displays via
 *      CGDisplayRegisterReconfigurationCallback().
 *
 * Orientation mapping (matching iPadOS AURotationShading & SkyLight):
 *   deg =   0  (LandscapeRight, FaceID Left)   <-> oren = 3  (gx ~ -1, gy ~  0)
 *   deg =  90  (Portrait,       FaceID Top)    <-> oren = 0  (gx ~  0, gy ~ -1)
 *   deg = 180  (LandscapeLeft,  FaceID Right)  <-> oren = 2  (gx ~ +1, gy ~  0)
 *   deg = 270  (PortraitDown,   FaceID Bottom) <-> oren = 1  (gx ~  0, gy ~ +1)
 *
 * Rotation lock: touch /var/db/.macosonipad_rotation_lock or set
 *   defaults write com.macosonipad.rotation AutoRotate -bool false
 */
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <servers/bootstrap.h>
#include <math.h>
#include <notify.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define kNotifyNameOrientation "com.macosonipad.orientation"
#define kNotifyNameDisplayCrop "com.macosonipad.display_crop"
#define kNotifyNameRotLock     "com.macosonipad.rotation_lock"
#define kNotifyNameRotLockOn   "com.macosonipad.rotation_lock.on"
#define kNotifyNameRotLockOff  "com.macosonipad.rotation_lock.off"
#define kNotifyStateValidBit   0x100ULL
#define kRotationLockPath      "/var/db/.macosonipad_rotation_lock"
#define kReportIntervalUs      200000  /* 5 Hz low-power AOP polling */
#define kDwellMs               450ULL
#define kMaxFlatGz             0.78    /* Hold orientation when lying flat */
#define kMinPlanarG            0.45    /* Need clear gravity projection in XY */
#define kCardinalHalfConeDeg   30.0    /* 30-deg deadband around each 45-deg diagonal */

typedef int32_t (*SLSSetDisplayRotation_fn)(CGDirectDisplayID display, int32_t degrees);

static SLSSetDisplayRotation_fn g_sls_set_rotation = NULL;
static int                      g_notify_token = -1;
static bool                     g_notify_valid = false;
static int                      g_crop_token = -1;
static bool                     g_crop_valid = false;
static double                   g_native_panel_aspect = 0.0;
static int                      g_lock_pub_token = -1;
static bool                     g_lock_pub_valid = false;
static int                      g_lock_on_token = -1;
static int                      g_lock_off_token = -1;
static dispatch_queue_t         g_lock_queue = NULL;

static void set_rotation_locked(bool locked);
static io_service_t             g_accel_driver = IO_OBJECT_NULL;
static IOHIDDeviceRef           g_accel_dev = NULL;
static uint8_t                  g_report_buf[64];
static io_connect_t             g_pm_root = 0;
static mach_timebase_info_data_t g_tb = { 1, 1 };
static bool                     g_verbose = false;

static int                      g_current_deg = 0;     /* physical orientation: 0, 90, 180, 270 */
static int                      g_last_sent_deg = 0;   /* last angle passed to SLSSetDisplayRotation */
static int                      g_mirror_offset = 0;   /* 90/270 shift when display 1 is mirror slave */
static bool                     g_was_mirrored = false;
static int                      g_candidate_deg = -1;
static uint64_t                 g_candidate_since_ms = 0;
static bool                     g_have_accel_baseline = false;
static double                   g_last_gx = 0.0, g_last_gy = 0.0, g_last_gz = 0.0;
static bool                     g_reconfig_registered = false;
static int apply_rotation(int deg, bool force_display);

static uint64_t now_ms(void) {
    uint64_t t = mach_absolute_time();
    uint64_t ns = (t / g_tb.denom) * g_tb.numer + ((t % g_tb.denom) * g_tb.numer) / g_tb.denom;
    return ns / 1000000ULL;
}

static int deg_to_oren(int deg) {
    int d = ((deg % 360) + 360) % 360;
    switch (d) {
        case 90:  return 0; /* Portrait */
        case 270: return 1; /* Portrait Upside Down */
        case 180: return 2; /* Landscape Left */
        case 0:
        default:  return 3; /* Landscape Right */
    }
}

static int normalize_deg(int deg) {
    int d = ((deg % 360) + 360) % 360;
    if (d == 90 || d == 180 || d == 270) return d;
    return 0;
}

static void publish_orientation(int deg) {
    int oren = deg_to_oren(deg);
    if (!g_notify_valid) {
        if (notify_register_check(kNotifyNameOrientation, &g_notify_token) == NOTIFY_STATUS_OK) {
            g_notify_valid = true;
        }
    }
    if (g_notify_valid) {
        notify_set_state(g_notify_token, kNotifyStateValidBit | (uint64_t)(oren & 3));
        notify_post(kNotifyNameOrientation);
    }
}

static bool is_auto_rotate_enabled(void) {
    struct stat st;
    if (stat(kRotationLockPath, &st) == 0) {
        return false;
    }
    Boolean valid = false;
    Boolean pref = CFPreferencesGetAppBooleanValue(CFSTR("AutoRotate"),
                                                   CFSTR("com.macosonipad.rotation"),
                                                   &valid);
    if (valid && !pref) {
        return false;
    }
    return true;
}

static void publish_lock_state(void) {
    bool locked = !is_auto_rotate_enabled();
    if (!g_lock_pub_valid) {
        if (notify_register_check(kNotifyNameRotLock, &g_lock_pub_token) == NOTIFY_STATUS_OK) {
            g_lock_pub_valid = true;
        }
    }
    if (g_lock_pub_valid) {
        /* Bit 1 marks published/valid state so readers can distinguish "unlocked (2)"
         * from "not yet published (0)" and fall back to kRotationLockPath if needed. */
        notify_set_state(g_lock_pub_token, 2ULL | (locked ? 1ULL : 0ULL));
        notify_post(kNotifyNameRotLock);
    }
}

static void set_rotation_locked(bool locked) {
    if (locked) {
        FILE *f = fopen(kRotationLockPath, "wb");
        if (f) {
            fputs("1\n", f);
            fclose(f);
            chmod(kRotationLockPath, 0644);
        }
    } else {
        unlink(kRotationLockPath);
        CFPreferencesSetValue(CFSTR("AutoRotate"), kCFBooleanTrue,
                              CFSTR("com.macosonipad.rotation"),
                              kCFPreferencesAnyUser, kCFPreferencesCurrentHost);
        CFPreferencesSynchronize(CFSTR("com.macosonipad.rotation"),
                                 kCFPreferencesAnyUser, kCFPreferencesCurrentHost);
    }
    g_candidate_deg = -1;
    publish_lock_state();
    fprintf(stderr, "[ipad_rotated] rotation lock -> %s\n", locked ? "LOCKED" : "UNLOCKED");
    fflush(stderr);
}

static bool find_proc_info(const char *comm, pid_t *out_pid, int64_t *out_start_us) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || sz == 0) return false;
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(sz + sizeof(struct kinfo_proc) * 16);
    if (!procs) return false;
    sz += sizeof(struct kinfo_proc) * 16;
    bool found = false;
    if (sysctl(mib, 4, procs, &sz, NULL, 0) == 0) {
        size_t cnt = sz / sizeof(struct kinfo_proc);
        for (size_t i = 0; i < cnt; i++) {
            if (strcmp(procs[i].kp_proc.p_comm, comm) == 0) {
                int64_t st = (int64_t)procs[i].kp_proc.p_starttime.tv_sec * 1000000LL +
                             (int64_t)procs[i].kp_proc.p_starttime.tv_usec;
                if (!found || st > *out_start_us) {
                    *out_pid = procs[i].kp_proc.p_pid;
                    *out_start_us = st;
                    found = true;
                }
            }
        }
    }
    free(procs);
    return found;
}

/* corebrightnessd often launches before WindowServer finishes starting (or survives a
 * WindowServer restart during loginwindow handoff), leaving its CARenderServer / SkyLight
 * brightness commit handle permanently stale until respawned. If corebrightnessd predates
 * the active WindowServer, send SIGTERM once so launchd cleanly reconnects it. */
static void ensure_corebrightnessd_synced(void) {
    pid_t ws_pid = 0, cb_pid = 0;
    int64_t ws_start = 0, cb_start = 0;
    if (!find_proc_info("WindowServer", &ws_pid, &ws_start)) return;
    if (!find_proc_info("corebrightnessd", &cb_pid, &cb_start)) return;
    if (cb_pid > 1 && cb_start < ws_start) {
        fprintf(stderr, "[ipad_rotated] corebrightnessd[%d] predates WindowServer[%d]; restarting for clean brightness link\n",
                (int)cb_pid, (int)ws_pid);
        fflush(stderr);
        kill(cb_pid, SIGTERM);
    }
}

/* bluetoothd also launches before WindowServer finishes bringing up SkyLight; its
 * CoreUtils CUSystemMonitor then fails SLS registration, falls back to IODisplayWrangler
 * (absent on iPad), and leaves CBStackBLEScanner stuck in ScreenOn=no (3% passive scan,
 * dropping ActiveScan/BLEHID so BLE peripherals never appear in Settings -> Bluetooth).
 * Use SIGHUP (non-zero signal exit) because com.apple.bluetoothd sets SuccessfulExit=false. */
static void ensure_bluetoothd_synced(void) {
    pid_t ws_pid = 0, bt_pid = 0;
    int64_t ws_start = 0, bt_start = 0;
    if (!find_proc_info("WindowServer", &ws_pid, &ws_start)) return;
    if (!find_proc_info("bluetoothd", &bt_pid, &bt_start)) return;
    if (bt_pid > 1 && bt_start < ws_start) {
        fprintf(stderr, "[ipad_rotated] bluetoothd[%d] predates WindowServer[%d]; restarting for SkyLight ScreenOn link\n",
                (int)bt_pid, (int)ws_pid);
        fflush(stderr);
        kill(bt_pid, SIGHUP);
    }
}

static bool load_skylight(void) {
    if (g_sls_set_rotation) return true;
    void *h = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
    if (!h) return false;
    g_sls_set_rotation = (SLSSetDisplayRotation_fn)dlsym(h, "SLSSetDisplayRotation");
    return g_sls_set_rotation != NULL;
}

static CGDirectDisplayID find_builtin_display(void) {
    CGDirectDisplayID list[16];
    uint32_t cnt = 0;
    if (CGGetOnlineDisplayList(16, list, &cnt) == kCGErrorSuccess) {
        for (uint32_t i = 0; i < cnt; i++) {
            if (CGDisplayIsBuiltin(list[i])) {
                return list[i];
            }
        }
    }
    return CGMainDisplayID();
}

static uint64_t pack_q3_11(double v) {
    if (v < 0.25) v = 0.25;
    if (v > 7.99) v = 7.99;
    return (uint64_t)llround(v * 2048.0) & 0x3fffULL;
}

static bool is_mirror_slave(CGDirectDisplayID did) {
    return (did != 0 && CGDisplayMirrorsDisplay(did) != kCGNullDirectDisplay);
}

static void compute_aspect_crop(double cur_aspect, double panel_aspect, double *out_sx, double *out_sy) {
    *out_sx = 1.0;
    *out_sy = 1.0;
    if (cur_aspect > panel_aspect * 1.01) {
        *out_sy = cur_aspect / panel_aspect; /* letterboxed top/bottom */
    } else if (cur_aspect < panel_aspect / 1.01) {
        *out_sx = panel_aspect / cur_aspect; /* pillarboxed left/right */
    }
}

/* Exact model of SkyLight's _WSDisplayRenderSpaceReferenceToScreenTransform +
 * _WSDisplayContentRect in mirrorSlave=1 mode: SkyLight fits cur_aspect into
 * the unrotated native panel to obtain `frame` (e.g. 2388x1344 inside 2388x1668),
 * then _WSDisplayContentRect fits target_aspect (1/cur_aspect for hw=90/270,
 * cur_aspect for hw=0/180) inside `frame`, producing post-rotation scales (sky_sx, sky_sy). */
static void compute_sky_crop(double cur_aspect, double native_aspect, int hw,
                             double *out_sx, double *out_sy) {
    double pw = native_aspect, ph = 1.0;
    double fr_w, fr_h;
    if (pw / cur_aspect > ph) {
        fr_w = ph * cur_aspect;
        fr_h = ph;
    } else {
        fr_w = pw;
        fr_h = pw / cur_aspect;
    }
    double target_a = (hw == 90 || hw == 270) ? (1.0 / cur_aspect) : cur_aspect;
    double cw, ch;
    if (fr_w / target_a > fr_h) {
        cw = fr_h * target_a;
        ch = fr_h;
    } else {
        cw = fr_w;
        ch = fr_w / target_a;
    }
    double sx_raw = pw / cw;
    double sy_raw = ph / ch;
    if (hw == 90 || hw == 270) {
        *out_sx = sy_raw;
        *out_sy = sx_raw;
    } else {
        *out_sx = sx_raw;
        *out_sy = sy_raw;
    }
}

/* Only iPad Air 3 (j217/j218) ships the 270-degree TouchRotateServiceFilter layout this
 * pass-through state targets; keep other boards on the upstream behavior. */
static bool is_ipad11_air3(void) {
    char model[32] = {0};
    size_t len = sizeof(model) - 1;
    if (sysctlbyname("hw.model", model, &len, NULL, 0) != 0) return false;
    return strcmp(model, "iPad11,3") == 0 || strcmp(model, "iPad11,4") == 0;
}

static void publish_display_crop(CGDirectDisplayID did) {
    if (!g_crop_valid) {
        if (notify_register_check(kNotifyNameDisplayCrop, &g_crop_token) == NOTIFY_STATUS_OK) {
            g_crop_valid = true;
        }
    }
    if (!g_crop_valid) return;

    if (did == 0) {
        notify_set_state(g_crop_token, 0ULL);
        return;
    }

    if (g_native_panel_aspect <= 0.0) {
        CFArrayRef modes = CGDisplayCopyAllDisplayModes(did, NULL);
        if (modes) {
            size_t best_area = 0, best_w = 0, best_h = 0;
            CFIndex n = CFArrayGetCount(modes);
            for (CFIndex i = 0; i < n; i++) {
                CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(modes, i);
                size_t pw = CGDisplayModeGetPixelWidth(m);
                size_t ph = CGDisplayModeGetPixelHeight(m);
                if (pw * ph > best_area) {
                    best_area = pw * ph;
                    best_w = pw;
                    best_h = ph;
                }
            }
            CFRelease(modes);
            if (best_w > 0 && best_h > 0) {
                double big = (double)(best_w > best_h ? best_w : best_h);
                double sml = (double)(best_w > best_h ? best_h : best_w);
                g_native_panel_aspect = big / sml;
            }
        }
    }

    bool mirrored = is_mirror_slave(did);
    CGDirectDisplayID master = mirrored ? CGDisplayMirrorsDisplay(did) : did;
    if (master == kCGNullDirectDisplay) master = did;
    size_t cw = CGDisplayPixelsWide(master);
    size_t ch = CGDisplayPixelsHigh(master);

    if (!mirrored || g_native_panel_aspect <= 0.0 || cw == 0 || ch == 0) {
        /* Standalone native display (or uninitialized). Normally 0 triggers the
         * TouchRotateServiceFilter's zero-overhead fast path (filter pre-rotates 270
         * deg; correct when the display itself is at rotation 0).
         *
         * When the panel is actually rotated 270 deg (J217/J218 default), SkyLight
         * applies that rotation itself, so the filter must emit raw coordinates
         * (magic_v2 pass-through, phys_idx=1 has no effect with unit scale). Otherwise
         * touch is double-rotated. Publish it here, from the daemon that owns rotation,
         * so the state is right from the start of the GUI session instead of relying
         * on a later watcher that may start seconds after login. */
        uint64_t standalone_state = 0ULL;
        if (normalize_deg(g_current_deg) == 270 && is_ipad11_air3()) {
            standalone_state = 0x3100000000000000ULL;
        }
        notify_set_state(g_crop_token, standalone_state);
        return;
    }

    /* Mirrored display (e.g. AirPlay 16:9 onto 4:3 iPad):
     *   - cur_aspect comes from mirror-primary `master` (unswapped by slave hw rotation)
     *   - phys_sx/sy map physical glass -> 16:9 desktop for true physical orientation `phys`
     *   - sky_sx/sy are what SkyLight's _WSDisplayRenderSpaceReferenceToScreenTransform
     *     actually applies based on slave `hw = (phys + 270) % 360`, so TouchRotateServiceFilter
     *     can pre-invert SkyLight's wrong mirror transform cleanly. */
    double cur_aspect = (double)cw / (double)ch;
    int phys = normalize_deg(g_current_deg);
    int hw   = normalize_deg(phys + g_mirror_offset);
    double phys_aspect = (phys == 90 || phys == 270) ? (1.0 / g_native_panel_aspect) : g_native_panel_aspect;

    double phys_sx = 1.0, phys_sy = 1.0;
    double sky_sx  = 1.0, sky_sy  = 1.0;
    compute_aspect_crop(cur_aspect, phys_aspect, &phys_sx, &phys_sy);
    compute_sky_crop(cur_aspect, g_native_panel_aspect, hw, &sky_sx, &sky_sy);

    uint64_t phys_idx = (uint64_t)((phys / 90) & 3);
    uint64_t hw_idx   = (uint64_t)((hw   / 90) & 3);
    uint64_t packed =
        (pack_q3_11(phys_sx) << 0)  |
        (pack_q3_11(phys_sy) << 14) |
        (pack_q3_11(sky_sx)  << 28) |
        (pack_q3_11(sky_sy)  << 42) |
        (phys_idx << 56)            |
        (hw_idx   << 58)            |
        (1ULL     << 60)            | /* mirrored */
        (1ULL     << 61);             /* magic_v2 */
    notify_set_state(g_crop_token, packed);
}

static void on_display_reconfig(CGDirectDisplayID display, CGDisplayChangeSummaryFlags flags, void *userInfo) {
    (void)userInfo;
    if (flags & kCGDisplayBeginConfigurationFlag) return;
    CGDirectDisplayID builtin = find_builtin_display();
    if (!builtin) return;

    bool mirrored = is_mirror_slave(builtin);
    if (mirrored != g_was_mirrored) {
        g_was_mirrored = mirrored;
        /* In mirror-slave mode (e.g. AirPlay to Apple TV), SkyLight drops the built-in
         * portrait panel's standalone 90-deg landscapeRight base orientation, so physical
         * orientation deg needs (deg + 270) % 360 passed to SLSSetDisplayRotation. */
        g_mirror_offset = mirrored ? 270 : 0;
        fprintf(stderr, "[ipad_rotated] mirror state changed -> mirrored=%d (offset=%d, %zux%zu, cgRot=%.0f)\n",
                mirrored ? 1 : 0, g_mirror_offset,
                CGDisplayPixelsWide(builtin), CGDisplayPixelsHigh(builtin),
                CGDisplayRotation(builtin));
        fflush(stderr);
        apply_rotation(g_current_deg, true);
        return;
    }

    publish_display_crop(builtin);
    if (display != builtin) return;
    int raw_deg = normalize_deg((int)llround(CGDisplayRotation(display)));
    int phys_deg = normalize_deg(raw_deg - g_mirror_offset);
    if (phys_deg != g_current_deg && raw_deg != g_last_sent_deg) {
        g_current_deg = phys_deg;
        g_last_sent_deg = raw_deg;
        publish_orientation(phys_deg);
        publish_display_crop(builtin);
        fprintf(stderr, "[ipad_rotated] display reconfigured externally -> phys=%d raw=%d (oren=%d)\n",
                phys_deg, raw_deg, deg_to_oren(phys_deg));
        fflush(stderr);
    }
}

static void ensure_display_reconfig_cb(void) {
    if (g_reconfig_registered) return;
    if (find_builtin_display() != 0) {
        if (CGDisplayRegisterReconfigurationCallback(on_display_reconfig, NULL) == kCGErrorSuccess) {
            g_reconfig_registered = true;
        }
    }
}

static int apply_rotation(int deg, bool force_display) {
    deg = normalize_deg(deg);
    ensure_display_reconfig_cb();
    CGDirectDisplayID did = find_builtin_display();
    bool mirrored = is_mirror_slave(did);
    g_was_mirrored = mirrored;
    g_mirror_offset = mirrored ? 270 : 0;
    int hw_deg = normalize_deg(deg + g_mirror_offset);
    int cur_disp_deg = did ? normalize_deg((int)llround(CGDisplayRotation(did))) : g_last_sent_deg;

    int rc = 0;
    if (did != 0 && (force_display || cur_disp_deg != hw_deg)) {
        if (load_skylight()) {
            rc = g_sls_set_rotation(did, hw_deg);
            fprintf(stderr, "[ipad_rotated] SLSSetDisplayRotation(did=%u, hw=%d phys=%d mir=%d) -> rc=%d (oren=%d)\n",
                    (unsigned)did, hw_deg, deg, mirrored ? 1 : 0, rc, deg_to_oren(deg));
            fflush(stderr);
            if (rc == 268435459 /* MACH_SEND_INVALID_DEST */ || rc == 1002 /* kCGErrorInvalidConnection */) {
                fprintf(stderr, "[ipad_rotated] WindowServer connection lost (rc=%d); exiting for clean launchd respawn\n", rc);
                fflush(stderr);
                _exit(1);
            }
            if (rc == 0) {
                g_last_sent_deg = hw_deg;
            }
        } else {
            rc = -1;
        }
    }
    g_current_deg = deg;
    publish_orientation(deg);
    publish_display_crop(did);
    return rc;
}

static bool set_spu_prop_int(io_service_t svc, CFStringRef key, int32_t val) {
    if (!svc) return false;
    CFNumberRef n = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &val);
    if (!n) return false;
    kern_return_t kr = IORegistryEntrySetCFProperty(svc, key, n);
    CFRelease(n);
    return kr == KERN_SUCCESS;
}

static void configure_accel_power(bool enable) {
    if (!g_accel_driver) return;
    if (enable) {
        set_spu_prop_int(g_accel_driver, CFSTR("SensorPropertyReportingState"), 1);
        set_spu_prop_int(g_accel_driver, CFSTR("SensorPropertyPowerState"), 1);
        set_spu_prop_int(g_accel_driver, CFSTR("ReportInterval"), kReportIntervalUs);
    } else {
        set_spu_prop_int(g_accel_driver, CFSTR("SensorPropertyReportingState"), 0);
    }
}

/* Classify portrait-frame gravity vector (gx, gy, gz) -> display deg {0, 90, 180, 270} or -1 (hold). */
static int classify_gravity(double gx, double gy, double gz) {
    if (fabs(gz) > kMaxFlatGz) return -1;
    double planar = hypot(gx, gy);
    if (planar < kMinPlanarG) return -1;

    double angle = atan2(gy, gx) * (180.0 / M_PI); /* -180..+180 */
    if (fabs(angle) >= (180.0 - kCardinalHalfConeDeg)) {
        return 0;   /* LandscapeRight (gx ~ -1, gy ~ 0) */
    }
    if (fabs(angle + 90.0) <= kCardinalHalfConeDeg) {
        return 90;  /* Portrait (gx ~ 0, gy ~ -1) */
    }
    if (fabs(angle) <= kCardinalHalfConeDeg) {
        return 180; /* LandscapeLeft (gx ~ +1, gy ~ 0) */
    }
    if (fabs(angle - 90.0) <= kCardinalHalfConeDeg) {
        return 270; /* PortraitUpsideDown (gx ~ 0, gy ~ +1) */
    }
    return -1; /* Inside 30-deg hysteresis deadband around 45-deg diagonal */
}

static void on_accel_report(void *ctx, IOReturn res, void *sender,
                            IOHIDReportType type, uint32_t reportID,
                            uint8_t *report, CFIndex len) {
    (void)ctx; (void)sender; (void)type; (void)reportID;
    if (res != kIOReturnSuccess || !report || len < 18) return;

    int32_t rx = 0, ry = 0, rz = 0;
    memcpy(&rx, report + 6, 4);
    memcpy(&ry, report + 10, 4);
    memcpy(&rz, report + 14, 4);
    double gx = (double)rx / 65536.0;
    double gy = (double)ry / 65536.0;
    double gz = (double)rz / 65536.0;
    g_last_gx = gx; g_last_gy = gy; g_last_gz = gz;

    int cand = classify_gravity(gx, gy, gz);
    if (g_verbose) {
        fprintf(stderr, "[ipad_rotated] g=(%.3f, %.3f, %.3f) cand=%d cur=%d\n",
                gx, gy, gz, cand, g_current_deg);
        fflush(stderr);
    }

    if (!g_have_accel_baseline) {
        CGDirectDisplayID did = find_builtin_display();
        if (did != 0) {
            g_have_accel_baseline = true;
            g_was_mirrored = is_mirror_slave(did);
            g_mirror_offset = g_was_mirrored ? 270 : 0;
            g_last_sent_deg = normalize_deg((int)llround(CGDisplayRotation(did)));
            g_current_deg = normalize_deg(g_last_sent_deg - g_mirror_offset);
            publish_orientation(g_current_deg);
            publish_display_crop(did);
        }
    } else {
        /* Poll mirror state at 5 Hz because CGDisplayRegisterReconfigurationCallback
         * can miss AirPlay connect/disconnect transitions in a root LaunchDaemon. */
        CGDirectDisplayID did = find_builtin_display();
        if (did != 0) {
            bool mirrored = is_mirror_slave(did);
            if (mirrored != g_was_mirrored) {
                fprintf(stderr, "[ipad_rotated] mirror state changed (poll) -> mirrored=%d (phys=%d)\n",
                        mirrored ? 1 : 0, g_current_deg);
                fflush(stderr);
                apply_rotation(g_current_deg, true);
            }
        }
    }

    /* Avoid checking the rotation lock on every stable accelerometer sample. */
    if (cand < 0 || cand == g_current_deg || !is_auto_rotate_enabled()) {
        g_candidate_deg = -1;
        return;
    }

    uint64_t t = now_ms();
    if (cand != g_candidate_deg) {
        g_candidate_deg = cand;
        g_candidate_since_ms = t;
        return;
    }

    if ((t - g_candidate_since_ms) >= kDwellMs) {
        g_candidate_deg = -1;
        apply_rotation(cand, false);
    }
}

static bool open_aop_accel(void) {
    CFMutableDictionaryRef match = IOServiceMatching("AppleSPUHIDDriver");
    if (!match) return false;
    io_iterator_t it = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &it) != KERN_SUCCESS) {
        return false;
    }

    io_service_t svc = IO_OBJECT_NULL;
    while ((svc = IOIteratorNext(it)) != IO_OBJECT_NULL) {
        CFTypeRef prod = IORegistryEntryCreateCFProperty(svc, CFSTR("Product"), kCFAllocatorDefault, 0);
        bool is_accel = (prod && CFGetTypeID(prod) == CFStringGetTypeID() &&
                         CFEqual(prod, CFSTR("accel")));
        if (prod) CFRelease(prod);
        if (!is_accel) {
            IOObjectRelease(svc);
            continue;
        }

        /* Walk up parent chain to find the AppleSPUHIDDevice that IOHIDDeviceCreate accepts. */
        io_service_t cur = svc;
        IOObjectRetain(cur);
        IOHIDDeviceRef hid = NULL;
        for (int depth = 0; depth < 4; depth++) {
            if (IOObjectConformsTo(cur, "IOHIDDevice")) {
                hid = IOHIDDeviceCreate(kCFAllocatorDefault, cur);
                if (hid) break;
            }
            io_registry_entry_t parent = IO_OBJECT_NULL;
            if (IORegistryEntryGetParentEntry(cur, kIOServicePlane, &parent) != KERN_SUCCESS || !parent) {
                break;
            }
            IOObjectRelease(cur);
            cur = parent;
        }
        IOObjectRelease(cur);

        if (hid) {
            g_accel_driver = svc; /* retains svc */
            g_accel_dev = hid;
            break;
        }
        IOObjectRelease(svc);
    }
    IOObjectRelease(it);

    if (!g_accel_dev || !g_accel_driver) {
        return false;
    }

    configure_accel_power(true);
    IOReturn kr = IOHIDDeviceOpen(g_accel_dev, kIOHIDOptionsTypeNone);
    if (kr != kIOReturnSuccess) {
        fprintf(stderr, "[ipad_rotated] IOHIDDeviceOpen failed: 0x%x\n", kr);
        fflush(stderr);
        CFRelease(g_accel_dev);
        g_accel_dev = NULL;
        IOObjectRelease(g_accel_driver);
        g_accel_driver = IO_OBJECT_NULL;
        return false;
    }

    IOHIDDeviceRegisterInputReportCallback(g_accel_dev, g_report_buf, sizeof(g_report_buf),
                                           on_accel_report, NULL);
    IOHIDDeviceScheduleWithRunLoop(g_accel_dev, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    return true;
}

static void on_power_msg(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon; (void)service;
    switch (msg_type) {
        case kIOMessageCanSystemSleep:
            IOAllowPowerChange(g_pm_root, (long)msg_arg);
            break;
        case kIOMessageSystemWillSleep:
            configure_accel_power(false);
            g_candidate_deg = -1;
            IOAllowPowerChange(g_pm_root, (long)msg_arg);
            break;
        case kIOMessageSystemHasPoweredOn:
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC)),
                           dispatch_get_main_queue(), ^{
                configure_accel_power(true);
            });
            break;
        default:
            break;
    }
}

int main(int argc, char **argv) {
    mach_timebase_info(&g_tb);
    if (g_tb.denom == 0) { g_tb.numer = 1; g_tb.denom = 1; }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--set") == 0 && i + 1 < argc) {
            int deg = normalize_deg(atoi(argv[++i]));
            int rc = apply_rotation(deg, true);
            return rc == 0 ? 0 : 1;
        } else if (strcmp(argv[i], "--lock") == 0) {
            set_rotation_locked(true);
            return 0;
        } else if (strcmp(argv[i], "--unlock") == 0) {
            set_rotation_locked(false);
            return 0;
        } else if (strcmp(argv[i], "--toggle-lock") == 0) {
            set_rotation_locked(is_auto_rotate_enabled());
            return 0;
        } else if (strcmp(argv[i], "--status") == 0) {
            CGDirectDisplayID did = find_builtin_display();
            double rot = did ? CGDisplayRotation(did) : -1.0;
            int tok = -1;
            uint64_t st = 0;
            if (notify_register_check(kNotifyNameOrientation, &tok) == NOTIFY_STATUS_OK) {
                notify_get_state(tok, &st);
                notify_cancel(tok);
            }
            printf("display=%u rotation=%.0f notify_state=0x%llx (valid=%d oren=%llu) auto_rotate=%d\n",
                   (unsigned)did, rot, (unsigned long long)st,
                   (st & kNotifyStateValidBit) ? 1 : 0, (unsigned long long)(st & 3ULL),
                   is_auto_rotate_enabled() ? 1 : 0);
            return 0;
        } else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
            g_verbose = true;
        }
    }

    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    dispatch_source_t sig_int = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, dispatch_get_main_queue());
    dispatch_source_t sig_term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(sig_int, ^{ CFRunLoopStop(CFRunLoopGetMain()); });
    dispatch_source_set_event_handler(sig_term, ^{ CFRunLoopStop(CFRunLoopGetMain()); });
    dispatch_resume(sig_int);
    dispatch_resume(sig_term);

    /* Wait until WindowServer registers com.apple.windowserver.active BEFORE calling
     * any CoreGraphics API (calling CGMainDisplayID() too early poisons the process's
     * cached CGSConnection permanently so CGMainDisplayID() stays 0 forever). */
    for (int i = 0; i < 120; i++) {
        mach_port_t ws_port = MACH_PORT_NULL;
        if (bootstrap_look_up(bootstrap_port, "com.apple.windowserver.active", &ws_port) == KERN_SUCCESS &&
            ws_port != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), ws_port);
            break;
        }
        usleep(500000);
    }
    for (int i = 0; i < 60 && find_builtin_display() == 0; i++) {
        sleep(1);
    }
    CGDirectDisplayID did = find_builtin_display();
    if (did != 0) {
        g_was_mirrored = is_mirror_slave(did);
        g_mirror_offset = g_was_mirrored ? 270 : 0;
        g_last_sent_deg = normalize_deg((int)llround(CGDisplayRotation(did)));
        g_current_deg = normalize_deg(g_last_sent_deg - g_mirror_offset);
    }
    ensure_display_reconfig_cb();
    ensure_corebrightnessd_synced();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        ensure_corebrightnessd_synced();
        ensure_bluetoothd_synced();
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(35 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        ensure_corebrightnessd_synced();
        ensure_bluetoothd_synced();
    });
    publish_orientation(g_current_deg);
    publish_display_crop(did);
    publish_lock_state();

    g_lock_queue = dispatch_queue_create("com.macosonipad.rotlock", DISPATCH_QUEUE_SERIAL);
    uint32_t rc_on = notify_register_dispatch(kNotifyNameRotLockOn, &g_lock_on_token,
                                              g_lock_queue, ^(int tok) {
        (void)tok;
        set_rotation_locked(true);
    });
    uint32_t rc_off = notify_register_dispatch(kNotifyNameRotLockOff, &g_lock_off_token,
                                               g_lock_queue, ^(int tok) {
        (void)tok;
        set_rotation_locked(false);
    });
    if (rc_on != NOTIFY_STATUS_OK) g_lock_on_token = -1;
    if (rc_off != NOTIFY_STATUS_OK) g_lock_off_token = -1;
    fprintf(stderr, "[ipad_rotated] lock listeners: on=%u/%d off=%u/%d\n",
            rc_on, g_lock_on_token, rc_off, g_lock_off_token);
    fflush(stderr);

    /* Open AOP accelerometer (retry briefly if SPU hasn't finished publishing yet). */
    bool accel_ok = false;
    for (int attempt = 0; attempt < 30; attempt++) {
        if (open_aop_accel()) {
            accel_ok = true;
            break;
        }
        sleep(1);
    }

    IONotificationPortRef pm_port = NULL;
    io_object_t pm_notifier = 0;
    g_pm_root = IORegisterForSystemPower(NULL, &pm_port, on_power_msg, &pm_notifier);
    if (g_pm_root && pm_port) {
        CFRunLoopAddSource(CFRunLoopGetMain(),
                           IONotificationPortGetRunLoopSource(pm_port),
                           kCFRunLoopDefaultMode);
    }

    fprintf(stderr, "[ipad_rotated] active (display=%u deg=%d oren=%d accel=%d auto=%d)\n",
            (unsigned)did, g_current_deg, deg_to_oren(g_current_deg),
            accel_ok ? 1 : 0, is_auto_rotate_enabled() ? 1 : 0);
    fflush(stderr);

    CFRunLoopRun();

    if (g_reconfig_registered) {
        CGDisplayRemoveReconfigurationCallback(on_display_reconfig, NULL);
    }
    if (g_accel_dev) {
        configure_accel_power(false);
        IOHIDDeviceUnscheduleFromRunLoop(g_accel_dev, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
        IOHIDDeviceClose(g_accel_dev, kIOHIDOptionsTypeNone);
        CFRelease(g_accel_dev);
        g_accel_dev = NULL;
    }
    if (g_accel_driver) {
        IOObjectRelease(g_accel_driver);
        g_accel_driver = IO_OBJECT_NULL;
    }
    if (g_pm_root) {
        IODeregisterForSystemPower(&pm_notifier);
        IOServiceClose(g_pm_root);
        if (pm_port) IONotificationPortDestroy(pm_port);
        g_pm_root = 0;
    }
    if (g_lock_on_token >= 0) {
        notify_cancel(g_lock_on_token);
        g_lock_on_token = -1;
    }
    if (g_lock_off_token >= 0) {
        notify_cancel(g_lock_off_token);
        g_lock_off_token = -1;
    }
    if (g_lock_pub_valid) {
        notify_cancel(g_lock_pub_token);
        g_lock_pub_valid = false;
    }
    if (g_notify_valid) {
        notify_cancel(g_notify_token);
        g_notify_valid = false;
    }
    dispatch_source_cancel(sig_int);
    dispatch_source_cancel(sig_term);
    return 0;
}
