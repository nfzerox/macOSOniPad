/*
 * pencil_hid_bridge.c — Bridge Apple Pencil 2 stylus IOHIDEventSystemClient
 * events to a standard macOS USB HID Pen (IOHIDUserDevice, UsagePage=0x0D
 * Usage=0x02 Pen / 0x20 Stylus).
 *
 * macOS WindowServer/SkyLight drops iOS-style parser-type=4 stylus digitizer
 * events, but natively translates standard HID Pen reports into pointer
 * movement + NSEventTypeTabletPoint with full TipPressure and X/Y Tilt across
 * Preview, Freeform, Notes, Safari, and all AppKit/CoreGraphics apps.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/IOMessage.h>
#include <IOKit/IOReturn.h>
#include <IOKit/hid/IOHIDKeys.h>
#include <IOKit/hid/IOHIDManager.h>
#include <IOKit/hidsystem/IOHIDUserDevice.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include <math.h>
#include <notify.h>
#include <os/log.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Private IOHIDEventSystemClient / IOHIDEvent SPI */
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;
typedef void (*IOHIDEventSystemClientEventCallback)(
    void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event);
typedef void (*IOHIDEventSystemClientDeviceMatchingCallback)(
    void *target, void *refcon, IOHIDServiceClientRef service);
typedef void (*IOHIDEventSystemClientResetCallback)(void *target, void *refcon);

extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreateWithType(
    CFAllocatorRef allocator, int clientType, CFDictionaryRef attributes);
extern void IOHIDEventSystemClientSetMatching(
    IOHIDEventSystemClientRef client, CFDictionaryRef match);
extern void IOHIDEventSystemClientRegisterEventCallback(
    IOHIDEventSystemClientRef client, IOHIDEventSystemClientEventCallback cb,
    void *target, void *refcon);
extern void IOHIDEventSystemClientRegisterDeviceMatchingCallback(
    IOHIDEventSystemClientRef client, IOHIDEventSystemClientDeviceMatchingCallback cb,
    void *target, void *refcon) __attribute__((weak_import));
extern void IOHIDEventSystemClientRegisterResetCallback(
    IOHIDEventSystemClientRef client, IOHIDEventSystemClientResetCallback cb,
    void *target, void *refcon);
extern void IOHIDEventSystemClientScheduleWithRunLoop(
    IOHIDEventSystemClientRef client, CFRunLoopRef runloop, CFStringRef mode);
extern CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef client);
extern CFTypeRef IOHIDServiceClientCopyProperty(IOHIDServiceClientRef service, CFStringRef key);
extern Boolean IOHIDServiceClientSetProperty(IOHIDServiceClientRef service, CFStringRef key, CFTypeRef value);

extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern uint64_t IOHIDEventGetTimeStamp(IOHIDEventRef event);
extern CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);
extern double IOHIDEventGetFloatValue(IOHIDEventRef event, uint32_t field);
extern CFArrayRef IOHIDEventGetChildren(IOHIDEventRef event);
extern void IOHIDEventGetVendorDefinedData(IOHIDEventRef event, uint8_t **data, CFIndex *length);
extern void IOHIDEventSystemClientSetMatchingMultiple(IOHIDEventSystemClientRef client, CFArrayRef multiple);

#define kIOHIDEventSystemClientTypeAdmin   0
#define kIOHIDEventSystemClientTypeMonitor 1
#define kVirtualPenVendorID                0x05AC
#define kVirtualPenProductID               0xF14C
#define kIOHIDEventTypeVendorDefined       1u
#define kIOHIDEventTypeDigitizer           11u
#define kMinMoveIntervalNs                 8000000ULL   /* 125 Hz mid-stroke coalesce (matches 120 Hz panel / 8 ms dext) */
#define kBleForceFreshNs                   150000000ULL /* Treat BLE force sample as fresh for 150 ms */
#define kPalmRestoreDelayNs                350000000ULL /* Re-enable finger touch 350 ms after pen lift */
#define DIG_FIELD(n)                       ((kIOHIDEventTypeDigitizer << 16) | (uint32_t)(n))

#define kDigX                 DIG_FIELD(0)
#define kDigY                 DIG_FIELD(1)
#define kDigButtonMask        DIG_FIELD(3)
#define kDigType              DIG_FIELD(4)
#define kDigEventMask         DIG_FIELD(7)
#define kDigRange             DIG_FIELD(8)
#define kDigTouch             DIG_FIELD(9)
#define kDigPressure          DIG_FIELD(10)
#define kDigTiltX             DIG_FIELD(13)
#define kDigTiltY             DIG_FIELD(14)
#define kDigAltitude          DIG_FIELD(15)
#define kDigAzimuth           DIG_FIELD(16)
#define kDigCollection        DIG_FIELD(22)

#define kTransducerStylus     0

/*
 * Standard 10-byte HID Pen Report Descriptor (Report ID 0x01):
 *   byte 0: Report ID (1)
 *   byte 1: bits 0..4 = TipSwitch(0x42), BarrelSwitch(0x44), Eraser(0x45),
 *                        Invert(0x3C), InRange(0x32); bits 5..7 = padding
 *   bytes 2..3: X (u16 LE, 0..32767)
 *   bytes 4..5: Y (u16 LE, 0..32767)
 *   bytes 6..7: Tip Pressure (u16 LE, 0..16384)
 *   byte 8:     X Tilt (i8, -60..60 deg)
 *   byte 9:     Y Tilt (i8, -60..60 deg)
 */
static const uint8_t kPenReportDescriptor[] = {
    0x05, 0x0D,        /* Usage Page (Digitizers) */
    0x09, 0x02,        /* Usage (Pen) */
    0xA1, 0x01,        /* Collection (Application) */
    0x85, 0x01,        /*   Report ID (1) */
    0x09, 0x20,        /*   Usage (Stylus) */
    0xA1, 0x02,        /*   Collection (Logical) */
    0x09, 0x42,        /*     Usage (Tip Switch) */
    0x09, 0x44,        /*     Usage (Barrel Switch) */
    0x09, 0x45,        /*     Usage (Eraser) */
    0x09, 0x3C,        /*     Usage (Invert) */
    0x09, 0x32,        /*     Usage (In Range) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x25, 0x01,        /*     Logical Maximum (1) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x01,        /*     Report Size (1) */
    0x95, 0x05,        /*     Report Count (5) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x25, 0x01,        /*     Logical Maximum (1) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x01,        /*     Report Size (1) */
    0x95, 0x03,        /*     Report Count (3) */
    0x81, 0x03,        /*     Input (Const, Var, Abs) */
    0x05, 0x01,        /*     Usage Page (Generic Desktop) */
    0x09, 0x30,        /*     Usage (X) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x26, 0xFF, 0x7F,  /*     Logical Maximum (32767) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x10,        /*     Report Size (16) */
    0x95, 0x01,        /*     Report Count (1) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x09, 0x31,        /*     Usage (Y) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x26, 0xFF, 0x7F,  /*     Logical Maximum (32767) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x10,        /*     Report Size (16) */
    0x95, 0x01,        /*     Report Count (1) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x05, 0x0D,        /*     Usage Page (Digitizers) */
    0x09, 0x30,        /*     Usage (Tip Pressure) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x26, 0x00, 0x40,  /*     Logical Maximum (16384) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x10,        /*     Report Size (16) */
    0x95, 0x01,        /*     Report Count (1) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x09, 0x3D,        /*     Usage (X Tilt) */
    0x09, 0x3E,        /*     Usage (Y Tilt) */
    0x15, 0xC4,        /*     Logical Minimum (-60) */
    0x25, 0x3C,        /*     Logical Maximum (60) */
    0x65, 0x14,        /*     Unit (Eng Rot: Degrees) */
    0x75, 0x08,        /*     Report Size (8) */
    0x95, 0x02,        /*     Report Count (2) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0xC0,              /*   End Collection */
    0xC0               /* End Collection */
};

typedef struct __attribute__((packed)) {
    uint8_t  report_id;
    uint8_t  flags;
    uint16_t x;
    uint16_t y;
    uint16_t pressure;
    int8_t   tilt_x;
    int8_t   tilt_y;
} pen_report_t;

static IOHIDUserDeviceRef g_dev = NULL;
static io_connect_t g_pm_root = 0;
static os_log_t g_log = NULL;
static int g_rotate_deg = 270; /* default landscapeRight (270 deg) */
static bool g_verbose = false;
static bool g_use_cgevent = false; /* Opt-in --cgevent (must run in Aqua GUI session) */
static uint16_t g_last_x = 16384;
static uint16_t g_last_y = 16384;
static CGPoint g_last_pt = { 0.0, 0.0 };
static uint64_t g_last_tap_ns = 0;
static CGPoint g_last_tap_pt = { 0.0, 0.0 };
static int64_t g_click_state = 1;
static uint16_t g_last_sent_x = 0xFFFFu;
static uint16_t g_last_sent_y = 0xFFFFu;
static bool g_in_range = false;
static bool g_tip_down = false;
static bool g_barrel_down = false;
static bool g_low_threshold_ok = false;
static uint64_t g_event_count = 0;
static uint64_t g_diag_stroke_logs = 0;
static uint64_t g_diag_hover_logs = 0;
static uint64_t g_max_ts = 0;
static uint64_t g_last_send_ns = 0;
static uint64_t g_tip_watchdog_gen = 0;
static double g_stroke_max_ble = 0.0;
static uint16_t g_stroke_max_up = 0;
static mach_timebase_info_data_t g_tb = {1, 1};

/* Palm rejection: suppress finger touch (0x0D:0x04) via InputDetectionMode=255 while Pencil is active. */
static IOHIDEventSystemClientRef g_touch_admin = NULL;
static bool g_palm_suppressed = false;
static uint64_t g_palm_gen = 0;

static void init_finger_touch_admin(void) {
    g_touch_admin = IOHIDEventSystemClientCreateWithType(
        kCFAllocatorDefault, kIOHIDEventSystemClientTypeAdmin, NULL);
    if (!g_touch_admin) return;
    CFMutableDictionaryRef match = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t up = 0x0D, u = 0x04;
    CFNumberRef n_up = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &up);
    CFNumberRef n_u  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &u);
    CFDictionarySetValue(match, CFSTR("PrimaryUsagePage"), n_up);
    CFDictionarySetValue(match, CFSTR("PrimaryUsage"), n_u);
    CFRelease(n_up);
    CFRelease(n_u);
    IOHIDEventSystemClientSetMatching(g_touch_admin, match);
    CFRelease(match);
}

static void set_finger_touch_suppressed(bool suppress) {
    /* On iPad Pro, AppleMultitouchSPI drives BOTH finger touch and Apple Pencil
     * stylus through the same panel controller: setting InputDetectionMode=255 silences
     * stylus drag/lift frames as well as finger touch (killing drag and permanently
     * wedging touch if the lift frame drops). Never suppress InputDetectionMode; only
     * ensure mode=0 on startup/wake so the panel stays active. */
    if (suppress) return;
    if (!g_touch_admin) return;
    CFArrayRef svcs = IOHIDEventSystemClientCopyServices(g_touch_admin);
    if (!svcs) return;
    int32_t mode = 0;
    CFNumberRef n_mode = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &mode);
    CFIndex n = CFArrayGetCount(svcs);
    for (CFIndex i = 0; i < n; i++) {
        IOHIDServiceClientRef svc = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, i);
        IOHIDServiceClientSetProperty(svc, CFSTR("InputDetectionMode"), n_mode);
    }
    CFRelease(n_mode);
    CFRelease(svcs);
    g_palm_suppressed = false;
}

static void schedule_finger_touch_restore(void) {
    uint64_t gen = ++g_palm_gen;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)kPalmRestoreDelayNs),
                   dispatch_get_main_queue(), ^{
                       if (g_palm_gen == gen && !g_tip_down) {
                           set_finger_touch_suppressed(false);
                       }
                   });
}

/* Latest real-time BLE force sample from AppleEmbeddedBluetoothForce (0xFF00:0x11) */
static double g_ble_force_grams = -1.0;
static double g_ble_force_baseline = 0.0;
static bool g_ble_force_baseline_valid = false;
static uint64_t g_ble_force_ns = 0;
static uint64_t g_ble_force_count = 0;

static void record_ble_force_sample(double raw_grams, uint64_t now_ns) {
    /*
     * Apple Pencil BLE force reports carry a per-session resting offset
     * (typically -30g..-60g when unpressed). Track the resting baseline while
     * the tip is lifted so light/medium strokes aren't clamped to 0.
     */
    if (!g_tip_down && raw_grams > -200.0 && raw_grams < 10.0) {
        if (!g_ble_force_baseline_valid) {
            g_ble_force_baseline = raw_grams;
            g_ble_force_baseline_valid = true;
        } else {
            g_ble_force_baseline = 0.75 * g_ble_force_baseline + 0.25 * raw_grams;
        }
    }
    double tared = g_ble_force_baseline_valid ? (raw_grams - g_ble_force_baseline) : raw_grams;
    if (tared < 0.0) tared = 0.0;
    if (tared > 500.0) tared = 500.0;
    g_ble_force_grams = tared;
    g_ble_force_ns = now_ns;
}

static inline uint64_t ticks_to_ns(uint64_t ticks) {
    return (ticks / g_tb.denom) * g_tb.numer +
           ((ticks % g_tb.denom) * g_tb.numer) / g_tb.denom;
}

static bool g_mirror_active = false;
static int g_mirror_phys_idx = 0; /* 0=0, 1=90, 2=180, 3=270 */
static double g_mirror_scale_x = 1.0, g_mirror_off_x = 0.0;
static double g_mirror_scale_y = 1.0, g_mirror_off_y = 0.0;
static int g_crop_notify_token = -1;

static void update_mirror_crop_if_needed(uint64_t now_ns) {
    (void)now_ns;
    if (g_crop_notify_token < 0) {
        int tok = -1;
        if (notify_register_check("com.macosonipad.display_crop", &tok) == NOTIFY_STATUS_OK) {
            g_crop_notify_token = tok;
        } else {
            return;
        }
    }
    uint64_t packed = 0;
    if (notify_get_state(g_crop_notify_token, &packed) != NOTIFY_STATUS_OK ||
        ((packed >> 61) & 1ULL) == 0 || ((packed >> 60) & 1ULL) == 0) {
        g_mirror_active = false;
        g_mirror_phys_idx = 0;
        g_mirror_scale_x = g_mirror_scale_y = 1.0;
        g_mirror_off_x = g_mirror_off_y = 0.0;
        return;
    }
    double sx = (double)((packed >> 0)  & 0x3fffULL) / 2048.0;
    double sy = (double)((packed >> 14) & 0x3fffULL) / 2048.0;
    if (sx < 0.25 || sx > 7.99) sx = 1.0;
    if (sy < 0.25 || sy > 7.99) sy = 1.0;
    g_mirror_active   = true;
    g_mirror_phys_idx = (int)((packed >> 56) & 3ULL);
    g_mirror_scale_x  = sx;
    g_mirror_off_x    = 0.5 * (1.0 - sx);
    g_mirror_scale_y  = sy;
    g_mirror_off_y    = 0.5 * (1.0 - sy);
}

static double clamp01(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

static int8_t clamp_deg(double d) {
    if (d < -60.0) return -60;
    if (d > 60.0) return 60;
    return (int8_t)llround(d);
}

static void rotate_xy(double raw_x, double raw_y, double *out_x, double *out_y) {
    switch (g_rotate_deg) {
        case 90:
            *out_x = 1.0 - raw_y;
            *out_y = raw_x;
            break;
        case 180:
            *out_x = 1.0 - raw_x;
            *out_y = 1.0 - raw_y;
            break;
        case 270:
            *out_x = raw_y;
            *out_y = 1.0 - raw_x;
            break;
        default:
            *out_x = raw_x;
            *out_y = raw_y;
            break;
    }
}

static void rotate_tilt(double tx, double ty, double *out_tx, double *out_ty) {
    switch (g_rotate_deg) {
        case 90:
            *out_tx = -ty;
            *out_ty = tx;
            break;
        case 180:
            *out_tx = -tx;
            *out_ty = -ty;
            break;
        case 270:
            *out_tx = ty;
            *out_ty = -tx;
            break;
        default:
            *out_tx = tx;
            *out_ty = ty;
            break;
    }
}

static void post_tablet_proximity(bool entering, CGPoint pt) {
    CGEventRef ev = CGEventCreate(NULL);
    if (!ev) return;
    CGEventSetType(ev, kCGEventTabletProximity);
    CGEventSetLocation(ev, pt);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventVendorID, kVirtualPenVendorID);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventTabletID, 1);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventPointerID, 1);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventDeviceID, 1);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventSystemTabletID, 1);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventVendorPointerType, 1);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventPointerType, 1); /* NSPointingDeviceTypePen */
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventEnterProximity, entering ? 1 : 0);
    CGEventSetIntegerValueField(ev, kCGTabletProximityEventCapabilityMask, 0x0FFF);
    CGEventPost(kCGHIDEventTap, ev);
    CFRelease(ev);
}

static void post_tablet_mouse(CGEventType type, CGPoint pt, double norm_p,
                              double tilt_x_deg, double tilt_y_deg,
                              bool tip_down, int64_t click_state) {
    CGEventRef ev = CGEventCreateMouseEvent(NULL, type, pt, kCGMouseButtonLeft);
    if (!ev) return;
    double tx = tilt_x_deg / 60.0;
    double ty = tilt_y_deg / 60.0;
    if (tx < -1.0) tx = -1.0; else if (tx > 1.0) tx = 1.0;
    if (ty < -1.0) ty = -1.0; else if (ty > 1.0) ty = 1.0;
    double p = tip_down ? norm_p : 0.0;
    if (tip_down && p < 0.02) p = 0.02;
    if (p > 1.0) p = 1.0;

    CGEventSetIntegerValueField(ev, kCGMouseEventClickState, click_state);
    CGEventSetIntegerValueField(ev, kCGMouseEventSubtype, kCGEventMouseSubtypeTabletPoint);
    CGEventSetDoubleValueField(ev, kCGMouseEventPressure, p);
    CGEventSetDoubleValueField(ev, kCGTabletEventPointPressure, p);
    CGEventSetDoubleValueField(ev, kCGTabletEventTiltX, tx);
    CGEventSetDoubleValueField(ev, kCGTabletEventTiltY, ty);
    CGEventSetIntegerValueField(ev, kCGTabletEventPointButtons, tip_down ? 1 : 0);
    CGEventSetIntegerValueField(ev, kCGTabletEventDeviceID, 1);
    CGEventPost(kCGHIDEventTap, ev);
    CFRelease(ev);
}

static void send_pen_report(bool in_range, bool tip, bool barrel,
                            uint16_t x, uint16_t y, uint16_t pressure,
                            int8_t tx, int8_t ty, uint64_t ts) {
    if (!g_dev) return;
    pen_report_t rpt;
    memset(&rpt, 0, sizeof(rpt));
    rpt.report_id = 0x01;
    if (tip)      rpt.flags |= (1u << 0);
    if (barrel)   rpt.flags |= (1u << 1);
    if (in_range) rpt.flags |= (1u << 4);
    rpt.x = x;
    rpt.y = y;
    rpt.pressure = in_range ? pressure : 0;
    rpt.tilt_x = in_range ? tx : 0;
    rpt.tilt_y = in_range ? ty : 0;

    if (ts == 0) ts = mach_absolute_time();
    IOHIDUserDeviceHandleReportWithTimeStamp(g_dev, ts, (const uint8_t *)&rpt, sizeof(rpt));
    if (in_range) {
        g_last_sent_x = x;
        g_last_sent_y = y;
    }
}

static bool configure_virtual_pen_threshold(int max_attempts);

static void handle_stylus_event(IOHIDEventRef ev, uint64_t fallback_ts) {
    double raw_x = IOHIDEventGetFloatValue(ev, kDigX);
    double raw_y = IOHIDEventGetFloatValue(ev, kDigY);
    CFIndex touching = IOHIDEventGetIntegerValue(ev, kDigTouch);
    CFIndex range = IOHIDEventGetIntegerValue(ev, kDigRange);
    CFIndex mask = IOHIDEventGetIntegerValue(ev, kDigEventMask);
    CFIndex buttons = IOHIDEventGetIntegerValue(ev, kDigButtonMask);
    double pressure = IOHIDEventGetFloatValue(ev, kDigPressure);
    double tx = IOHIDEventGetFloatValue(ev, kDigTiltX);
    double ty = IOHIDEventGetFloatValue(ev, kDigTiltY);
    double alt = IOHIDEventGetFloatValue(ev, kDigAltitude);
    double azi = IOHIDEventGetFloatValue(ev, kDigAzimuth);
    uint64_t ts = IOHIDEventGetTimeStamp(ev);
    if (ts == 0) ts = fallback_ts;
    /* Drop retroactive ForceCombinator update/flush events strictly from the past;
     * allow equal timestamps so a fast tap's untouch sharing a frame ts still releases cleanly. */
    if (ts != 0 && ts < g_max_ts) {
        return;
    }
    if (ts > g_max_ts) {
        g_max_ts = ts;
    }

    bool tip = (touching != 0);
    bool barrel = ((buttons & 0x2) != 0);

    uint64_t now_ticks = mach_absolute_time();
    uint64_t now_ns = ticks_to_ns(now_ticks);

    /*
     * Non-hover iPads have no Pencil hover: after tip lifts, the stylus digitizer
     * keeps sending rng=1, tch=0 frames for 200 ms. Release tip and exit range
     * cleanly on untouch so Freeform/PencilKit commits each stroke immediately
     * without selecting it with a trailing hover/proximity event.
     */
    if (!tip) {
        if (g_tip_down || g_in_range) {
            if (g_diag_stroke_logs < 12) {
                fprintf(stderr, "[pencil_bridge] stroke UP #%llu x=%u y=%u (rng=%ld tch=%ld p=%.3f max_ble=%.2f max_up=%u)\n",
                        (unsigned long long)g_event_count, g_last_x, g_last_y,
                        (long)range, (long)touching, pressure, g_stroke_max_ble, g_stroke_max_up);
                fflush(stderr);
                g_diag_stroke_logs++;
            }
            g_stroke_max_ble = 0.0;
            g_stroke_max_up = 0;
            if (g_use_cgevent) {
                post_tablet_mouse(kCGEventLeftMouseUp, g_last_pt, 0.0, 0.0, 0.0, false, g_click_state);
                post_tablet_proximity(false, g_last_pt);
            } else {
                send_pen_report(true, false, false, g_last_x, g_last_y, 0, 0, 0, now_ticks);
                send_pen_report(false, false, false, g_last_x, g_last_y, 0, 0, 0, now_ticks + 1);
            }
            g_tip_down = false;
            g_in_range = false;
            g_barrel_down = false;
            g_last_send_ns = now_ns;
            schedule_finger_touch_restore();
        } else if (range != 0 && g_event_count == 0 && g_diag_hover_logs < 8) {
            fprintf(stderr, "[pencil_bridge] hover-only #%llu rng=%ld tch=%ld raw=(%.4f,%.4f) p=%.4f ble=%.2f\n",
                    (unsigned long long)g_diag_hover_logs, (long)range, (long)touching,
                    raw_x, raw_y, pressure, g_ble_force_grams);
            fflush(stderr);
            g_diag_hover_logs++;
        }
        return;
    }

    /* Suppress resting palm/finger touches immediately when Pencil touches down. */
    g_palm_gen++;
    set_finger_touch_suppressed(true);

    /* Coalesce mid-stroke moves to 125 Hz (8 ms); never drop stroke starts or barrel changes. */
    if (g_tip_down && barrel == g_barrel_down &&
        g_last_send_ns != 0 && (now_ns - g_last_send_ns) < kMinMoveIntervalNs) {
        return;
    }

    /* Prefer live BLE force from AppleEmbeddedBluetoothForce when fresh. */
    bool has_ble_force = (g_ble_force_grams >= 0.0 && g_ble_force_ns != 0 &&
                          now_ns >= g_ble_force_ns && (now_ns - g_ble_force_ns) <= kBleForceFreshNs);
    if (has_ble_force) {
        pressure = g_ble_force_grams;
    }

    /* If TiltX/TiltY aren't directly filled, derive degrees from Altitude/Azimuth (radians). */
    if (fabs(tx) < 1e-4 && fabs(ty) < 1e-4 && (fabs(alt) > 1e-4 || fabs(azi) > 1e-4)) {
        double tilt_mag_deg = (M_PI_2 - alt) * (180.0 / M_PI);
        if (tilt_mag_deg < 0.0) tilt_mag_deg = 0.0;
        if (tilt_mag_deg > 90.0) tilt_mag_deg = 90.0;
        tx = tilt_mag_deg * cos(azi);
        ty = tilt_mag_deg * sin(azi);
    }

    /*
     * Coordinate transform:
     *   - Standalone (not mirrored): SkyLight automatically rotates Virtual HID Pen
     *     coordinates by CGDisplayRotation(builtin), so always emit fixed Landscape-0
     *     coordinates (g_rotate_deg = 270: raw portrait sensor -> landscapeRight).
     *   - Mirrored (e.g. AirPlay to Apple TV): main display is the unrotated 16:9
     *     mirror-primary (rot=0), so rotate raw portrait sensor into physical
     *     orientation (phys) and apply the physical-panel -> 16:9 desktop crop.
     */
    update_mirror_crop_if_needed(now_ns);
    double rx = 0.5, ry = 0.5, rtx = 0.0, rty = 0.0;
    if (g_mirror_active) {
        /* Raw portrait -> physical glass orientation:
         * phys=0 (LandscapeRight): 270, phys=90 (Portrait): 0,
         * phys=180 (LandscapeLeft): 90, phys=270 (PortraitDown): 180. */
        static const int phys_to_pen_deg[4] = { 270, 0, 90, 180 };
        int saved = g_rotate_deg;
        g_rotate_deg = phys_to_pen_deg[g_mirror_phys_idx & 3];
        rotate_xy(clamp01(raw_x), clamp01(raw_y), &rx, &ry);
        rotate_tilt(tx, ty, &rtx, &rty);
        g_rotate_deg = saved;
        rx = clamp01(rx * g_mirror_scale_x + g_mirror_off_x);
        ry = clamp01(ry * g_mirror_scale_y + g_mirror_off_y);
    } else if (g_use_cgevent) {
        /* CGEventPost takes logical screen coordinates in current display rotation. */
        static const int phys_to_pen_deg[4] = { 270, 0, 90, 180 };
        int disp_rot = (int)llround(CGDisplayRotation(CGMainDisplayID()));
        int rot_idx = ((disp_rot / 90) % 4 + 4) % 4;
        int saved = g_rotate_deg;
        g_rotate_deg = phys_to_pen_deg[rot_idx];
        rotate_xy(clamp01(raw_x), clamp01(raw_y), &rx, &ry);
        rotate_tilt(tx, ty, &rtx, &rty);
        g_rotate_deg = saved;
    } else {
        rotate_xy(clamp01(raw_x), clamp01(raw_y), &rx, &ry);
        rotate_tilt(tx, ty, &rtx, &rty);
    }

    CGRect bounds = CGDisplayBounds(CGMainDisplayID());
    CGPoint pt = g_last_pt;
    if (!(raw_x == 0.0 && raw_y == 0.0)) {
        pt = CGPointMake(bounds.origin.x + clamp01(rx) * bounds.size.width,
                         bounds.origin.y + clamp01(ry) * bounds.size.height);
        g_last_pt = pt;
    }

    uint16_t ux = g_last_x;
    uint16_t uy = g_last_y;
    if (!(raw_x == 0.0 && raw_y == 0.0)) {
        ux = (uint16_t)llround(clamp01(rx) * 32767.0);
        uy = (uint16_t)llround(clamp01(ry) * 32767.0);
        g_last_x = ux;
        g_last_y = uy;
    }

    /*
     * WindowServer/SkyLight enforces a 75% (12288/16384) TipPressure threshold
     * before synthesizing LeftMouseDown from a HID Pen report (even when
     * DigitizerTipThreshold is lowered to 1 on the HID service). Map active
     * tip-down strokes onto [13108..16384] (80%..100%) so every light tap and
     * drag registers LeftMouseDown immediately while preserving pressure range.
     */
    double norm = 0.25;
    if (has_ble_force) {
        norm = clamp01(pressure / 350.0);
    } else if (pressure > 1.0) {
        norm = clamp01(pressure / 350.0);
    } else if (pressure > 0.001) {
        norm = clamp01(pressure);
    }
    double floor_p = 13108.0;
    uint16_t up = (uint16_t)llround(floor_p + norm * (16384.0 - floor_p));

    int8_t itx = clamp_deg(rtx);
    int8_t ity = clamp_deg(rty);

    if (g_verbose) {
        fprintf(stderr,
                "[pencil_bridge] #%llu mask=0x%lx rng=%ld tch=%ld raw=(%.4f,%.4f) rot=(%.4f,%.4f)->(%u,%u) p=%.4f->%u tilt=(%d,%d)\n",
                (unsigned long long)g_event_count, (unsigned long)mask,
                (long)range, (long)touching, raw_x, raw_y, rx, ry, ux, uy,
                pressure, up, itx, ity);
        fflush(stderr);
    }

    /*
     * On stroke start (tip false->true), emit tip-down directly in a single
     * report rather than a paired hover+tip burst (where dropping/coalescing
     * the second report moves the cursor to the hover location without clicking).
     * Because AppleUserHIDEventDriver omits the Position bit (0x4) — causing
     * SkyLight to drop LeftMouseDown — if X/Y match the last in-range report,
     * nudge X by 1 LSB (~0.03 px) whenever (ux, uy) equals (g_last_sent_x, g_last_sent_y).
     */
    if (!g_tip_down) {
        uint16_t send_x = ux;
        if (send_x == g_last_sent_x && uy == g_last_sent_y) {
            send_x ^= 1u;
        }
        if (g_diag_stroke_logs < 12) {
            fprintf(stderr, "[pencil_bridge] stroke DOWN #%llu (%u,%u)->(%u,%u) p=%.3f->%u ble=%.2f base=%.2f\n",
                    (unsigned long long)g_event_count, ux, uy, send_x, uy,
                    pressure, up, g_ble_force_grams, g_ble_force_baseline);
            fflush(stderr);
            g_diag_stroke_logs++;
        }
        if (g_use_cgevent) {
            if (g_last_tap_ns != 0 && (now_ns - g_last_tap_ns) < 350000000ULL &&
                hypot(pt.x - g_last_tap_pt.x, pt.y - g_last_tap_pt.y) < 24.0) {
                g_click_state = (g_click_state < 3) ? (g_click_state + 1) : 1;
            } else {
                g_click_state = 1;
            }
            g_last_tap_ns = now_ns;
            g_last_tap_pt = pt;
            post_tablet_proximity(true, pt);
            post_tablet_mouse(kCGEventLeftMouseDown, pt, norm, rtx, rty, true, g_click_state);
        } else {
            send_pen_report(true, true, barrel, send_x, uy, up, itx, ity, now_ticks);
        }
        g_stroke_max_ble = has_ble_force ? g_ble_force_grams : 0.0;
        g_stroke_max_up = up;
    } else {
        if (g_use_cgevent) {
            post_tablet_mouse(kCGEventLeftMouseDragged, pt, norm, rtx, rty, true, g_click_state);
        } else {
            send_pen_report(true, true, barrel, ux, uy, up, itx, ity, now_ticks);
        }
        if (has_ble_force && g_ble_force_grams > g_stroke_max_ble) g_stroke_max_ble = g_ble_force_grams;
        if (up > g_stroke_max_up) g_stroke_max_up = up;
    }
    g_event_count++;
    g_in_range = true;
    g_tip_down = true;
    g_barrel_down = barrel;
    g_last_send_ns = now_ns;

    /* Idle-lift watchdog: if a pen-lift frame is ever dropped (e.g. under heavy CPU
     * load or Bluetooth/SPI glitch), never leave TipSwitch stuck down or finger touch
     * (InputDetectionMode=255) permanently suppressed. */
    uint64_t wgen = ++g_tip_watchdog_gen;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
                       if (g_tip_watchdog_gen == wgen && (g_tip_down || g_in_range)) {
                           if (g_use_cgevent) {
                               post_tablet_mouse(kCGEventLeftMouseUp, g_last_pt, 0.0, 0.0, 0.0, false, g_click_state);
                               post_tablet_proximity(false, g_last_pt);
                           } else {
                               uint64_t t = mach_absolute_time();
                               send_pen_report(true, false, false, g_last_x, g_last_y, 0, 0, 0, t);
                               send_pen_report(false, false, false, g_last_x, g_last_y, 0, 0, 0, t + 100);
                           }
                           g_tip_down = false;
                           g_in_range = false;
                           g_barrel_down = false;
                           schedule_finger_touch_restore();
                       }
                   });
}

static uint64_t g_raw_cb_count = 0;
static IOHIDServiceClientRef g_cached_svc[8];
static bool g_cached_svc_is_vpen[8];
static size_t g_cached_svc_count = 0;

static bool is_virtual_pen_service(IOHIDServiceClientRef service) {
    if (!service) return false;
    for (size_t i = 0; i < g_cached_svc_count; i++) {
        if (g_cached_svc[i] == service) {
            return g_cached_svc_is_vpen[i];
        }
    }
    bool is_vpen = false;
    CFTypeRef pid_ref = IOHIDServiceClientCopyProperty(service, CFSTR(kIOHIDProductIDKey));
    if (pid_ref) {
        int32_t pid = 0;
        if (CFGetTypeID(pid_ref) == CFNumberGetTypeID() &&
            CFNumberGetValue((CFNumberRef)pid_ref, kCFNumberSInt32Type, &pid) &&
            pid == kVirtualPenProductID) {
            is_vpen = true;
        }
        CFRelease(pid_ref);
    }
    if (g_cached_svc_count < 8) {
        g_cached_svc[g_cached_svc_count] = service;
        g_cached_svc_is_vpen[g_cached_svc_count] = is_vpen;
        g_cached_svc_count++;
    }
    return is_vpen;
}

static void on_hid_event(void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event) {
    (void)target;
    (void)refcon;
    if (!event) return;
    /* Guard against any self-feedback from our own virtual HID pen (cached to avoid
     * synchronous IPC on every 120-240 Hz stylus frame). */
    if (is_virtual_pen_service(service)) return;
    uint32_t ev_type = IOHIDEventGetType(event);
    if (ev_type == kIOHIDEventTypeVendorDefined) {
        uint8_t *vdata = NULL;
        CFIndex vlen = 0;
        IOHIDEventGetVendorDefinedData(event, &vdata, &vlen);
        if (vdata && vlen > 0) {
            double grams = -1.0;
            if (vlen == 17) {
                /* MTForceEventCombinator::parsePressureSynced: int32_t millinewtons/mg at +13 */
                int32_t mg = 0;
                memcpy(&mg, vdata + 13, sizeof(mg));
                grams = (double)mg / 1000.0;
            } else if (vlen == 14) {
                /* MTForceEventCombinator::parsePressure: int16_t raw at +4 (nominal 0.1g/LSB) */
                int16_t raw = 0;
                memcpy(&raw, vdata + 4, sizeof(raw));
                grams = (double)raw * 0.1;
            }
            if (g_ble_force_count < 8) {
                fprintf(stderr, "[pencil_bridge] ble_force #%llu len=%ld grams=%.2f hex=",
                        (unsigned long long)g_ble_force_count, (long)vlen, grams);
                for (CFIndex bi = 0; bi < vlen && bi < 20; bi++) {
                    fprintf(stderr, "%02x", vdata[bi]);
                }
                fprintf(stderr, "\n");
                fflush(stderr);
            }
            g_ble_force_count++;
            if (vlen == 17 || vlen == 14) {
                record_ble_force_sample(grams, ticks_to_ns(mach_absolute_time()));
            }
        }
        return;
    }
    if (g_verbose && g_raw_cb_count < 10) {
        CFArrayRef ch = IOHIDEventGetChildren(event);
        fprintf(stderr, "[pencil_bridge] raw_cb #%llu ev_type=%u ttype=%ld coll=%ld children=%ld\n",
                (unsigned long long)g_raw_cb_count, ev_type,
                (long)IOHIDEventGetIntegerValue(event, kDigType),
                (long)IOHIDEventGetIntegerValue(event, kDigCollection),
                ch ? (long)CFArrayGetCount(ch) : 0L);
        fflush(stderr);
    }
    g_raw_cb_count++;
    if (ev_type != kIOHIDEventTypeDigitizer) return;

    uint64_t parent_ts = IOHIDEventGetTimeStamp(event);
    /* Walk children first (standard AppleMultitouchDevice collection structure). */
    CFArrayRef children = IOHIDEventGetChildren(event);
    bool handled_child = false;
    if (children) {
        CFIndex n = CFArrayGetCount(children);
        for (CFIndex i = 0; i < n; i++) {
            IOHIDEventRef child = (IOHIDEventRef)CFArrayGetValueAtIndex(children, i);
            if (!child || IOHIDEventGetType(child) != kIOHIDEventTypeDigitizer) continue;
            CFIndex ttype = IOHIDEventGetIntegerValue(child, kDigType);
            if (g_verbose && g_raw_cb_count <= 10) {
                fprintf(stderr, "[pencil_bridge]   child[%ld] ttype=%ld ts=%llu rng=%ld tch=%ld x=%.4f y=%.4f p=%.4f\n",
                        (long)i, (long)ttype, (unsigned long long)IOHIDEventGetTimeStamp(child),
                        (long)IOHIDEventGetIntegerValue(child, kDigRange),
                        (long)IOHIDEventGetIntegerValue(child, kDigTouch),
                        IOHIDEventGetFloatValue(child, kDigX),
                        IOHIDEventGetFloatValue(child, kDigY),
                        IOHIDEventGetFloatValue(child, kDigPressure));
                fflush(stderr);
            }
            if (ttype == kTransducerStylus) {
                handle_stylus_event(child, parent_ts);
                handled_child = true;
            }
        }
    }
    if (!handled_child) {
        CFIndex ttype = IOHIDEventGetIntegerValue(event, kDigType);
        CFIndex is_coll = IOHIDEventGetIntegerValue(event, kDigCollection);
        if (ttype == kTransducerStylus && !is_coll) {
            handle_stylus_event(event, parent_ts);
        }
    }
}

static bool configure_virtual_pen_threshold(int max_attempts) {
    /*
     * AppleUserHIDEventDriver defaults DigitizerTipThreshold to 75 (% of
     * TipPressure LogicalMax). Lowering it to 1 allows light Pencil touches
     * to register clicks immediately while preserving full pressure range.
     */
    if (max_attempts < 1) max_attempts = 1;
    IOHIDEventSystemClientRef admin = IOHIDEventSystemClientCreateWithType(
        kCFAllocatorDefault, kIOHIDEventSystemClientTypeAdmin, NULL);
    if (!admin) return false;

    CFMutableDictionaryRef match = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t pid = kVirtualPenProductID;
    CFNumberRef n_pid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pid);
    CFDictionarySetValue(match, CFSTR(kIOHIDProductIDKey), n_pid);
    CFRelease(n_pid);
    IOHIDEventSystemClientSetMatching(admin, match);
    CFRelease(match);

    bool ok = false;
    int32_t thresh = 1;
    CFNumberRef n_thresh = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &thresh);
    for (int attempt = 0; attempt < max_attempts && !ok; attempt++) {
        CFArrayRef svcs = IOHIDEventSystemClientCopyServices(admin);
        if (svcs && CFArrayGetCount(svcs) > 0) {
            IOHIDServiceClientRef svc = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, 0);
            if (IOHIDServiceClientSetProperty(svc, CFSTR("DigitizerTipThreshold"), n_thresh)) {
                ok = true;
            }
        }
        if (svcs) CFRelease(svcs);
        if (!ok && attempt + 1 < max_attempts) usleep(100000);
    }
    CFRelease(n_thresh);
    CFRelease(admin);
    return ok;
}

static void on_ble_force_report(void *ctx, IOReturn res, void *sender,
                                IOHIDReportType type, uint32_t reportID,
                                uint8_t *report, CFIndex len) {
    (void)ctx; (void)res; (void)sender; (void)type;
    if (!report || len <= 0) return;
    double grams = -1.0;
    if (len == 17) {
        int32_t mg = 0;
        memcpy(&mg, report + 13, sizeof(mg));
        grams = (double)mg / 1000.0;
    } else if (len == 14) {
        int16_t raw = 0;
        memcpy(&raw, report + 4, sizeof(raw));
        grams = (double)raw * 0.1;
    }
    if (g_ble_force_count < 8) {
        fprintf(stderr, "[pencil_bridge] hid_force #%llu id=0x%x len=%ld grams=%.2f hex=",
                (unsigned long long)g_ble_force_count, reportID, (long)len, grams);
        for (CFIndex i = 0; i < len && i < 20; i++) fprintf(stderr, "%02x", report[i]);
        fprintf(stderr, "\n");
        fflush(stderr);
    }
    g_ble_force_count++;
    if (len == 17 || len == 14) {
        record_ble_force_sample(grams, ticks_to_ns(mach_absolute_time()));
    }
}

static IOHIDManagerRef start_ble_force_monitor(void) {
    /* Match AppleEmbeddedBluetoothForce across all Apple Pencil generations:
     * Pencil 1 (0x0222), Pencil 2 (0x014C), Pencil USB-C (0x01E2), Pencil Pro (0x0452). */
    IOHIDManagerRef mgr = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
    if (!mgr) return NULL;
    CFMutableDictionaryRef m = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t vid = 0x004C, up = 0xFF00, u = 0x11;
    CFNumberRef n_vid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &vid);
    CFNumberRef n_up  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &up);
    CFNumberRef n_u   = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &u);
    CFDictionarySetValue(m, CFSTR(kIOHIDVendorIDKey), n_vid);
    CFDictionarySetValue(m, CFSTR(kIOHIDPrimaryUsagePageKey), n_up);
    CFDictionarySetValue(m, CFSTR(kIOHIDPrimaryUsageKey), n_u);
    CFRelease(n_vid); CFRelease(n_up); CFRelease(n_u);
    IOHIDManagerSetDeviceMatching(mgr, m);
    CFRelease(m);
    IOHIDManagerRegisterInputReportCallback(mgr, on_ble_force_report, NULL);
    IOHIDManagerScheduleWithRunLoop(mgr, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    IOReturn kr = IOHIDManagerOpen(mgr, kIOHIDOptionsTypeNone);
    fprintf(stderr, "[pencil_bridge] IOHIDManager BLE Force monitor open: 0x%x\n", kr);
    fflush(stderr);
    return mgr;
}

static IOHIDUserDeviceRef create_virtual_pen(void) {
    CFMutableDictionaryRef props = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    CFDataRef desc = CFDataCreate(kCFAllocatorDefault, kPenReportDescriptor, sizeof(kPenReportDescriptor));
    CFDictionarySetValue(props, CFSTR(kIOHIDReportDescriptorKey), desc);
    CFRelease(desc);

    int32_t vid = kVirtualPenVendorID;
    int32_t pid = kVirtualPenProductID; /* Distinct from real stylus PID to avoid plugin collision */
    int32_t report_interval = 4000; /* 250 Hz */
    CFNumberRef n_vid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &vid);
    CFNumberRef n_pid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pid);
    CFNumberRef n_int = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &report_interval);

    CFDictionarySetValue(props, CFSTR(kIOHIDVendorIDKey), n_vid);
    CFDictionarySetValue(props, CFSTR(kIOHIDProductIDKey), n_pid);
    CFDictionarySetValue(props, CFSTR(kIOHIDReportIntervalKey), n_int);
    CFDictionarySetValue(props, CFSTR(kIOHIDProductKey), CFSTR("Apple Pencil"));
    CFDictionarySetValue(props, CFSTR(kIOHIDManufacturerKey), CFSTR("Apple Inc."));
    CFDictionarySetValue(props, CFSTR(kIOHIDTransportKey), CFSTR("Virtual"));

    CFRelease(n_vid);
    CFRelease(n_pid);
    CFRelease(n_int);

    IOHIDUserDeviceRef dev = IOHIDUserDeviceCreateWithProperties(kCFAllocatorDefault, props, 0);
    CFRelease(props);
    return dev;
}

static void handle_graceful_shutdown(void) {
    if (g_in_range) {
        if (g_use_cgevent) {
            if (g_tip_down) {
                post_tablet_mouse(kCGEventLeftMouseUp, g_last_pt, 0.0, 0.0, 0.0, false, g_click_state);
            }
            post_tablet_proximity(false, g_last_pt);
        } else {
            send_pen_report(false, false, false, g_last_x, g_last_y, 0, 0, 0, 0);
        }
        g_in_range = false;
        g_tip_down = false;
    }
    set_finger_touch_suppressed(false);
    CFRunLoopStop(CFRunLoopGetMain());
}

static dispatch_source_t install_signal_source(int sig) {
    signal(sig, SIG_IGN);
    dispatch_source_t src = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)sig, 0, dispatch_get_main_queue());
    if (src) {
        dispatch_source_set_event_handler(src, ^{
            handle_graceful_shutdown();
        });
        dispatch_resume(src);
    }
    return src;
}

static void on_hid_reset(void *target, void *refcon) {
    (void)target;
    (void)refcon;
    /* WindowServer / IOHIDEventSystem restarted: exit cleanly so launchd (KeepAlive=true)
     * respawns pencil_hid_bridge against the fresh HID session and re-enables finger touch
     * (InputDetectionMode=0) and DigitizerTipThreshold=1 automatically. */
    fprintf(stderr, "[pencil_bridge] IOHIDEventSystem reset detected; exiting for clean launchd respawn\n");
    fflush(stderr);
    CFRunLoopStop(CFRunLoopGetMain());
}

static void on_stylus_device_match(void *target, void *refcon, IOHIDServiceClientRef service) {
    (void)target;
    (void)refcon;
    (void)service;
    g_cached_svc_count = 0;
    if (!g_use_cgevent && !g_low_threshold_ok) {
        g_low_threshold_ok = configure_virtual_pen_threshold(1);
    }
}

static void on_power_msg(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon;
    (void)service;
    switch (msg_type) {
    case kIOMessageCanSystemSleep:
        IOAllowPowerChange(g_pm_root, (long)msg_arg);
        break;
    case kIOMessageSystemWillSleep:
        if (g_tip_down || g_in_range) {
            if (g_use_cgevent) {
                if (g_tip_down) {
                    post_tablet_mouse(kCGEventLeftMouseUp, g_last_pt, 0.0, 0.0, 0.0, false, g_click_state);
                }
                post_tablet_proximity(false, g_last_pt);
            } else {
                send_pen_report(false, false, false, g_last_x, g_last_y, 0, 0, 0, 0);
            }
        }
        g_tip_down = false;
        g_in_range = false;
        g_barrel_down = false;
        g_ble_force_grams = -1.0;
        g_ble_force_baseline_valid = false;
        g_ble_force_ns = 0;
        set_finger_touch_suppressed(false);
        IOAllowPowerChange(g_pm_root, (long)msg_arg);
        break;
    case kIOMessageSystemHasPoweredOn:
        g_tip_down = false;
        g_in_range = false;
        g_barrel_down = false;
        g_ble_force_grams = -1.0;
        g_ble_force_baseline_valid = false;
        g_ble_force_ns = 0;
        g_cached_svc_count = 0;
        g_palm_suppressed = true;
        set_finger_touch_suppressed(false);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            g_low_threshold_ok = configure_virtual_pen_threshold(1);
        });
        break;
    default:
        break;
    }
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--rotate") == 0 && i + 1 < argc) {
            g_rotate_deg = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
            g_verbose = true;
        } else if (strcmp(argv[i], "--hid") == 0) {
            g_use_cgevent = false;
        } else if (strcmp(argv[i], "--cgevent") == 0) {
            g_use_cgevent = true;
        }
    }

    dispatch_source_t sigint_src = install_signal_source(SIGINT);
    dispatch_source_t sigterm_src = install_signal_source(SIGTERM);
    mach_timebase_info(&g_tb);
    if (g_tb.denom == 0) { g_tb.numer = 1; g_tb.denom = 1; }
    g_log = os_log_create("com.macosonipad.pencil-bridge", "hid");

    /*
     * Match stylus digitizer (0x0D:0x20) AND AppleEmbeddedBluetoothForce
     * (0xFF00:0x11) for real-time BLE tip pressure; never match finger touch (0x04).
     */
    CFMutableArrayRef matches = CFArrayCreateMutable(kCFAllocatorDefault, 2, &kCFTypeArrayCallBacks);
    const int32_t pairs[2][2] = { { 0x0D, 0x20 }, { 0xFF00, 0x11 } };
    for (int p = 0; p < 2; p++) {
        CFMutableDictionaryRef m = CFDictionaryCreateMutable(
            kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFNumberRef n_up = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pairs[p][0]);
        CFNumberRef n_u = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pairs[p][1]);
        CFDictionarySetValue(m, CFSTR("PrimaryUsagePage"), n_up);
        CFDictionarySetValue(m, CFSTR("PrimaryUsage"), n_u);
        CFRelease(n_up);
        CFRelease(n_u);
        CFArrayAppendValue(matches, m);
        CFRelease(m);
    }

    /* Wait until WindowServer / IOHIDEventSystem has checked in and enumerated
     * at least 1 stylus or BLE force service (up to 90 s on cold boot). Without
     * this wait, connecting before WindowServer starts leaves Monitor/Admin
     * attached to a dead Mach port and skips DigitizerTipThreshold=1. */
    IOHIDEventSystemClientRef client = NULL;
    CFIndex n_svcs = 0;
    for (int attempt = 0; attempt < 90; attempt++) {
        IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(
            kCFAllocatorDefault, kIOHIDEventSystemClientTypeMonitor, NULL);
        if (c) {
            IOHIDEventSystemClientSetMatchingMultiple(c, matches);
            CFArrayRef svcs = IOHIDEventSystemClientCopyServices(c);
            n_svcs = svcs ? CFArrayGetCount(svcs) : 0;
            if (svcs) CFRelease(svcs);
            if (n_svcs > 0 || attempt == 89) {
                client = c;
                break;
            }
            CFRelease(c);
        }
        sleep(1);
    }
    CFRelease(matches);
    if (!client) {
        fprintf(stderr, "[pencil_bridge] Error: IOHIDEventSystemClientCreateWithType failed\n");
        return 1;
    }

    if (!g_use_cgevent) {
        g_dev = create_virtual_pen();
        if (!g_dev) {
            fprintf(stderr, "[pencil_bridge] Error: IOHIDUserDeviceCreateWithProperties failed (check entitlements)\n");
            CFRelease(client);
            return 1;
        }
        IOHIDUserDeviceSetDispatchQueue(g_dev, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0));
        IOHIDUserDeviceActivate(g_dev);
        g_low_threshold_ok = configure_virtual_pen_threshold(20);
    }
    init_finger_touch_admin();
    /* Ensure finger touch is enabled at startup (recovers cleanly after any crash or WindowServer reset). */
    g_palm_suppressed = true;
    set_finger_touch_suppressed(false);

    fprintf(stderr, "[pencil_bridge] Virtual HID Pen active (rotate=%d deg, low_thresh=%d). Matched %ld stylus service(s).\n",
            g_rotate_deg, g_low_threshold_ok ? 1 : 0, (long)n_svcs);
    fflush(stderr);
    os_log(g_log, "Virtual HID Pen active (rotate=%d deg, low_thresh=%d), matched %ld stylus service(s)",
           g_rotate_deg, g_low_threshold_ok ? 1 : 0, (long)n_svcs);

    if (IOHIDEventSystemClientRegisterDeviceMatchingCallback) {
        IOHIDEventSystemClientRegisterDeviceMatchingCallback(client, on_stylus_device_match, NULL, NULL);
    }
    IOHIDEventSystemClientRegisterResetCallback(client, on_hid_reset, NULL, NULL);
    IOHIDEventSystemClientRegisterEventCallback(client, on_hid_event, NULL, NULL);
    IOHIDEventSystemClientScheduleWithRunLoop(client, CFRunLoopGetMain(), kCFRunLoopDefaultMode);

    IONotificationPortRef pm_port = NULL;
    io_object_t pm_notifier = 0;
    g_pm_root = IORegisterForSystemPower(NULL, &pm_port, on_power_msg, &pm_notifier);
    if (g_pm_root && pm_port) {
        CFRunLoopAddSource(CFRunLoopGetMain(),
                           IONotificationPortGetRunLoopSource(pm_port),
                           kCFRunLoopDefaultMode);
    }

    IOHIDManagerRef force_mgr = start_ble_force_monitor();

    /* Keep g_rotate_deg fixed at 270 (raw portrait sensor -> Landscape-0) in standalone
     * mode because SkyLight natively rotates Virtual HID Pen input by CGDisplayRotation.
     * In mirrored mode (AirPlay), update_mirror_crop_if_needed() reads the true physical
     * orientation and 16:9 crop lock-free from com.macosonipad.display_crop. */
    CFRunLoopRun();

    if (g_pm_root) {
        IODeregisterForSystemPower(&pm_notifier);
        IOServiceClose(g_pm_root);
        if (pm_port) IONotificationPortDestroy(pm_port);
        g_pm_root = 0;
    }

    if (force_mgr) {
        IOHIDManagerClose(force_mgr, kIOHIDOptionsTypeNone);
        CFRelease(force_mgr);
    }

    if (sigint_src) dispatch_source_cancel(sigint_src);
    if (sigterm_src) dispatch_source_cancel(sigterm_src);
    set_finger_touch_suppressed(false);
    if (g_touch_admin) CFRelease(g_touch_admin);
    IOHIDUserDeviceCancel(g_dev);
    CFRelease(g_dev);
    CFRelease(client);
    return 0;
}
