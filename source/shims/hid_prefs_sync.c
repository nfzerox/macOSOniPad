/*
 * hid_prefs_sync.c - Native event-driven HID preference & keyboard modifier-mapping
 *                    restorer for macOS on iPad (0.0% CPU at idle).
 *
 * Why this exists:
 *   iPadOS IOHIDFamily omits legacy IOHIDSystem, so WindowServer boots with NULL
 *   HIDMouseAcceleration / HIDMouseScrollAcceleration / HIDClickTime and does not
 *   restore per-keyboard `com.apple.keyboard.modifiermapping.<key>` entries from
 *   ~/Library/Preferences/ByHost/.GlobalPreferences.<UUID>.plist across reboots
 *   or Magic Keyboard detach/re-attach cycles.
 *
 * Behavior (runs as a user LaunchAgent in Aqua & LoginWindow sessions):
 *   1. Waits cleanly for WindowServer's IOHIDEventSystem to check in.
 *   2. Applies the logged-in user's real macOS preferences (falling back to stock
 *      macOS defaults only when the user has not customized them):
 *        - com.apple.mouse.scaling              -> HIDMouseAcceleration (16.16 fixed)
 *        - com.apple.scrollwheel.scaling        -> HIDMouseScrollAcceleration (16.16 fixed)
 *        - com.apple.trackpad.scaling           -> HIDTrackpadAcceleration (16.16 fixed, if set)
 *        - com.apple.mouse.doubleClickThreshold -> HIDClickTime (nanoseconds)
 *   3. Matches all keyboard IOHIDServiceClients (UsagePage 0x01, Usage 0x06) at login
 *      and on every hotplug / Magic Keyboard re-attach via DeviceMatchingCallback:
 *        - Computes the exact MachineSettings._createKeyForKeyboard key
 *          (`<VendorID>-<ProductID>-<HIDVirtualDevice>`, plus `alt_handler_id-<id>`
 *          when DualTransport != 0 and VendorID is Apple 0x05ac / 0x004c).
 *        - Looks up `com.apple.keyboard.modifiermapping.<key>` in
 *          kCFPreferencesAnyApplication / kCFPreferencesCurrentUser / kCFPreferencesCurrentHost
 *          and applies it to the keyboard service via `HIDKeyboardModifierMappingPairs`.
 *   4. Registers IOHIDEventSystemClientRegisterResetCallback so if WindowServer ever
 *      restarts, this agent exits cleanly and launchd (KeepAlive=true) respawns it to
 *      re-apply all user preferences automatically.
 */

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOMessage.h>
#include <IOKit/hid/IOHIDKeys.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <math.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Private IOKit HID EventSystemClient / ServiceClient SPIs (present in macOS 15..27 IOKit.framework) */
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

typedef enum {
    kIOHIDEventSystemClientTypeAdmin = 0,
    kIOHIDEventSystemClientTypeMonitor = 1,
    kIOHIDEventSystemClientTypePassive = 2,
    kIOHIDEventSystemClientTypeRateControlled = 3,
    kIOHIDEventSystemClientTypeSimple = 4,
} IOHIDEventSystemClientType;

extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreateWithType(
    CFAllocatorRef allocator, IOHIDEventSystemClientType type, CFDictionaryRef attributes);
extern CFTypeRef IOHIDEventSystemClientCopyProperty(
    IOHIDEventSystemClientRef client, CFStringRef key);
extern Boolean IOHIDEventSystemClientSetProperty(
    IOHIDEventSystemClientRef client, CFStringRef key, CFTypeRef value);
extern CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef client);
extern void IOHIDEventSystemClientScheduleWithDispatchQueue(
    IOHIDEventSystemClientRef client, dispatch_queue_t queue);
extern void IOHIDEventSystemClientSetMatching(
    IOHIDEventSystemClientRef client, CFDictionaryRef match);
extern void IOHIDEventSystemClientRegisterDeviceMatchingCallback(
    IOHIDEventSystemClientRef client,
    void (*callback)(void *target, void *refcon, IOHIDServiceClientRef service),
    void *target, void *refcon);
extern void IOHIDEventSystemClientRegisterResetCallback(
    IOHIDEventSystemClientRef client,
    void (*callback)(void *target, void *context),
    void *target, void *context);
extern CFTypeRef IOHIDServiceClientGetRegistryID(IOHIDServiceClientRef service);
extern CFTypeRef IOHIDServiceClientCopyProperty(IOHIDServiceClientRef service, CFStringRef key);
extern Boolean IOHIDServiceClientSetProperty(
    IOHIDServiceClientRef service, CFStringRef key, CFTypeRef property);
extern void IOHIDServiceClientRegisterRemovalCallback(
    IOHIDServiceClientRef service,
    void (*callback)(void *target, void *refcon, IOHIDServiceClientRef service),
    void *target, void *refcon);

static IOHIDEventSystemClientRef g_client = NULL;
static io_connect_t g_pm_root = 0;
static IONotificationPortRef g_pm_port = NULL;
static io_object_t g_pm_notifier = 0;
static bool g_verbose = false;
static bool g_repeat_flush_pending = false;
static uint64_t g_tracked_kb_ids[32];
static size_t g_tracked_kb_count = 0;

static bool read_user_double_pref(CFStringRef key, double *out_val) {
    CFPropertyListRef val = CFPreferencesCopyValue(
        key, kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!val) {
        val = CFPreferencesCopyValue(
            key, kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
    }
    if (!val) return false;
    bool ok = false;
    if (CFGetTypeID(val) == CFNumberGetTypeID()) {
        ok = CFNumberGetValue((CFNumberRef)val, kCFNumberDoubleType, out_val);
    } else if (CFGetTypeID(val) == CFStringGetTypeID()) {
        *out_val = CFStringGetDoubleValue((CFStringRef)val);
        ok = true;
    }
    CFRelease(val);
    return ok;
}

static bool set_system_int64_prop(IOHIDEventSystemClientRef client, CFStringRef key, int64_t value) {
    CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &value);
    if (!num) return false;
    Boolean ok = IOHIDEventSystemClientSetProperty(client, key, num);
    CFRelease(num);
    return ok ? true : false;
}

static void apply_global_hid_prefs(IOHIDEventSystemClientRef client) {
    /* Stock macOS defaults matching real MacBook/iMac when user hasn't customized */
    double mouse_scale = 0.6875;    /* 45056 / 65536.0 */
    double scroll_scale = 0.3125;   /* 20480 / 65536.0 */
    double trackpad_scale = -1.0;   /* only override if user explicitly set */
    double click_secs = 0.5;        /* 500 ms = 500000000 ns */

    double v = 0.0;
    if (read_user_double_pref(CFSTR("com.apple.mouse.scaling"), &v) && v >= 0.0 && v <= 10.0) {
        mouse_scale = v;
    }
    if (read_user_double_pref(CFSTR("com.apple.scrollwheel.scaling"), &v) && v >= 0.0 && v <= 10.0) {
        scroll_scale = v;
    }
    if (read_user_double_pref(CFSTR("com.apple.trackpad.scaling"), &v) && v >= 0.0 && v <= 10.0) {
        trackpad_scale = v;
    }
    if (read_user_double_pref(CFSTR("com.apple.mouse.doubleClickThreshold"), &v) && v >= 0.15 && v <= 5.0) {
        click_secs = v;
    }

    int64_t mouse_fixed = (int64_t)llround(mouse_scale * 65536.0);
    int64_t scroll_fixed = (int64_t)llround(scroll_scale * 65536.0);
    int64_t click_ns = (int64_t)llround(click_secs * 1e9);

    bool ok_m = set_system_int64_prop(client, CFSTR("HIDMouseAcceleration"), mouse_fixed);
    bool ok_s = set_system_int64_prop(client, CFSTR("HIDMouseScrollAcceleration"), scroll_fixed);
    bool ok_c = set_system_int64_prop(client, CFSTR("HIDClickTime"), click_ns);
    bool ok_t = true;
    if (trackpad_scale >= 0.0) {
        int64_t tp_fixed = (int64_t)llround(trackpad_scale * 65536.0);
        ok_t = set_system_int64_prop(client, CFSTR("HIDTrackpadAcceleration"), tp_fixed);
    }

    if (g_verbose) {
        fprintf(stderr,
                "[hid_prefs_sync] global prefs: mouse=%lld(%d) scroll=%lld(%d) click_ns=%lld(%d) tp=%.4f(%d)\n",
                (long long)mouse_fixed, (int)ok_m,
                (long long)scroll_fixed, (int)ok_s,
                (long long)click_ns, (int)ok_c,
                trackpad_scale, (int)ok_t);
    }
}

static bool service_get_int32(IOHIDServiceClientRef svc, CFStringRef key, int32_t *out) {
    CFTypeRef val = IOHIDServiceClientCopyProperty(svc, key);
    if (!val) return false;
    bool ok = false;
    if (CFGetTypeID(val) == CFNumberGetTypeID()) {
        ok = CFNumberGetValue((CFNumberRef)val, kCFNumberSInt32Type, out);
    } else if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
        *out = CFBooleanGetValue((CFBooleanRef)val) ? 1 : 0;
        ok = true;
    }
    CFRelease(val);
    return ok;
}

static CFArrayRef copy_saved_modifier_mapping(const char *suffix) {
    char full_key[160];
    snprintf(full_key, sizeof(full_key), "com.apple.keyboard.modifiermapping.%s", suffix);
    CFStringRef cf_key = CFStringCreateWithCString(kCFAllocatorDefault, full_key, kCFStringEncodingUTF8);
    if (!cf_key) return NULL;

    CFPropertyListRef val = CFPreferencesCopyValue(
        cf_key, kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
    if (!val) {
        val = CFPreferencesCopyValue(
            cf_key, kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    }
    CFRelease(cf_key);
    if (!val) return NULL;
    if (CFGetTypeID(val) != CFArrayGetTypeID()) {
        CFRelease(val);
        return NULL;
    }
    return (CFArrayRef)val;
}

static void apply_keyboard_modifier_mapping(IOHIDServiceClientRef svc) {
    if (!svc) return;

    int32_t vid = 0, pid = 0, virt = 0, dual = 0, alt_id = 0;
    (void)service_get_int32(svc, CFSTR("VendorID"), &vid);
    (void)service_get_int32(svc, CFSTR("ProductID"), &pid);
    (void)service_get_int32(svc, CFSTR("HIDVirtualDevice"), &virt);
    (void)service_get_int32(svc, CFSTR("DualTransport"), &dual);

    /* Exact key format from MachineSettings._createKeyForKeyboard */
    char key_primary[96] = {0};
    char key_fallback[96] = {0};
    snprintf(key_fallback, sizeof(key_fallback), "%d-%d-%d", vid, pid, virt);
    if (dual != 0 && (vid == 0x05ac || vid == 0x004c) &&
        service_get_int32(svc, CFSTR("alt_handler_id"), &alt_id)) {
        snprintf(key_primary, sizeof(key_primary), "alt_handler_id-%d", alt_id);
    }

    CFArrayRef pairs = NULL;
    const char *matched_key = NULL;
    if (key_primary[0]) {
        pairs = copy_saved_modifier_mapping(key_primary);
        if (pairs) matched_key = key_primary;
    }
    if (!pairs && (vid != 0 || pid != 0)) {
        pairs = copy_saved_modifier_mapping(key_fallback);
        if (pairs) matched_key = key_fallback;
    }
    if (!pairs) {
        if (g_verbose) {
            fprintf(stderr, "[hid_prefs_sync] keyboard %s: no saved modifier mapping\n",
                    key_primary[0] ? key_primary : key_fallback);
        }
        return;
    }

    if (CFArrayGetCount(pairs) > 0) {
        Boolean ok = IOHIDServiceClientSetProperty(
            svc, CFSTR("HIDKeyboardModifierMappingPairs"), pairs);
        fprintf(stderr, "[hid_prefs_sync] restored %ld modifier mapping(s) for keyboard %s -> %d\n",
                (long)CFArrayGetCount(pairs), matched_key, (int)ok);
    }
    CFRelease(pairs);
}

static void sync_keyboard_backlights(void) {
    /* On reboot or Magic Keyboard re-attach, CoreBrightness restores the saved slider
     * brightness into KeyboardBacklight._previousLevel/_level, then skips pushing the HID
     * report to the freshly powered-on keyboard because _float_equal(level, previousLevel)
     * is true. Nudging by 0.005 (commit=NO) and restoring the exact saved value (commit=YES)
     * forces corebrightnessd to transmit kIOHIDBacklightLevel so LEDs match the UI slider. */
    static void *cb_handle = NULL;
    static bool cb_tried = false;
    if (!cb_tried) {
        cb_tried = true;
        cb_handle = dlopen("/System/Library/PrivateFrameworks/CoreBrightness.framework/CoreBrightness", RTLD_LAZY);
    }
    if (!cb_handle) return;

    Class cls = objc_getClass("KeyboardBrightnessClient");
    if (!cls) return;

    typedef id (*msg_id_fn)(id, SEL);
    typedef void (*msg_void_fn)(id, SEL);
    typedef float (*msg_get_b_fn)(id, SEL, uint64_t);
    typedef BOOL (*msg_set_b_fn)(id, SEL, float, int, BOOL, uint64_t);

    id client = ((msg_id_fn)objc_msgSend)((id)cls, sel_registerName("alloc"));
    if (!client) return;
    client = ((msg_id_fn)objc_msgSend)(client, sel_registerName("init"));
    if (!client) return;

    CFArrayRef ids = (CFArrayRef)((msg_id_fn)objc_msgSend)(client, sel_registerName("copyKeyboardBacklightIDs"));
    if (ids && CFGetTypeID(ids) == CFArrayGetTypeID()) {
        SEL sel_get = sel_registerName("brightnessForKeyboard:");
        SEL sel_set = sel_registerName("setBrightness:fadeSpeed:commit:forKeyboard:");
        CFIndex n = CFArrayGetCount(ids);
        for (CFIndex i = 0; i < n; i++) {
            CFTypeRef item = CFArrayGetValueAtIndex(ids, i);
            int64_t kb_id = 0;
            if (!item || CFGetTypeID(item) != CFNumberGetTypeID() ||
                !CFNumberGetValue((CFNumberRef)item, kCFNumberSInt64Type, &kb_id)) {
                continue;
            }
            float b = ((msg_get_b_fn)objc_msgSend)(client, sel_get, (uint64_t)kb_id);
            if (!(b >= 0.0f && b <= 1.0f)) continue;
            float nudge = (b > 0.02f) ? (b - 0.005f) : (b + 0.005f);
            (void)((msg_set_b_fn)objc_msgSend)(client, sel_set, nudge, 0, NO, (uint64_t)kb_id);
            BOOL ok = ((msg_set_b_fn)objc_msgSend)(client, sel_set, b, 0, YES, (uint64_t)kb_id);
            if (g_verbose) {
                fprintf(stderr, "[hid_prefs_sync] synced keyboard backlight id=%lld level=%.3f -> %d\n",
                        (long long)kb_id, (double)b, (int)ok);
            }
        }
        CFRelease(ids);
    }
    ((msg_void_fn)objc_msgSend)(client, sel_registerName("release"));
}

static void on_keyboard_removed(void *target, void *refcon, IOHIDServiceClientRef service) {
    (void)target;
    (void)refcon;
    /* Remove from tracked IDs so a re-attached keyboard registers cleanly */
    CFTypeRef reg = service ? IOHIDServiceClientGetRegistryID(service) : NULL;
    int64_t rid = 0;
    if (reg && CFGetTypeID(reg) == CFNumberGetTypeID() &&
        CFNumberGetValue((CFNumberRef)reg, kCFNumberSInt64Type, &rid)) {
        for (size_t i = 0; i < g_tracked_kb_count; i++) {
            if (g_tracked_kb_ids[i] == (uint64_t)rid) {
                g_tracked_kb_ids[i] = g_tracked_kb_ids[--g_tracked_kb_count];
                break;
            }
        }
    }
    if (!g_client) return;

    /* If the Magic Keyboard disconnects/re-enumerates while a key is held,
     * AppleHIDKeyboardEventDriverV2 can drop the key-up and leave IOHIDKeyboardFilter
     * repeating forever. Briefly toggling HIDKeyRepeat to 0 and restoring the user's
     * repeat interval cancels any wedged repeat timer immediately. Guard overlapping
     * multi-interface removals so a second callback never reads the transient 0. */
    if (g_repeat_flush_pending) return;
    int64_t saved_repeat = 83333333LL; /* macOS default ~83 ms */
    bool repeat_disabled = false;
    CFTypeRef cur = IOHIDEventSystemClientCopyProperty(g_client, CFSTR("HIDKeyRepeat"));
    if (cur) {
        if (CFGetTypeID(cur) == CFNumberGetTypeID()) {
            int64_t v = 0;
            if (CFNumberGetValue((CFNumberRef)cur, kCFNumberSInt64Type, &v)) {
                if (v <= 0) repeat_disabled = true;
                else saved_repeat = v;
            }
        }
        CFRelease(cur);
    }
    /* If the user disabled Key Repeat in System Settings (HIDKeyRepeat <= 0),
     * no repeat timer can be wedged and we must not re-enable repeat. */
    if (repeat_disabled) return;
    g_repeat_flush_pending = true;
    (void)set_system_int64_prop(g_client, CFSTR("HIDKeyRepeat"), 0);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
                       g_repeat_flush_pending = false;
                       if (g_client) {
                           (void)set_system_int64_prop(g_client, CFSTR("HIDKeyRepeat"), saved_repeat);
                       }
                   });
    if (g_verbose) {
        fprintf(stderr, "[hid_prefs_sync] keyboard removed (id=%lld); flushed HIDKeyRepeat (restoring %lld ns)\n",
                (long long)rid, (long long)saved_repeat);
    }
}

static void register_keyboard_removal(IOHIDServiceClientRef svc) {
    if (!svc) return;
    CFTypeRef reg = IOHIDServiceClientGetRegistryID(svc);
    int64_t rid = 0;
    if (reg && CFGetTypeID(reg) == CFNumberGetTypeID() &&
        CFNumberGetValue((CFNumberRef)reg, kCFNumberSInt64Type, &rid)) {
        for (size_t i = 0; i < g_tracked_kb_count; i++) {
            if (g_tracked_kb_ids[i] == (uint64_t)rid) return;
        }
        if (g_tracked_kb_count < 32) {
            g_tracked_kb_ids[g_tracked_kb_count++] = (uint64_t)rid;
        }
    }
    IOHIDServiceClientRegisterRemovalCallback(svc, on_keyboard_removed, NULL, NULL);
}

static void apply_mouse_service_prefs(IOHIDServiceClientRef svc) {
    if (!svc) return;
    /* Set HIDPointerAccelerationType / HIDScrollAccelerationType when absent on
     * plain BT/USB mouse services so System Settings -> Mouse recognizes them and
     * exposes tracking speed / primary-button controls (skip trackpads/digitizers). */
    int32_t page = 0;
    (void)service_get_int32(svc, CFSTR("PrimaryUsagePage"), &page);
    if (page == 0x01) {
        CFTypeRef cur_pat = IOHIDServiceClientCopyProperty(svc, CFSTR("HIDPointerAccelerationType"));
        if (!cur_pat) {
            (void)IOHIDServiceClientSetProperty(
                svc, CFSTR("HIDPointerAccelerationType"), CFSTR("HIDMouseAcceleration"));
        } else {
            CFRelease(cur_pat);
        }
        CFTypeRef cur_sat = IOHIDServiceClientCopyProperty(svc, CFSTR("HIDScrollAccelerationType"));
        if (!cur_sat) {
            (void)IOHIDServiceClientSetProperty(
                svc, CFSTR("HIDScrollAccelerationType"), CFSTR("HIDMouseScrollAcceleration"));
        } else {
            CFRelease(cur_sat);
        }
    }
    double mouse_scale = 0.6875;
    double scroll_scale = 0.3125;
    double v = 0.0;
    if (read_user_double_pref(CFSTR("com.apple.mouse.scaling"), &v) && v >= 0.0 && v <= 10.0) {
        mouse_scale = v;
    }
    if (read_user_double_pref(CFSTR("com.apple.scrollwheel.scaling"), &v) && v >= 0.0 && v <= 10.0) {
        scroll_scale = v;
    }
    int64_t mouse_fixed = (int64_t)llround(mouse_scale * 65536.0);
    int64_t scroll_fixed = (int64_t)llround(scroll_scale * 65536.0);
    CFNumberRef nm = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &mouse_fixed);
    if (nm) {
        (void)IOHIDServiceClientSetProperty(svc, CFSTR("HIDMouseAcceleration"), nm);
        CFRelease(nm);
    }
    CFNumberRef ns = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &scroll_fixed);
    if (ns) {
        (void)IOHIDServiceClientSetProperty(svc, CFSTR("HIDMouseScrollAcceleration"), ns);
        CFRelease(ns);
    }
    if (g_client) {
        apply_global_hid_prefs(g_client);
    }
}

static void on_hid_service_matched(void *target, void *refcon, IOHIDServiceClientRef service) {
    (void)target;
    (void)refcon;
    CFPreferencesSynchronize(
        kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
    int32_t usage = 0;
    (void)service_get_int32(service, CFSTR("PrimaryUsage"), &usage);
    if (usage == 0x02 || usage == 0x01) {
        /* Mouse / pointer (e.g. Bluetooth Magic Mouse arriving after login):
         * immediately re-apply HIDMouseAcceleration so pointer speed never spikes. */
        apply_mouse_service_prefs(service);
        return;
    }
    apply_keyboard_modifier_mapping(service);
    register_keyboard_removal(service);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(600 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
                       sync_keyboard_backlights();
                   });
}

static void on_hid_server_reset(void *target, void *context) {
    (void)target;
    (void)context;
    fprintf(stderr, "[hid_prefs_sync] WindowServer/IOHIDEventSystem reset detected; exiting for launchd respawn\n");
    _exit(0);
}

static CFDictionaryRef create_usage_matching_dict(int32_t page, int32_t usage) {
    CFNumberRef n_page = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &page);
    CFNumberRef n_usage = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &usage);
    const void *keys[2] = { CFSTR("PrimaryUsagePage"), CFSTR("PrimaryUsage") };
    const void *vals[2] = { n_page, n_usage };
    CFDictionaryRef d = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(n_page);
    CFRelease(n_usage);
    return d;
}

extern void IOHIDEventSystemClientSetMatchingMultiple(
    IOHIDEventSystemClientRef client, CFArrayRef multiple);

static void apply_existing_services(IOHIDEventSystemClientRef client) {
    CFArrayRef svcs = IOHIDEventSystemClientCopyServices(client);
    if (!svcs) return;
    CFIndex n = CFArrayGetCount(svcs);
    for (CFIndex i = 0; i < n; i++) {
        IOHIDServiceClientRef svc = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, i);
        int32_t usage = 0;
        (void)service_get_int32(svc, CFSTR("PrimaryUsage"), &usage);
        if (usage == 0x02 || usage == 0x01) {
            apply_mouse_service_prefs(svc);
        } else {
            apply_keyboard_modifier_mapping(svc);
            register_keyboard_removal(svc);
        }
    }
    CFRelease(svcs);
}

static void resync_all_after_wake(void) {
    if (!g_client) return;
    CFPreferencesSynchronize(
        kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
    apply_global_hid_prefs(g_client);
    apply_existing_services(g_client);
    sync_keyboard_backlights();
}

static void on_power_msg(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon;
    (void)service;
    switch (msg_type) {
    case kIOMessageCanSystemSleep:
    case kIOMessageSystemWillSleep:
        if (g_pm_root) IOAllowPowerChange(g_pm_root, (long)msg_arg);
        break;
    case kIOMessageSystemHasPoweredOn:
        if (g_verbose) {
            fprintf(stderr, "[hid_prefs_sync] system wake detected; resyncing HID prefs & keyboard backlights\n");
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(400 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{ resync_all_after_wake(); });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1200 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{ sync_keyboard_backlights(); });
        break;
    default:
        break;
    }
}

int main(int argc, char **argv) {
    bool once = false;
    bool dry_run = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--once") == 0) once = true;
        else if (strcmp(argv[i], "--dry-run") == 0) { once = true; dry_run = true; }
        else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) g_verbose = true;
    }

    signal(SIGPIPE, SIG_IGN);

    if (dry_run) {
        double ms = 0.6875, ss = 0.3125, ct = 0.5;
        bool has_m = read_user_double_pref(CFSTR("com.apple.mouse.scaling"), &ms);
        bool has_s = read_user_double_pref(CFSTR("com.apple.scrollwheel.scaling"), &ss);
        bool has_c = read_user_double_pref(CFSTR("com.apple.mouse.doubleClickThreshold"), &ct);
        printf("hid_prefs_sync dry-run OK: mouse=%.4f(saved=%d) scroll=%.4f(saved=%d) click=%.3fs(saved=%d)\n",
               ms, (int)has_m, ss, (int)has_s, ct, (int)has_c);
        return 0;
    }

    /* Wait cleanly for WindowServer's IOHIDEventSystem to check in at cold boot (up to 60 s, 100 ms steps). */
    for (int attempt = 0; attempt < 600; attempt++) {
        g_client = IOHIDEventSystemClientCreateWithType(
            kCFAllocatorDefault, kIOHIDEventSystemClientTypeAdmin, NULL);
        if (g_client) {
            CFArrayRef probe = IOHIDEventSystemClientCopyServices(g_client);
            if (probe) {
                CFIndex cnt = CFArrayGetCount(probe);
                CFRelease(probe);
                if (cnt > 0 || attempt >= 100) break;
            }
            CFRelease(g_client);
            g_client = NULL;
        }
        usleep(100000);
    }

    if (!g_client) {
        /* Fallback to Simple client if Admin entitlement was unavailable */
        g_client = IOHIDEventSystemClientCreateWithType(
            kCFAllocatorDefault, kIOHIDEventSystemClientTypeSimple, NULL);
    }
    if (!g_client) {
        fprintf(stderr, "[hid_prefs_sync] failed to create IOHIDEventSystemClient\n");
        return 1;
    }

    CFDictionaryRef kb_match = create_usage_matching_dict(0x01, 0x06);    /* Keyboard */
    CFDictionaryRef mouse_match = create_usage_matching_dict(0x01, 0x02); /* Mouse (Magic Mouse / BT / USB) */
    const void *matches[2] = { kb_match, mouse_match };
    CFArrayRef match_arr = CFArrayCreate(kCFAllocatorDefault, matches, 2, &kCFTypeArrayCallBacks);
    IOHIDEventSystemClientSetMatchingMultiple(g_client, match_arr);
    CFRelease(match_arr);
    CFRelease(kb_match);
    CFRelease(mouse_match);

    apply_global_hid_prefs(g_client);
    apply_existing_services(g_client);
    sync_keyboard_backlights();

    if (once) {
        CFRelease(g_client);
        return 0;
    }

    IOHIDEventSystemClientRegisterDeviceMatchingCallback(g_client, on_hid_service_matched, NULL, NULL);
    IOHIDEventSystemClientRegisterResetCallback(g_client, on_hid_server_reset, NULL, NULL);
    IOHIDEventSystemClientScheduleWithDispatchQueue(g_client, dispatch_get_main_queue());

    g_pm_root = IORegisterForSystemPower(NULL, &g_pm_port, on_power_msg, &g_pm_notifier);
    if (g_pm_root && g_pm_port) {
        IONotificationPortSetDispatchQueue(g_pm_port, dispatch_get_main_queue());
    }

    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    void (^on_term)(void) = ^{
        if (g_pm_root) {
            IODeregisterForSystemPower(&g_pm_notifier);
            IOServiceClose(g_pm_root);
            g_pm_root = 0;
        }
        if (g_pm_port) {
            IONotificationPortDestroy(g_pm_port);
            g_pm_port = NULL;
        }
        if (g_client) {
            CFRelease(g_client);
            g_client = NULL;
        }
        exit(0);
    };
    dispatch_source_t sig_term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(sig_term, on_term);
    dispatch_resume(sig_term);
    dispatch_source_t sig_int = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(sig_int, on_term);
    dispatch_resume(sig_int);

    dispatch_main();
    return 0;
}
