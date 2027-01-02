// kbd_power - switches on Smart Connector keyboards that wait for the host.
//
// Some keyboards (Logitech Combo Touch) send no keys until the host sets the
// "Keyboard Power" feature (usage 0x07/0x66). iPadOS does this, macOS does not.
// The input report with the same ID says whether the keyboard is on; it is off
// again after a reconnect or wake, so the feature is then set once more.
// The keyboard must not be asked for reports (GetReport can stall it).
//
// While ipad_buttond says that the cover is closed, the keyboard is switched off, because the screen
// presses its keys and macOS would take that for user activity.
//
// macOS takes that input report for a power key that is held down and offers to
// shut down, so the usage is mapped to nothing first.
//
// Without the IOHIDSystem driver nobody provides the key repeat rate. macOS then
// repeats the volume and brightness keys without any delay, so Apple's defaults
// are set here if there is no rate yet.
//
// macOS controls the backlight of built-in Apple keyboards only. These keyboards have the same
// controls (usage 0xff00/0x0f with features on page 0xff70), so a virtual device that macOS takes
// for a built-in one offers them, and what macOS sets there is passed on to the keyboard.
//
// On iPadOS, HSTouchHIDService's EmbeddedTrackpadFirmwareManager sends a 9-byte Feature Report
// (ID 0x9D) with host state (landscape orientation, coverClosed, displayOff) to Smart Connector
// (Transport="AID") Magic Keyboard trackpads (usage 0x01/0x02). macOS's desktop TrackpadFirmwareManager
// never sends 0x9D, leaving third-party A2261 Smart Connector clones in standby (LEDs/backlight off,
// light-touch disabled, and physical clicks latching left-button down). Send 0x9D on attach, sleep/wake,
// and cover open/close.
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/hid/IOHIDLib.h>
#include <IOKit/hidsystem/IOHIDEventSystemClient.h>
#include <IOKit/hidsystem/IOHIDServiceClient.h>
#include <IOKit/hidsystem/IOHIDUserDevice.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <notify.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define USAGE_KBD_POWER 0x66
#define MAX_TRIES 5
#define FAST_MAP_TRIES 25       // 0.2 s each, enough when a keyboard is attached
#define MAX_MAP_TRIES 265       // then 0.5 s each; at boot the event service takes its time
#define PAGE_BACKLIGHT 0xff70   // 1 level, 2 fade time for it, 3 enable, 4 fade time for it (ms)
#define VENDOR_APPLE 0x05ac
#define COVER_NOTIFICATION "com.macosonipad.cover-closed"     // from ipad_buttond
#define MAX_REPORTS 4
#define REPORT_HOST_STATE 0x9D
#define ORIENT_LANDSCAPE 3

struct kbd {
    IOHIDDeviceRef dev;
    IOHIDElementRef feature, state;
    IOHIDElementRef bl[5];      // by usage on PAGE_BACKLIGHT
    CFRunLoopTimerRef timer;
    int tries, on, mapped, map_tries, gone;
    IOHIDUserDeviceRef light;   // what macOS sees as the backlight
    struct { uint32_t id; CFIndex len; uint8_t data[16]; } report[MAX_REPORTS];  // last ones of macOS
    struct kbd *next;
};

struct aid_tp {
    IOHIDDeviceRef dev;
    struct aid_tp *next;
};

// Usage page << 32 | usage
static const struct { int64_t from, to; } key_map[] = {
    { 0x700000000 | USAGE_KBD_POWER, 0x700000000 },     // state of the keyboard, not a key
    { 0xC00000030, 0xC0000019E },   // key with the lock: power -> terminal lock, locks the screen
    { 0xC00000079, 0xFF00000008 },  // backlight up, as sent by the keyboard of a MacBook
    { 0xC0000007A, 0xFF00000009 },  // backlight down
    { 0xC00000040, 0x700000029 },   // menu (home on iPadOS), top left -> escape
};
static int asleep, covered;
static struct kbd *kbds;
static struct aid_tp *aid_tps;
static io_connect_t pm_root;

static void say(const char *what, long v) {
    char t[16]; time_t now = time(NULL);
    strftime(t, sizeof t, "%H:%M:%S", localtime(&now));
    printf("%s %s 0x%lx\n", t, what, v);
    fflush(stdout);
}

static void put(CFMutableDictionaryRef d, IOHIDElementRef e, CFIndex v) {
    if (!e) return;
    IOHIDValueRef val = IOHIDValueCreateWithIntegerValue(NULL, e, 0, v);
    CFDictionarySetValue(d, e, val);
    CFRelease(val);
}

static IOReturn send(struct kbd *k, int a, CFIndex va, int b, CFIndex vb) {
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    put(d, k->bl[a], va);
    put(d, k->bl[b], vb);
    IOReturn r = IOHIDDeviceSetValueMultiple(k->dev, d);
    CFRelease(d);
    return r;
}

// macOS leaves the backlight on if the iPad falls asleep right after a key press
static void set_backlight(struct kbd *k) {
    if (!k->bl[3] || k->on != 1) return;
    IOReturn r = 0;
    if (asleep) r = send(k, 3, 0, 4, 0);
    else for (int i = 0; i < MAX_REPORTS && k->report[i].len; i++)
        r |= IOHIDDeviceSetReport(k->dev, kIOHIDReportTypeFeature, k->report[i].id, k->report[i].data, k->report[i].len);
    if (r) say("backlight not set, result", r);
}

static IOReturn light_report(struct kbd *k, uint32_t id, const uint8_t *data, CFIndex len) {
    int i = 0;
    while (i < MAX_REPORTS && k->report[i].len && k->report[i].id != id) i++;
    if (k->gone || i == MAX_REPORTS || len < 1 || len > (CFIndex)sizeof k->report[i].data) return kIOReturnUnsupported;
    k->report[i].id = id;
    k->report[i].len = len;
    memcpy(k->report[i].data, data, len);
    if (k->on != 1 || asleep) return kIOReturnSuccess;      // sent once it is on
    return IOHIDDeviceSetReport(k->dev, kIOHIDReportTypeFeature, id, data, len);
}

// Copies the backlight collection out of the report descriptor of the keyboard, together with the
// global items that apply to it
static CFDataRef light_descriptor(IOHIDDeviceRef dev) {
    CFDataRef all = IOHIDDeviceGetProperty(dev, CFSTR(kIOHIDReportDescriptorKey));
    if (!all || CFGetTypeID(all) != CFDataGetTypeID()) return NULL;
    const uint8_t *d = CFDataGetBytePtr(all);
    CFIndex n = CFDataGetLength(all), start = 0;
    uint8_t global[16][5] = { { 0 } };
    uint32_t page = 0, usage = 0;
    int depth = 0, level = 0;
    CFMutableDataRef out = NULL;
    for (CFIndex i = 0; i < n;) {
        int size = d[i] & 3, type = d[i] >> 2 & 3, tag = d[i] >> 4;
        if (size == 3) size = 4;
        if (d[i] == 0xfe || i + 1 + size > n) break;
        uint32_t v = 0;
        for (int b = 0; b < size; b++) v |= (uint32_t)d[i + 1 + b] << 8 * b;
        if (type == 1 && tag < 10 && !out) memcpy(global[tag], d + i, 1 + size);
        if (type == 1 && tag == 0) page = v;
        if (type == 2 && tag == 0) usage = size == 4 ? v : page << 16 | v;
        i += 1 + size;
        if (type != 0) continue;
        if (tag == 10) depth++;
        if (tag == 10 && usage == 0xff00000f && !out) {
            static const uint8_t head[] = { 0x06, 0x00, 0xff, 0x0a, 0x0f, 0x00, 0xa1, 0x01 };
            out = CFDataCreateMutable(NULL, 0);
            for (int g = 1; g < 10; g++) {
                int len = global[g][0] & 3;
                if (global[g][0]) CFDataAppendBytes(out, global[g], 1 + (len == 3 ? 4 : len));
            }
            CFDataAppendBytes(out, head, sizeof head);
            start = i;
            level = depth;
        }
        if (tag == 12 && depth-- == level && out) {
            CFDataAppendBytes(out, d + start, i - start);
            return out;
        }
        usage = 0;
    }
    if (out) CFRelease(out);
    return NULL;
}

static void num(CFMutableDictionaryRef d, CFStringRef k, int v) {
    CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &v);
    CFDictionarySetValue(d, k, n);
    CFRelease(n);
}

static void create_light(struct kbd *k) {
    CFDataRef desc = light_descriptor(k->dev);
    if (!desc) { say("no backlight", 0); return; }
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(d, CFSTR(kIOHIDReportDescriptorKey), desc);
    CFRelease(desc);
    // CoreBrightness looks for exactly these four
    num(d, CFSTR(kIOHIDVendorIDKey), VENDOR_APPLE);
    num(d, CFSTR(kIOHIDPrimaryUsagePageKey), 0xff00);
    num(d, CFSTR(kIOHIDPrimaryUsageKey), 0x0f);
    CFDictionarySetValue(d, CFSTR(kIOHIDBuiltInKey), kCFBooleanTrue);
    num(d, CFSTR(kIOHIDProductIDKey), 0);
    CFDictionarySetValue(d, CFSTR(kIOHIDTransportKey), CFSTR("Virtual"));
    CFDictionarySetValue(d, CFSTR(kIOHIDManufacturerKey), CFSTR("macOSOniPad"));
    CFDictionarySetValue(d, CFSTR(kIOHIDProductKey), CFSTR("Keyboard Backlight"));
    k->light = IOHIDUserDeviceCreateWithProperties(NULL, d, 0);
    CFRelease(d);
    say("backlight offered to macOS", k->light != NULL);
    if (!k->light) return;
    IOHIDUserDeviceRegisterSetReportBlock(k->light, ^IOReturn(IOHIDReportType type, uint32_t id, const uint8_t *data, CFIndex len) {
        return type == kIOHIDReportTypeFeature ? light_report(k, id & 0xff, data, len) : kIOReturnUnsupported;
    });
    IOHIDUserDeviceSetDispatchQueue(k->light, dispatch_get_main_queue());
    IOHIDUserDeviceSetCancelHandler(k->light, ^{ CFRelease(k->light); free(k); });
    IOHIDUserDeviceActivate(k->light);
}

static long prop(IOHIDDeviceRef dev, CFStringRef key) {
    long v = 0;
    CFTypeRef n = IOHIDDeviceGetProperty(dev, key);
    if (n && CFGetTypeID(n) == CFNumberGetTypeID()) CFNumberGetValue(n, kCFNumberLongType, &v);
    return v;
}

static CFDictionaryRef pair(CFStringRef k0, int64_t v0, CFStringRef k1, int64_t v1) {
    const void *k[] = { k0, k1 };
    const void *v[] = { CFNumberCreate(NULL, kCFNumberSInt64Type, &v0), CFNumberCreate(NULL, kCFNumberSInt64Type, &v1) };
    CFDictionaryRef d = CFDictionaryCreate(NULL, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(v[0]); CFRelease(v[1]);
    return d;
}

static IOHIDEventSystemClientRef event_system(int renew) {
    static IOHIDEventSystemClientRef sys;
    if (sys && renew) {
        CFRelease(sys);
        sys = NULL;
    }
    if (!sys) sys = IOHIDEventSystemClientCreateSimpleClient(NULL);
    return sys;
}

static void default_repeat(CFStringRef key, int64_t ns) {
    IOHIDEventSystemClientRef sys = event_system(0);
    if (!sys) return;
    int64_t cur = 0;
    CFTypeRef old = IOHIDEventSystemClientCopyProperty(sys, key);
    if (old && CFGetTypeID(old) == CFNumberGetTypeID()) CFNumberGetValue(old, kCFNumberSInt64Type, &cur);
    if (old) CFRelease(old);
    if (cur > 0) return;
    CFNumberRef n = CFNumberCreate(NULL, kCFNumberSInt64Type, &ns);
    say("key repeat rate set", IOHIDEventSystemClientSetProperty(sys, key, n));
    CFRelease(n);
}

static void set_repeat(void) {
    default_repeat(CFSTR("HIDInitialKeyRepeat"), 500000000);
    default_repeat(CFSTR("HIDKeyRepeat"), 83333333);
}

// Adds entries to the key mapping of the keyboard's event service, see key_map
static int map_keys(struct kbd *k) {
    // A client only knows the services from when it was created
    IOHIDEventSystemClientRef sys = event_system(k->map_tries <= FAST_MAP_TRIES || k->map_tries % 10 == 0);
    CFArrayRef svcs = sys ? IOHIDEventSystemClientCopyServices(sys) : NULL;
    long vid = prop(k->dev, CFSTR(kIOHIDVendorIDKey)), pid = prop(k->dev, CFSTR(kIOHIDProductIDKey));
    int done = 0;
    for (CFIndex i = 0; svcs && i < CFArrayGetCount(svcs); i++) {
        IOHIDServiceClientRef s = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, i);
        CFTypeRef v = IOHIDServiceClientCopyProperty(s, CFSTR(kIOHIDVendorIDKey)), p = IOHIDServiceClientCopyProperty(s, CFSTR(kIOHIDProductIDKey));
        long sv = 0, sp = 0;
        if (v) { CFNumberGetValue(v, kCFNumberLongType, &sv); CFRelease(v); }
        if (p) { CFNumberGetValue(p, kCFNumberLongType, &sp); CFRelease(p); }
        if (sv != vid || sp != pid || !IOHIDServiceClientConformsTo(s, kHIDPage_GenericDesktop, kHIDUsage_GD_Keyboard)) continue;
        CFTypeRef old = IOHIDServiceClientCopyProperty(s, CFSTR("UserKeyMapping"));
        CFMutableArrayRef m = old && CFGetTypeID(old) == CFArrayGetTypeID()
            ? CFArrayCreateMutableCopy(NULL, 0, old) : CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
        for (size_t j = 0; j < sizeof key_map / sizeof *key_map; j++) {
            CFDictionaryRef add = pair(CFSTR("HIDKeyboardModifierMappingSrc"), key_map[j].from, CFSTR("HIDKeyboardModifierMappingDst"), key_map[j].to);
            if (!CFArrayContainsValue(m, CFRangeMake(0, CFArrayGetCount(m)), add)) CFArrayAppendValue(m, add);
            CFRelease(add);
        }
        done |= IOHIDServiceClientSetProperty(s, CFSTR("UserKeyMapping"), m);
        CFRelease(m);
        if (old) CFRelease(old);
    }
    if (svcs) CFRelease(svcs);
    return done;
}

static void set_power(CFRunLoopTimerRef timer, void *ctx) {
    struct kbd *k = ctx;
    if (!k->mapped && k->map_tries < MAX_MAP_TRIES) {
        k->map_tries++;
        k->mapped = map_keys(k);
        if (!k->mapped && k->map_tries < MAX_MAP_TRIES) {   // the event service comes later than the device
            CFRunLoopTimerSetNextFireDate(timer, CFAbsoluteTimeGetCurrent() + (k->map_tries < FAST_MAP_TRIES ? 0.2 : 0.5));
            return;
        }
        say("keyboard power usage hidden from macOS", k->mapped);
        set_repeat();
    }
    if (k->on < 0 && !covered && k->tries >= MAX_TRIES) {
        // It only reports changes, so it stays silent if it was on before this program started
        k->on = 1;
        say("keyboard does not report, taken as on", 1);
        set_backlight(k);
    }
    if (k->on == !covered || k->tries >= MAX_TRIES) {
        CFRunLoopTimerSetNextFireDate(timer, CFAbsoluteTimeGetCurrent() + 1e9);
        return;
    }
    k->tries++;
    IOHIDValueRef v = IOHIDValueCreateWithIntegerValue(NULL, k->feature, 0, !covered);
    IOReturn r = IOHIDDeviceSetValue(k->dev, k->feature, v);
    CFRelease(v);
    say(covered ? "keyboard switched off, result" : "keyboard power set, result", r);
}

static void on_value(void *ctx, IOReturn res, void *sender, IOHIDValueRef v) {
    (void)res; (void)sender;
    struct kbd *k = ctx;
    IOHIDElementRef e = IOHIDValueGetElement(v);
    if (IOHIDElementGetUsagePage(e) != kHIDPage_KeyboardOrKeypad || IOHIDElementGetUsage(e) != USAGE_KBD_POWER)
        return;     // never look at the other keys
    int on = IOHIDValueGetIntegerValue(v) != 0, was = k->on;
    k->on = on;
    if (on != was) {
        say("keyboard reports power", on);
        set_backlight(k);
    }
    if (on == covered) {
        k->tries = 0;
        CFRunLoopTimerSetNextFireDate(k->timer, CFAbsoluteTimeGetCurrent() + 0.2);
    }
}

static void removed(void *ctx, IOReturn res, void *sender) {
    (void)res; (void)sender;
    struct kbd *k = ctx;
    say("keyboard removed", 0);
    for (struct kbd **p = &kbds; *p; p = &(*p)->next) if (*p == k) { *p = k->next; break; }
    CFRunLoopTimerInvalidate(k->timer);
    CFRelease(k->timer);
    for (int i = 0; i < 5; i++) if (k->bl[i]) CFRelease(k->bl[i]);
    if (k->state) CFRelease(k->state);
    CFRelease(k->feature);
    CFRelease(k->dev);
    k->gone = 1;
    if (k->light) IOHIDUserDeviceCancel(k->light);      // frees k
    else free(k);
}

static void deliver(CFMutableArrayRef list, IOHIDElementRef e) {
    int cookie = (int)IOHIDElementGetCookie(e);
    CFNumberRef c = CFNumberCreate(NULL, kCFNumberIntType, &cookie);
    const void *ck[] = { CFSTR(kIOHIDElementCookieKey) }, *cv[] = { c };
    CFDictionaryRef m = CFDictionaryCreate(NULL, ck, cv, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFArrayAppendValue(list, m);
    CFRelease(m); CFRelease(c);
}

static void set_tp_host_state(struct aid_tp *t) {
    uint8_t flags = (uint8_t)((asleep ? 0x02 : 0x00) | (covered ? 0x01 : 0x00));
    uint8_t rep[9] = { REPORT_HOST_STATE, ORIENT_LANDSCAPE, flags, ORIENT_LANDSCAPE, 0, 0, 0, 0, 0 };
    IOReturn r = IOHIDDeviceSetReport(t->dev, kIOHIDReportTypeFeature, REPORT_HOST_STATE, rep, sizeof rep);
    say("aid trackpad 0x9D host state set, result", r);
}

static void tp_removed(void *ctx, IOReturn res, void *sender) {
    (void)res; (void)sender;
    struct aid_tp *t = ctx;
    say("aid trackpad removed", 0);
    for (struct aid_tp **p = &aid_tps; *p; p = &(*p)->next) if (*p == t) { *p = t->next; break; }
    CFRelease(t->dev);
    free(t);
}

static int str_eq(IOHIDDeviceRef dev, CFStringRef key, CFStringRef expected) {
    CFTypeRef v = IOHIDDeviceGetProperty(dev, key);
    return v && CFGetTypeID(v) == CFStringGetTypeID() && CFStringCompare(v, expected, 0) == kCFCompareEqualTo;
}

static void match_aid_tp(IOHIDDeviceRef dev) {
    if (!str_eq(dev, CFSTR(kIOHIDTransportKey), CFSTR("AID"))) return;
    if (prop(dev, CFSTR(kIOHIDVendorIDKey)) != VENDOR_APPLE) return;
    IOReturn r = IOHIDDeviceOpen(dev, kIOHIDOptionsTypeNone);
    say("aid trackpad found, open", r);
    if (r != kIOReturnSuccess) return;
    struct aid_tp *t = calloc(1, sizeof *t);
    if (!t) { IOHIDDeviceClose(dev, kIOHIDOptionsTypeNone); return; }
    t->dev = (IOHIDDeviceRef)CFRetain(dev);
    t->next = aid_tps;
    aid_tps = t;
    IOHIDDeviceRegisterRemovalCallback(dev, tp_removed, t);
    IOHIDDeviceScheduleWithRunLoop(dev, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    set_tp_host_state(t);
}

static void matched(void *ctx, IOReturn res, void *sender, IOHIDDeviceRef dev) {
    (void)ctx; (void)res; (void)sender;
    if (prop(dev, CFSTR(kIOHIDPrimaryUsagePageKey)) == kHIDPage_GenericDesktop &&
        prop(dev, CFSTR(kIOHIDPrimaryUsageKey)) == kHIDUsage_GD_Mouse) {
        match_aid_tp(dev);
        return;
    }
    if (prop(dev, CFSTR(kIOHIDVendorIDKey)) == VENDOR_APPLE) return;    // macOS knows these
    int page = kHIDPage_KeyboardOrKeypad, usage = USAGE_KBD_POWER;
    const void *keys[] = { CFSTR(kIOHIDElementUsagePageKey), CFSTR(kIOHIDElementUsageKey) };
    const void *vals[] = { CFNumberCreate(NULL, kCFNumberIntType, &page), CFNumberCreate(NULL, kCFNumberIntType, &usage) };
    CFDictionaryRef m = CFDictionaryCreate(NULL, keys, vals, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFArrayRef els = IOHIDDeviceCopyMatchingElements(dev, m, kIOHIDOptionsTypeNone);
    CFRelease(m); CFRelease(vals[0]); CFRelease(vals[1]);
    IOHIDElementRef feature = NULL, state = NULL;
    for (CFIndex i = 0; els && i < CFArrayGetCount(els); i++) {
        IOHIDElementRef e = (IOHIDElementRef)CFArrayGetValueAtIndex(els, i);
        if (IOHIDElementGetType(e) == kIOHIDElementTypeFeature) feature = e;
        else if (IOHIDElementGetType(e) != kIOHIDElementTypeOutput) state = e;
    }
    if (feature) {
        IOReturn r = IOHIDDeviceOpen(dev, kIOHIDOptionsTypeNone);
        say("keyboard with power feature found, open", r);
        struct kbd *k = r == kIOReturnSuccess ? calloc(1, sizeof *k) : NULL;
        if (k) {
            k->on = -1;
            k->next = kbds;
            kbds = k;
            k->dev = (IOHIDDeviceRef)CFRetain(dev);
            k->feature = (IOHIDElementRef)CFRetain(feature);
            k->state = state ? (IOHIDElementRef)CFRetain(state) : NULL;
            CFRunLoopTimerContext tc = { .info = k };
            k->timer = CFRunLoopTimerCreate(NULL, CFAbsoluteTimeGetCurrent() + 0.2, 4, 0, 0, set_power, &tc);
            // only the power state is delivered to this process
            CFMutableArrayRef want = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
            if (state) deliver(want, state);
            CFArrayRef all = IOHIDDeviceCopyMatchingElements(dev, NULL, kIOHIDOptionsTypeNone);
            for (CFIndex i = 0; all && i < CFArrayGetCount(all); i++) {
                IOHIDElementRef e = (IOHIDElementRef)CFArrayGetValueAtIndex(all, i);
                uint32_t p = IOHIDElementGetUsagePage(e), u = IOHIDElementGetUsage(e);
                IOHIDElementType t = IOHIDElementGetType(e);
                if (t == kIOHIDElementTypeFeature && p == PAGE_BACKLIGHT && u > 0 && u < 5 && !k->bl[u]) k->bl[u] = (IOHIDElementRef)CFRetain(e);
            }
            if (all) CFRelease(all);
            IOHIDDeviceSetInputValueMatchingMultiple(dev, want);
            CFRelease(want);
            IOHIDDeviceRegisterInputValueCallback(dev, on_value, k);
            IOHIDDeviceRegisterRemovalCallback(dev, removed, k);
            IOHIDDeviceScheduleWithRunLoop(dev, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
            CFRunLoopAddTimer(CFRunLoopGetMain(), k->timer, kCFRunLoopDefaultMode);
            create_light(k);
        }
    }
    if (els) CFRelease(els);
}

static void on_system_power(void *ctx, io_service_t service, natural_t msg, void *arg) {
    (void)ctx; (void)service;
    if (msg == kIOMessageCanSystemSleep) IOAllowPowerChange(pm_root, (long)arg);
    if (msg != kIOMessageSystemWillSleep && msg != kIOMessageSystemHasPoweredOn) return;
    asleep = msg == kIOMessageSystemWillSleep;
    for (struct kbd *k = kbds; k; k = k->next) set_backlight(k);
    for (struct aid_tp *t = aid_tps; t; t = t->next) set_tp_host_state(t);
    if (asleep) IOAllowPowerChange(pm_root, (long)arg);
}

static void cover_changed(int token) {
    uint64_t state = 0;
    if (notify_get_state(token, &state) != NOTIFY_STATUS_OK || covered == (state != 0)) return;
    covered = state != 0;
    for (struct kbd *k = kbds; k; k = k->next) {
        k->tries = 0;
        if (k->mapped || k->map_tries >= MAX_MAP_TRIES) CFRunLoopTimerSetNextFireDate(k->timer, CFAbsoluteTimeGetCurrent());
    }
    for (struct aid_tp *t = aid_tps; t; t = t->next) set_tp_host_state(t);
}

static CFDictionaryRef dev_match(int page, int usage, CFStringRef transport) {
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    num(d, CFSTR(kIOHIDDeviceUsagePageKey), page);
    num(d, CFSTR(kIOHIDDeviceUsageKey), usage);
    if (transport) CFDictionarySetValue(d, CFSTR(kIOHIDTransportKey), transport);
    return d;
}

int main(void) {
    IOHIDManagerRef mgr = IOHIDManagerCreate(NULL, kIOHIDOptionsTypeNone);
    if (!mgr) return 1;
    CFDictionaryRef m_kbd = dev_match(kHIDPage_GenericDesktop, kHIDUsage_GD_Keyboard, NULL);
    CFDictionaryRef m_tp  = dev_match(kHIDPage_GenericDesktop, kHIDUsage_GD_Mouse, CFSTR("AID"));
    const void *matches[] = { m_kbd, m_tp };
    CFArrayRef arr = CFArrayCreate(NULL, matches, 2, &kCFTypeArrayCallBacks);
    IOHIDManagerSetDeviceMatchingMultiple(mgr, arr);
    CFRelease(arr); CFRelease(m_kbd); CFRelease(m_tp);
    IOHIDManagerRegisterDeviceMatchingCallback(mgr, matched, NULL);
    IOHIDManagerScheduleWithRunLoop(mgr, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    IONotificationPortRef port = NULL;
    io_object_t notifier = 0;
    pm_root = IORegisterForSystemPower(NULL, &port, on_system_power, &notifier);
    if (pm_root) CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(port), kCFRunLoopDefaultMode);
    set_repeat();
    int token;
    if (notify_register_dispatch(COVER_NOTIFICATION, &token, dispatch_get_main_queue(), ^(int t) { cover_changed(t); }) == NOTIFY_STATUS_OK)
        cover_changed(token);
    say("waiting for keyboards", 0);
    CFRunLoopRun();
    return 0;
}
