/*
 * touch_rotate_filter.m — Native hidd HIDServiceFilter plugin for portrait iPad touchscreens
 *
 * Installed at /System/Library/HIDPlugins/ServiceFilters/TouchRotateServiceFilter.plugin.
 * Runs in-process inside hidd before events are dispatched to any client (WindowServer /
 * SkyLight, Assistive Control.app / System AX Keyboard, or any IOHIDEventSystemClient).
 *
 * Matches ONLY the built-in portrait integrated touchscreen (DisplayIntegrated == YES,
 * UsagePage=0x0D/Usage=0x04, excluding virtual Apple Pencil) and rotates finger digitizer
 * coordinates by 270 deg (x' = y, y' = 1.0 - x) into the display's native landscape rot=0
 * coordinate space. Stylus sub-events (transducer type 0) are left untouched so
 * pencil_hid_bridge continues receiving raw stylus reports without double-rotation.
 */

#import <Foundation/Foundation.h>
#import <mach/message.h>
#import <notify.h>
#import <objc/message.h>
#import <os/log.h>
#import <unistd.h>

#define kTRNotifyDisplayCrop "com.macosonipad.display_crop"

/* IOHIDEvent constants (stable Darwin IOHIDFamily ABI) */
enum {
    kTRHIDEventTypeDigitizer             = 11,
    kTRHIDEventFieldDigitizerX           = (11 << 16) | 0,
    kTRHIDEventFieldDigitizerY           = (11 << 16) | 1,
    kTRHIDEventFieldDigitizerType        = (11 << 16) | 4,
    kTRHIDDigitizerTransducerTypeStylus  = 0,
    kTRHIDDigitizerTransducerTypeFinger  = 2,
    kTRHIDDigitizerTransducerTypeHand    = 3,
};

/* Minimal forward declarations matching Apple's HID.framework HIDEvent / HIDEventService / HIDServiceFilter */
@protocol HIDServiceFilter <NSObject>
+ (BOOL)matchService:(id)service options:(NSDictionary *)options score:(NSInteger *)score;
- (nullable instancetype)initWithService:(id)service;
- (nullable id)propertyForKey:(NSString *)key client:(nullable id)client;
- (BOOL)setProperty:(nullable id)value forKey:(NSString *)key client:(nullable id)client;
- (nullable id)filterEvent:(id)event;
- (nullable id)filterEventMatching:(nullable NSDictionary *)matching event:(id)event forClient:(nullable id)client;
- (void)setCancelHandler:(void (^)(void))handler;
- (void)setDispatchQueue:(dispatch_queue_t)queue;
- (void)activate;
- (void)cancel;
@optional
- (nullable id)filterEvent:(id)event forClient:(nullable id)client;
- (void)setEventDispatcher:(id)dispatcher;
- (void)clientNotification:(id)client added:(BOOL)added;
@end

@interface NSObject (TRHIDMethods)
- (nullable id)propertyForKey:(NSString *)key;
- (BOOL)conformsToUsagePage:(NSInteger)usagePage usage:(NSInteger)usage;
- (uint32_t)type;
- (nullable NSArray *)children;
- (NSInteger)integerValueForField:(uint32_t)field;
- (double)doubleValueForField:(uint32_t)field;
- (void)setDoubleValue:(double)value forField:(uint32_t)field;
- (void)getAuditToken:(audit_token_t *)token;
@end

static os_log_t tr_log(void) {
    static os_log_t log = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create("com.apple.hid.TouchRotateServiceFilter", "filter");
    });
    return log;
}

static uint32_t tr_event_type(id ev) {
    return ((uint32_t (*)(id, SEL))objc_msgSend)(ev, sel_registerName("type"));
}

static void tr_rotate_event_xy(id ev) {
    double x = [ev doubleValueForField:kTRHIDEventFieldDigitizerX];
    double y = [ev doubleValueForField:kTRHIDEventFieldDigitizerY];
    [ev setDoubleValue:y forField:kTRHIDEventFieldDigitizerX];
    [ev setDoubleValue:(1.0 - x) forField:kTRHIDEventFieldDigitizerY];
}

static double tr_clamp01(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

/* SkyLight's _WSDisplayRenderSpaceReferenceToScreenTransform rotation group R_sky(idx * 90):
 *   idx=0 (0 deg):   (u, v)
 *   idx=1 (90 deg):  (1 - v, u)
 *   idx=2 (180 deg): (1 - u, 1 - v)
 *   idx=3 (270 deg): (v, 1 - u) */
static void tr_rot_sky(double x, double y, int idx, double *ox, double *oy) {
    switch (idx & 3) {
        case 1:  *ox = 1.0 - y; *oy = x;       break;
        case 2:  *ox = 1.0 - x; *oy = 1.0 - y; break;
        case 3:  *ox = y;       *oy = 1.0 - x; break;
        default: *ox = x;       *oy = y;       break;
    }
}

typedef struct {
    BOOL mirrored;
    int phys_idx;
    int hw_idx;
    double phys_sx, phys_sy;
    double sky_sx, sky_sy;
} tr_mirror_state_t;

static BOOL tr_read_mirror_state(int token, tr_mirror_state_t *out) {
    if (token < 0) return NO;
    uint64_t packed = 0;
    if (notify_get_state(token, &packed) != NOTIFY_STATUS_OK ||
        ((packed >> 61) & 1ULL) == 0 || ((packed >> 60) & 1ULL) == 0) {
        return NO;
    }
    double psx = (double)((packed >> 0)  & 0x3fffULL) / 2048.0;
    double psy = (double)((packed >> 14) & 0x3fffULL) / 2048.0;
    double ssx = (double)((packed >> 28) & 0x3fffULL) / 2048.0;
    double ssy = (double)((packed >> 42) & 0x3fffULL) / 2048.0;
    if (psx < 0.25 || psx > 7.99) psx = 1.0;
    if (psy < 0.25 || psy > 7.99) psy = 1.0;
    if (ssx < 0.25 || ssx > 7.99) ssx = 1.0;
    if (ssy < 0.25 || ssy > 7.99) ssy = 1.0;
    out->mirrored = YES;
    out->phys_idx = (int)((packed >> 56) & 3ULL);
    out->hw_idx   = (int)((packed >> 58) & 3ULL);
    out->phys_sx  = psx;
    out->phys_sy  = psy;
    out->sky_sx   = ssx;
    out->sky_sy   = ssy;
    return YES;
}

/* Transform raw portrait sensor (x, y) into pre-inverted SkyLight input (ux, uy) so
 * SkyLight's R_sky(hw) + (sky_sx, sky_sy) lands at the exact physical 16:9 desktop (dx, dy). */
static void tr_rotate_mirrored_xy(id ev, const tr_mirror_state_t *st) {
    double raw_x = [ev doubleValueForField:kTRHIDEventFieldDigitizerX];
    double raw_y = [ev doubleValueForField:kTRHIDEventFieldDigitizerY];
    double lx = raw_y;
    double ly = 1.0 - raw_x;
    double px = lx, py = ly;
    tr_rot_sky(lx, ly, st->phys_idx, &px, &py);
    double dx = tr_clamp01((px - 0.5) * st->phys_sx + 0.5);
    double dy = tr_clamp01((py - 0.5) * st->phys_sy + 0.5);
    double vx = tr_clamp01((dx - 0.5) / st->sky_sx + 0.5);
    double vy = tr_clamp01((dy - 0.5) / st->sky_sy + 0.5);
    double ux = vx, uy = vy;
    tr_rot_sky(vx, vy, (4 - st->hw_idx) & 3, &ux, &uy);
    [ev setDoubleValue:ux forField:kTRHIDEventFieldDigitizerX];
    [ev setDoubleValue:uy forField:kTRHIDEventFieldDigitizerY];
}

/* Convert pre-inverted (ux, uy) back to direct 16:9 desktop (dx, dy) for external
 * IOHIDEventSystemClient apps (e.g. Assistive Control.app / System AX Keyboard). */
static void tr_uninvert_for_client_xy(id ev, const tr_mirror_state_t *st) {
    double ux = [ev doubleValueForField:kTRHIDEventFieldDigitizerX];
    double uy = [ev doubleValueForField:kTRHIDEventFieldDigitizerY];
    double vx = ux, vy = uy;
    tr_rot_sky(ux, uy, st->hw_idx, &vx, &vy);
    double dx = tr_clamp01((vx - 0.5) * st->sky_sx + 0.5);
    double dy = tr_clamp01((vy - 0.5) * st->sky_sy + 0.5);
    [ev setDoubleValue:dx forField:kTRHIDEventFieldDigitizerX];
    [ev setDoubleValue:dy forField:kTRHIDEventFieldDigitizerY];
}

@interface TouchRotateServiceFilter : NSObject <HIDServiceFilter>
@property (nonatomic, weak) id service;
@property (nonatomic, copy, nullable) void (^cancelHandler)(void);
@property (nonatomic, assign) BOOL activated;
@property (nonatomic, assign) int cropToken;
@property (nonatomic, assign) pid_t selfPid;
@end

@implementation TouchRotateServiceFilter

+ (BOOL)matchService:(id)service options:(NSDictionary *)options score:(NSInteger *)score {
    (void)options;
    if (!service) return NO;

    id dispInt = [service propertyForKey:@"DisplayIntegrated"];
    if (![dispInt respondsToSelector:@selector(boolValue)] || ![dispInt boolValue]) {
        return NO;
    }

    /* Exclude our own Virtual Apple Pencil IOHIDUserDevice if it ever reports DisplayIntegrated */
    id prod = [service propertyForKey:@"Product"];
    if ([prod isKindOfClass:[NSString class]] &&
        [(NSString *)prod rangeOfString:@"Pencil" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        return NO;
    }

    /* Verify touchscreen usage (Digitizer page 0x0D, Touch Screen usage 0x04) */
    BOOL isTouchScreen = NO;
    if ([service respondsToSelector:@selector(conformsToUsagePage:usage:)]) {
        isTouchScreen = [service conformsToUsagePage:13 usage:4];
    } else {
        id pup = [service propertyForKey:@"PrimaryUsagePage"];
        id pu  = [service propertyForKey:@"PrimaryUsage"];
        isTouchScreen = ([pup respondsToSelector:@selector(integerValue)] && [pup integerValue] == 13 &&
                         [pu  respondsToSelector:@selector(integerValue)] && [pu  integerValue] == 4);
    }
    if (!isTouchScreen) return NO;

    /* Check sensor dimensions when exposed: only rotate portrait panels (width < height).
     * If dimensions are not exposed on the HIDEventService, require Built-In == YES. */
    double w = 0.0, h = 0.0;
    id sw = [service propertyForKey:@"Sensor Surface Width"];
    id sh = [service propertyForKey:@"Sensor Surface Height"];
    if ([sw respondsToSelector:@selector(doubleValue)] && [sh respondsToSelector:@selector(doubleValue)]) {
        w = [sw doubleValue];
        h = [sh doubleValue];
    } else {
        id dims = [service propertyForKey:@"SurfaceDimensions"];
        if ([dims isKindOfClass:[NSDictionary class]]) {
            id dw = dims[@"Width"];
            id dh = dims[@"Height"];
            if ([dw respondsToSelector:@selector(doubleValue)] && [dh respondsToSelector:@selector(doubleValue)]) {
                w = [dw doubleValue];
                h = [dh doubleValue];
            }
        }
    }
    if (w > 0.0 && h > 0.0) {
        if (w >= h) {
            return NO; /* Already landscape sensor; do not rotate */
        }
    } else {
        id builtIn = [service propertyForKey:@"Built-In"];
        if (![builtIn respondsToSelector:@selector(boolValue)] || ![builtIn boolValue]) {
            return NO;
        }
    }

    if (score) *score = 500;
    os_log(tr_log(), "Matched portrait DisplayIntegrated touchscreen: %{public}@ (w=%.0f h=%.0f)", service, w, h);
    return YES;
}

- (nullable instancetype)initWithService:(id)service {
    self = [super init];
    if (self) {
        _service = service;
        _cropToken = -1;
        _selfPid = getpid();
        int tok = -1;
        if (notify_register_check(kTRNotifyDisplayCrop, &tok) == NOTIFY_STATUS_OK) {
            _cropToken = tok;
        }
        os_log(tr_log(), "Attached TouchRotateServiceFilter to service: %{public}@", service);
    }
    return self;
}

- (void)dealloc {
    if (_cropToken >= 0) {
        notify_cancel(_cropToken);
        _cropToken = -1;
    }
}

- (nullable id)propertyForKey:(NSString *)key client:(nullable id)client {
    (void)client;
    if ([key isEqualToString:@"ServiceFilterDebug"]) {
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        d[@"FilterName"] = @"TouchRotateServiceFilter";
        d[@"activated"] = @(_activated);
        d[@"cancelHandler"] = @(_cancelHandler != nil);
        return d;
    }
    return nil;
}

- (BOOL)setProperty:(nullable id)value forKey:(NSString *)key client:(nullable id)client {
    (void)value; (void)key; (void)client;
    return NO;
}

- (nullable id)filterEvent:(id)event {
    if (!event) return nil;
    if (tr_event_type(event) != kTRHIDEventTypeDigitizer) return event;

    tr_mirror_state_t mst;
    BOOL mirrored = tr_read_mirror_state(_cropToken, &mst);

    NSArray *children = [event children];
    BOOL sawStylus = NO;
    BOOL sawFinger = NO;

    for (id child in children) {
        if (tr_event_type(child) != kTRHIDEventTypeDigitizer) continue;
        NSInteger ttype = [child integerValueForField:kTRHIDEventFieldDigitizerType];
        if (ttype == kTRHIDDigitizerTransducerTypeStylus) {
            /* Leave Apple Pencil events untouched so pencil_hid_bridge doesn't double-rotate */
            sawStylus = YES;
            continue;
        }
        if (mirrored) tr_rotate_mirrored_xy(child, &mst);
        else          tr_rotate_event_xy(child);
        sawFinger = YES;
    }

    NSInteger parentType = [event integerValueForField:kTRHIDEventFieldDigitizerType];
    if (parentType != kTRHIDDigitizerTransducerTypeStylus && (!sawStylus || sawFinger)) {
        if (mirrored) tr_rotate_mirrored_xy(event, &mst);
        else          tr_rotate_event_xy(event);
    }

    return event;
}

- (nullable id)filterEvent:(id)event forClient:(nullable id)client {
    if (!event || !client || _cropToken < 0) return event;
    if (tr_event_type(event) != kTRHIDEventTypeDigitizer) return event;

    /* Fast path (native non-mirrored display): 1 shared-memory load, zero copies. */
    tr_mirror_state_t mst;
    if (!tr_read_mirror_state(_cropToken, &mst)) {
        return event;
    }

    /* WindowServer/SkyLight already receives pre-inverted (ux, uy) from filterEvent:,
     * which SkyLight maps onto the exact physical 16:9 desktop (dx, dy).
     * External IOHIDEventSystemClient processes (e.g. Assistive Control.app) bypass
     * SkyLight's transform, so un-invert back to direct (dx, dy) for them only. */
    if ([client respondsToSelector:@selector(getAuditToken:)]) {
        audit_token_t tok;
        memset(&tok, 0, sizeof(tok));
        [client getAuditToken:&tok];
        pid_t cpid = (pid_t)tok.val[5];
        if (cpid == 0 || cpid == _selfPid) {
            return event;
        }
    }

    id evCopy = [event copy];
    if (!evCopy) return event;

    NSArray *children = [evCopy children];
    BOOL sawStylus = NO, sawFinger = NO;
    for (id child in children) {
        if (tr_event_type(child) != kTRHIDEventTypeDigitizer) continue;
        if ([child integerValueForField:kTRHIDEventFieldDigitizerType] == kTRHIDDigitizerTransducerTypeStylus) {
            sawStylus = YES;
            continue;
        }
        tr_uninvert_for_client_xy(child, &mst);
        sawFinger = YES;
    }
    NSInteger parentType = [evCopy integerValueForField:kTRHIDEventFieldDigitizerType];
    if (parentType != kTRHIDDigitizerTransducerTypeStylus && (!sawStylus || sawFinger)) {
        tr_uninvert_for_client_xy(evCopy, &mst);
    }
    /* IOKit's __EnqueueEventFunction calls CFRelease() on the returned event whenever
     * it differs from the original event pointer. Balance ARC's autoreleased return
     * with +1 retain so IOKit's CFRelease and the autorelease pool pop don't double-free. */
    CFRetain((__bridge CFTypeRef)evCopy);
    return evCopy;
}

- (nullable id)filterEventMatching:(nullable NSDictionary *)matching event:(id)event forClient:(nullable id)client {
    (void)matching;
    return [self filterEvent:event forClient:client];
}

- (void)setCancelHandler:(void (^)(void))handler {
    _cancelHandler = [handler copy];
}

- (void)setDispatchQueue:(dispatch_queue_t)queue {
    (void)queue;
}

- (void)setEventDispatcher:(id)dispatcher {
    (void)dispatcher;
}

- (void)clientNotification:(id)client added:(BOOL)added {
    (void)client; (void)added;
}

- (void)activate {
    _activated = YES;
    os_log(tr_log(), "TouchRotateServiceFilter activated");
}

- (void)cancel {
    _activated = NO;
    void (^handler)(void) = _cancelHandler;
    _cancelHandler = nil;
    if (handler) handler();
}

@end
