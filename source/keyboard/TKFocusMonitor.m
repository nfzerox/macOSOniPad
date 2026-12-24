#import "TKFocusMonitor.h"
#import "TKInjector.h"
#import <IOKit/IOKitLib.h>
#import <IOKit/hid/IOHIDManager.h>
#import <IOKit/hid/IOHIDKeys.h>
#import <dlfcn.h>
#import <stdio.h>

// Dynamic Accessibility bindings (clean under Mac Catalyst SDK)
typedef const void *TKAXElementRef;
typedef int32_t TKAXError;
enum { kTKAXSuccess = 0 };

typedef Boolean (*fn_AXIsProcessTrustedWithOptions)(CFDictionaryRef);
typedef Boolean (*fn_AXIsProcessTrusted)(void);
typedef TKAXElementRef (*fn_AXUIElementCreateSystemWide)(void);
typedef TKAXError (*fn_AXUIElementCopyAttributeValue)(TKAXElementRef, CFStringRef, CFTypeRef *);
typedef TKAXError (*fn_AXUIElementIsAttributeSettable)(TKAXElementRef, CFStringRef, Boolean *);
typedef TKAXError (*fn_AXUIElementCopyElementAtPosition)(TKAXElementRef, float, float, TKAXElementRef *);
typedef Boolean (*fn_AXValueGetValue)(CFTypeRef, int32_t, void *);

static fn_AXIsProcessTrustedWithOptions pAXIsProcessTrustedWithOptions;
static fn_AXIsProcessTrusted pAXIsProcessTrusted;
static fn_AXUIElementCreateSystemWide pAXCreateSystemWide;
static fn_AXUIElementCopyAttributeValue pAXCopyAttr;
static fn_AXUIElementIsAttributeSettable pAXIsSettable;
static fn_AXUIElementCopyElementAtPosition pAXCopyAtPos;
static fn_AXValueGetValue pAXValueGetValue;

static void init_ax_symbols(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY);
        if (!h) return;
        pAXIsProcessTrustedWithOptions = dlsym(h, "AXIsProcessTrustedWithOptions");
        pAXIsProcessTrusted            = dlsym(h, "AXIsProcessTrusted");
        pAXCreateSystemWide            = dlsym(h, "AXUIElementCreateSystemWide");
        pAXCopyAttr                    = dlsym(h, "AXUIElementCopyAttributeValue");
        pAXIsSettable                  = dlsym(h, "AXUIElementIsAttributeSettable");
        pAXCopyAtPos                   = dlsym(h, "AXUIElementCopyElementAtPosition");
        pAXValueGetValue               = dlsym(h, "AXValueGetValue");
    });
}

@implementation TKFocusedFieldInfo
@end

@interface TKFocusMonitor () {
    CFMachPortRef _eventTap;
    CFRunLoopSourceRef _runLoopSource;
    IOHIDManagerRef _kbdHidManager;
    IOHIDManagerRef _touchHidManager;
    NSMutableSet<NSValue *> *_physicalKeyboards;
    NSTimer *_kbdReconcileTimer;
    BOOL _hardwareKeyboardConnected;
    NSTimeInterval _lastTouchEventTime;
    uint64_t _evalGeneration;
    uint64_t _retryGeneration;
}
- (void)handleHardwareKeyboardDevice:(IOHIDDeviceRef)device matched:(BOOL)matched;
- (void)reconcileHardwareKeyboards;
- (void)noteDirectTouchInput;
@end

// ---------------------------------------------------------------------------
// IOHIDManager helpers for physical hardware keyboards & direct touchscreens
// ---------------------------------------------------------------------------

static NSString *hidDeviceStringProp(IOHIDDeviceRef dev, CFStringRef key) {
    CFTypeRef v = IOHIDDeviceGetProperty(dev, key);
    if (v && CFGetTypeID(v) == CFStringGetTypeID()) {
        return (__bridge NSString *)v;
    }
    return @"";
}

static BOOL hidTransportOrProductExcluded(NSString *transport, NSString *product) {
    NSString *tr = transport.lowercaseString ?: @"";
    NSString *pr = product.lowercaseString ?: @"";
    if ([tr isEqualToString:@"virtual"] ||
        [tr isEqualToString:@"spu"] ||
        [tr isEqualToString:@"aop"] ||
        [tr isEqualToString:@"fifo"]) {
        return YES;
    }
    if ([pr containsString:@"virtual"] ||
        [pr containsString:@"headset"] ||
        [pr containsString:@"avrcp"] ||
        [pr containsString:@"button"] ||
        [pr isEqualToString:@"ttw"]) {
        return YES;
    }
    return NO;
}

static BOOL ioregHasConnectedPhysicalKeyboard(void) {
    CFMutableDictionaryRef match = IOServiceMatching("IOHIDDevice");
    if (!match) return NO;
    io_iterator_t it = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &it) != KERN_SUCCESS) {
        return NO;
    }
    BOOL found = NO;
    io_object_t svc;
    while ((svc = IOIteratorNext(it)) != IO_OBJECT_NULL) {
        CFTypeRef up = IORegistryEntryCreateCFProperty(svc, CFSTR(kIOHIDPrimaryUsagePageKey), kCFAllocatorDefault, 0);
        CFTypeRef u  = IORegistryEntryCreateCFProperty(svc, CFSTR(kIOHIDPrimaryUsageKey), kCFAllocatorDefault, 0);
        int usagePage = 0, usage = 0;
        if (up && CFGetTypeID(up) == CFNumberGetTypeID()) CFNumberGetValue((CFNumberRef)up, kCFNumberIntType, &usagePage);
        if (u && CFGetTypeID(u) == CFNumberGetTypeID()) CFNumberGetValue((CFNumberRef)u, kCFNumberIntType, &usage);
        if (up) CFRelease(up);
        if (u) CFRelease(u);

        if (usagePage == kHIDPage_GenericDesktop && usage == kHIDUsage_GD_Keyboard) {
            CFTypeRef trRef = IORegistryEntryCreateCFProperty(svc, CFSTR(kIOHIDTransportKey), kCFAllocatorDefault, 0);
            CFTypeRef prRef = IORegistryEntryCreateCFProperty(svc, CFSTR(kIOHIDProductKey), kCFAllocatorDefault, 0);
            NSString *tr = (trRef && CFGetTypeID(trRef) == CFStringGetTypeID()) ? (__bridge NSString *)trRef : @"";
            NSString *pr = (prRef && CFGetTypeID(prRef) == CFStringGetTypeID()) ? (__bridge NSString *)prRef : @"";
            if (!hidTransportOrProductExcluded(tr, pr)) {
                found = YES;
            }
            if (trRef) CFRelease(trRef);
            if (prRef) CFRelease(prRef);
        }
        IOObjectRelease(svc);
        if (found) break;
    }
    IOObjectRelease(it);
    return found;
}

static BOOL hidDeviceLooksLikePhysicalKeyboard(IOHIDDeviceRef dev) {
    if (!dev) return NO;
    NSString *transport = hidDeviceStringProp(dev, CFSTR(kIOHIDTransportKey));
    NSString *product   = hidDeviceStringProp(dev, CFSTR(kIOHIDProductKey));
    // Ignore virtual/synthetic HID devices, sensor/AOP button hubs, and headset remotes.
    if (hidTransportOrProductExcluded(transport, product)) {
        return NO;
    }
    // Verify the device actually exposes standard alphanumeric keys (Keyboard 'a', 0x07:0x04)
    // so auxiliary HID devices claiming GenericDesktop/Keyboard never suppress the virtual keyboard.
    NSDictionary *keyMatch = @{
        @(kIOHIDElementUsagePageKey): @(kHIDPage_KeyboardOrKeypad),
        @(kIOHIDElementUsageKey):     @(kHIDUsage_KeyboardA),
    };
    CFArrayRef els = IOHIDDeviceCopyMatchingElements(dev, (__bridge CFDictionaryRef)keyMatch, kIOHIDOptionsTypeNone);
    BOOL hasAlpha = (els != NULL && CFArrayGetCount(els) > 0);
    if (els) CFRelease(els);
    return hasAlpha;
}

static void hidKbdMatchedCallback(void *ctx, IOReturn res, void *sender, IOHIDDeviceRef dev) {
    (void)res; (void)sender;
    TKFocusMonitor *mon = (__bridge TKFocusMonitor *)ctx;
    [mon handleHardwareKeyboardDevice:dev matched:YES];
}

static void hidKbdRemovedCallback(void *ctx, IOReturn res, void *sender, IOHIDDeviceRef dev) {
    (void)res; (void)sender;
    TKFocusMonitor *mon = (__bridge TKFocusMonitor *)ctx;
    [mon handleHardwareKeyboardDevice:dev matched:NO];
}

static void hidTouchInputCallback(void *ctx, IOReturn res, void *sender, IOHIDValueRef val) {
    (void)res; (void)sender; (void)val;
    TKFocusMonitor *mon = (__bridge TKFocusMonitor *)ctx;
    [mon noteDirectTouchInput];
}

@implementation TKFocusMonitor

- (instancetype)init {
    self = [super init];
    if (self) {
        init_ax_symbols();
        _triggerMode = TKTriggerModeTouchOnly;
        _physicalKeyboards = [NSMutableSet set];
    }
    return self;
}

- (BOOL)accessibilityTrusted {
    return pAXIsProcessTrusted ? (pAXIsProcessTrusted() ? YES : NO) : NO;
}

- (BOOL)hardwareKeyboardConnected {
    return _hardwareKeyboardConnected;
}

- (void)noteDirectTouchInput {
    _lastTouchEventTime = CFAbsoluteTimeGetCurrent();
}

- (void)handleHardwareKeyboardDevice:(IOHIDDeviceRef)device matched:(BOOL)matched {
    if (!device) return;
    NSValue *key = [NSValue valueWithPointer:device];
    if (matched) {
        if (!hidDeviceLooksLikePhysicalKeyboard(device)) return;
        [_physicalKeyboards addObject:key];
    } else {
        [_physicalKeyboards removeObject:key];
    }
    BOOL nowConnected = (_physicalKeyboards.count > 0) || ioregHasConnectedPhysicalKeyboard();
    if (nowConnected != _hardwareKeyboardConnected) {
        _hardwareKeyboardConnected = nowConnected;
        NSString *prod = hidDeviceStringProp(device, CFSTR(kIOHIDProductKey));
        fprintf(stderr, "[TKFocusMonitor] Hardware keyboard %s (%s, total=%lu)\n",
                nowConnected ? "CONNECTED" : "DISCONNECTED",
                prod.length ? prod.UTF8String : "keyboard",
                (unsigned long)_physicalKeyboards.count);
        fflush(stderr);
        id<TKFocusMonitorDelegate> del = self.delegate;
        if (del) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [del focusMonitor:self didChangeHardwareKeyboardConnected:nowConnected];
            });
        }
    }
}

- (void)reconcileHardwareKeyboards {
    if (!_kbdHidManager) return;
    NSMutableSet<NSValue *> *live = [NSMutableSet set];
    CFSetRef devs = IOHIDManagerCopyDevices(_kbdHidManager);
    if (devs) {
        CFIndex n = CFSetGetCount(devs);
        if (n > 0) {
            const void **vals = (const void **)calloc((size_t)n, sizeof(void *));
            if (vals) {
                CFSetGetValues(devs, vals);
                for (CFIndex i = 0; i < n; i++) {
                    IOHIDDeviceRef d = (IOHIDDeviceRef)vals[i];
                    if (hidDeviceLooksLikePhysicalKeyboard(d)) {
                        [live addObject:[NSValue valueWithPointer:d]];
                    }
                }
                free(vals);
            }
        }
        CFRelease(devs);
    }
    [_physicalKeyboards setSet:live];
    BOOL nowConnected = (_physicalKeyboards.count > 0) || ioregHasConnectedPhysicalKeyboard();
    if (nowConnected != _hardwareKeyboardConnected) {
        _hardwareKeyboardConnected = nowConnected;
        fprintf(stderr, "[TKFocusMonitor] Reconciled hardware keyboard %s (total=%lu)\n",
                nowConnected ? "CONNECTED" : "DISCONNECTED",
                (unsigned long)_physicalKeyboards.count);
        fflush(stderr);
        id<TKFocusMonitorDelegate> del = self.delegate;
        if (del) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [del focusMonitor:self didChangeHardwareKeyboardConnected:nowConnected];
            });
        }
    }
}

- (void)startHIDMonitors {
    if (!_kbdHidManager) {
        _kbdHidManager = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        if (_kbdHidManager) {
            NSDictionary *match = @{
                @(kIOHIDDeviceUsagePageKey): @(kHIDPage_GenericDesktop),
                @(kIOHIDDeviceUsageKey):     @(kHIDUsage_GD_Keyboard),
            };
            IOHIDManagerSetDeviceMatching(_kbdHidManager, (__bridge CFDictionaryRef)match);
            IOHIDManagerRegisterDeviceMatchingCallback(_kbdHidManager, hidKbdMatchedCallback, (__bridge void *)self);
            IOHIDManagerRegisterDeviceRemovalCallback(_kbdHidManager, hidKbdRemovedCallback, (__bridge void *)self);
            IOHIDManagerScheduleWithRunLoop(_kbdHidManager, CFRunLoopGetMain(), kCFRunLoopCommonModes);
            IOHIDManagerOpen(_kbdHidManager, kIOHIDOptionsTypeNone);

            // Seed initial state synchronously from already-attached devices.
            CFSetRef devs = IOHIDManagerCopyDevices(_kbdHidManager);
            if (devs) {
                CFIndex n = CFSetGetCount(devs);
                if (n > 0) {
                    const void **vals = (const void **)calloc((size_t)n, sizeof(void *));
                    if (vals) {
                        CFSetGetValues(devs, vals);
                        for (CFIndex i = 0; i < n; i++) {
                            IOHIDDeviceRef d = (IOHIDDeviceRef)vals[i];
                            if (hidDeviceLooksLikePhysicalKeyboard(d)) {
                                [_physicalKeyboards addObject:[NSValue valueWithPointer:d]];
                            }
                        }
                        free(vals);
                    }
                }
                CFRelease(devs);
            }
            _hardwareKeyboardConnected = (_physicalKeyboards.count > 0) || ioregHasConnectedPhysicalKeyboard();
            fprintf(stderr, "[TKFocusMonitor] Initial hardware keyboards=%lu\n",
                    (unsigned long)_physicalKeyboards.count);
            fflush(stderr);

            if (!_kbdReconcileTimer) {
                __weak typeof(self) weakSelf = self;
                _kbdReconcileTimer = [NSTimer scheduledTimerWithTimeInterval:1.5 repeats:YES block:^(NSTimer * _Nonnull t) {
                    (void)t;
                    [weakSelf reconcileHardwareKeyboards];
                }];
            }
        }
    }

    if (!_touchHidManager) {
        _touchHidManager = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        if (_touchHidManager) {
            // Observe direct touchscreen (UsagePage=13, Usage=4) and stylus/pen (Usage=2),
            // intentionally excluding trackpads (Usage=5) so trackpad clicks stay distinct from touch!
            NSArray *matches = @[
                @{ @(kIOHIDDeviceUsagePageKey): @(kHIDPage_Digitizer), @(kIOHIDDeviceUsageKey): @(kHIDUsage_Dig_TouchScreen) },
                @{ @(kIOHIDDeviceUsagePageKey): @(kHIDPage_Digitizer), @(kIOHIDDeviceUsageKey): @(kHIDUsage_Dig_Pen) },
            ];
            IOHIDManagerSetDeviceMatchingMultiple(_touchHidManager, (__bridge CFArrayRef)matches);
            IOHIDManagerRegisterInputValueCallback(_touchHidManager, hidTouchInputCallback, (__bridge void *)self);
            IOHIDManagerScheduleWithRunLoop(_touchHidManager, CFRunLoopGetMain(), kCFRunLoopCommonModes);
            IOHIDManagerOpen(_touchHidManager, kIOHIDOptionsTypeNone);
        }
    }
}

- (void)stopHIDMonitors {
    [_kbdReconcileTimer invalidate];
    _kbdReconcileTimer = nil;
    if (_kbdHidManager) {
        IOHIDManagerUnscheduleFromRunLoop(_kbdHidManager, CFRunLoopGetMain(), kCFRunLoopCommonModes);
        IOHIDManagerClose(_kbdHidManager, kIOHIDOptionsTypeNone);
        CFRelease(_kbdHidManager);
        _kbdHidManager = NULL;
    }
    if (_touchHidManager) {
        IOHIDManagerUnscheduleFromRunLoop(_touchHidManager, CFRunLoopGetMain(), kCFRunLoopCommonModes);
        IOHIDManagerClose(_touchHidManager, kIOHIDOptionsTypeNone);
        CFRelease(_touchHidManager);
        _touchHidManager = NULL;
    }
    [_physicalKeyboards removeAllObjects];
}

// ---------------------------------------------------------------------------
// Accessibility focused text-field queries
// ---------------------------------------------------------------------------

static NSString *copyAXString(TKAXElementRef el, CFStringRef attr) {
    if (!el || !pAXCopyAttr) return nil;
    CFTypeRef val = NULL;
    if (pAXCopyAttr(el, attr, &val) != kTKAXSuccess || !val) return nil;
    NSString *res = nil;
    if (CFGetTypeID(val) == CFStringGetTypeID()) {
        res = [(__bridge NSString *)val copy];
    }
    CFRelease(val);
    return res;
}

static BOOL copyAXBool(TKAXElementRef el, CFStringRef attr, BOOL defaultVal) {
    if (!el || !pAXCopyAttr) return defaultVal;
    CFTypeRef val = NULL;
    if (pAXCopyAttr(el, attr, &val) != kTKAXSuccess || !val) return defaultVal;
    BOOL res = defaultVal;
    if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
        res = CFBooleanGetValue((CFBooleanRef)val) ? YES : NO;
    }
    CFRelease(val);
    return res;
}

static BOOL isAXSettable(TKAXElementRef el, CFStringRef attr) {
    if (!el || !pAXIsSettable) return NO;
    Boolean settable = false;
    if (pAXIsSettable(el, attr, &settable) != kTKAXSuccess) return NO;
    return settable ? YES : NO;
}

static BOOL elementLooksEditable(TKAXElementRef el, BOOL *outSecure, NSString **outRole, NSString **outContext) {
    if (!el) return NO;
    NSString *role    = copyAXString(el, CFSTR("AXRole"));
    NSString *subrole = copyAXString(el, CFSTR("AXSubrole"));
    if (outRole) *outRole = role;

    BOOL enabled = copyAXBool(el, CFSTR("AXEnabled"), YES);
    if (!enabled) return NO;

    BOOL isSecure = [subrole isEqualToString:@"AXSecureTextField"];
    if (outSecure) *outSecure = isSecure;

    BOOL editable = NO;
    if ([role isEqualToString:@"AXTextField"] ||
        [role isEqualToString:@"AXTextArea"]  ||
        [role isEqualToString:@"AXComboBox"]  ||
        [role isEqualToString:@"AXSearchField"]) {
        BOOL valSettable = isAXSettable(el, CFSTR("AXValue"));
        BOOL selSettable = isAXSettable(el, CFSTR("AXSelectedTextRange"));
        BOOL axEditable  = copyAXBool(el, CFSTR("AXEditable"), NO);
        editable = valSettable || selSettable || axEditable ||
                   [role isEqualToString:@"AXTextField"] ||
                   [role isEqualToString:@"AXComboBox"] ||
                   [role isEqualToString:@"AXSearchField"];
    } else if ([subrole isEqualToString:@"AXSearchField"] || isSecure) {
        editable = YES;
    } else if (copyAXBool(el, CFSTR("AXEditable"), NO)) {
        editable = YES;
    } else if (([role isEqualToString:@"AXWebArea"] || [role isEqualToString:@"AXGroup"] || [role isEqualToString:@"AXStaticText"]) &&
               isAXSettable(el, CFSTR("AXValue"))) {
        editable = YES;
    }

    if (editable && !isSecure && outContext) {
        NSString *val = copyAXString(el, CFSTR("AXValue"));
        if (val.length > 0) {
            NSUInteger endIdx = val.length;
            if (pAXValueGetValue) {
                CFTypeRef selVal = NULL;
                if (pAXCopyAttr(el, CFSTR("AXSelectedTextRange"), &selVal) == kTKAXSuccess && selVal) {
                    CFRange selRange = CFRangeMake(0, 0);
                    if (pAXValueGetValue(selVal, 4 /* kAXValueTypeCFRange */, &selRange) &&
                        selRange.location >= 0 && (NSUInteger)selRange.location <= val.length) {
                        endIdx = (NSUInteger)selRange.location;
                    }
                    CFRelease(selVal);
                }
            }
            NSUInteger startIdx = (endIdx > 64) ? (endIdx - 64) : 0;
            *outContext = [val substringWithRange:NSMakeRange(startIdx, endIdx - startIdx)];
        }
    }
    return editable;
}

static BOOL inspectElementAndAncestors(TKAXElementRef el, TKFocusedFieldInfo *info) {
    if (!el) return NO;
    BOOL sec = NO;
    NSString *role = nil;
    NSString *ctx = nil;
    if (elementLooksEditable(el, &sec, &role, &ctx)) {
        info.isEditableTextField = YES;
        info.isSecure = sec;
        info.role = role;
        info.contextText = ctx;
        return YES;
    }
    if (!info.role && role) info.role = role;
    // Walk up to 2 AXParent levels for WebKit / Chromium / Electron inner text spans.
    CFTypeRef cur = CFRetain(el);
    for (int depth = 0; depth < 2; depth++) {
        CFTypeRef parent = NULL;
        if (pAXCopyAttr(cur, CFSTR("AXParent"), &parent) != kTKAXSuccess || !parent) {
            break;
        }
        CFRelease(cur);
        cur = parent;
        if (elementLooksEditable(cur, &sec, &role, &ctx)) {
            info.isEditableTextField = YES;
            info.isSecure = sec;
            info.role = role;
            info.contextText = ctx;
            CFRelease(cur);
            return YES;
        }
    }
    CFRelease(cur);
    return NO;
}

- (TKFocusedFieldInfo *)queryFieldWithOptionalHitPoint:(const CGPoint *)hitPt {
    TKFocusedFieldInfo *info = [TKFocusedFieldInfo new];
    if (!pAXCreateSystemWide || !pAXCopyAttr) return info;

    TKAXElementRef sys = pAXCreateSystemWide();
    if (!sys) return info;

    CFTypeRef focused = NULL;
    if (pAXCopyAttr(sys, CFSTR("AXFocusedUIElement"), &focused) == kTKAXSuccess && focused) {
        inspectElementAndAncestors(focused, info);
        CFRelease(focused);
    }

    // Fallback 1: query AXFocusedApplication -> AXFocusedUIElement (needed in some Catalyst/Electron/WebKit apps).
    if (!info.isEditableTextField) {
        CFTypeRef appEl = NULL;
        if (pAXCopyAttr(sys, CFSTR("AXFocusedApplication"), &appEl) == kTKAXSuccess && appEl) {
            CFTypeRef appFocused = NULL;
            if (pAXCopyAttr(appEl, CFSTR("AXFocusedUIElement"), &appFocused) == kTKAXSuccess && appFocused) {
                inspectElementAndAncestors(appFocused, info);
                CFRelease(appFocused);
            }
            CFRelease(appEl);
        }
    }

    // Fallback 2: inspect the element directly under the clicked/tapped screen point.
    if (!info.isEditableTextField && hitPt && pAXCopyAtPos) {
        TKAXElementRef hitEl = NULL;
        if (pAXCopyAtPos(sys, (float)hitPt->x, (float)hitPt->y, &hitEl) == kTKAXSuccess && hitEl) {
            inspectElementAndAncestors(hitEl, info);
            CFRelease(hitEl);
        }
    }

    CFRelease(sys);
    return info;
}

- (TKFocusedFieldInfo *)queryCurrentFocusedField {
    return [self queryFieldWithOptionalHitPoint:NULL];
}

// ---------------------------------------------------------------------------
// Passive CGEventTap (never blocks input)
// ---------------------------------------------------------------------------

static BOOL eventLooksLikeDirectTouch(CGEventRef event, NSTimeInterval lastTouchTS) {
    int64_t subtype = CGEventGetIntegerValueField(event, kCGMouseEventSubtype);
    if (subtype == 1 || subtype == 2 || subtype == 3) {
        return YES;
    }
    NSTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (now - lastTouchTS < 0.45) {
        return YES;
    }
    return NO;
}

static CGEventRef eventTapCallback(CGEventTapProxy proxy, CGEventType type, CGEventRef event, void *refcon) {
    (void)proxy;
    TKFocusMonitor *mon = (__bridge TKFocusMonitor *)refcon;
    if (type == kCGEventTapDisabledByTimeout || type == kCGEventTapDisabledByUserInput) {
        if (mon->_eventTap) CGEventTapEnable(mon->_eventTap, true);
        return event;
    }
    if ((int)type == 37) {
        mon->_lastTouchEventTime = CFAbsoluteTimeGetCurrent();
        return event;
    }
    if (type == kCGEventKeyDown) {
        int64_t udata = CGEventGetIntegerValueField(event, kCGEventSourceUserData);
        if (udata != kTKInjectedEventMagic) {
            id<TKFocusMonitorDelegate> del = mon.delegate;
            if (del) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [del focusMonitorDidDetectHardwareKeyPress];
                });
            }
        }
        return event;
    }
    if (type == kCGEventLeftMouseUp) {
        CGPoint loc = CGEventGetLocation(event);
        BOOL isTouch = eventLooksLikeDirectTouch(event, mon->_lastTouchEventTime);
        id<TKFocusMonitorDelegate> del = mon.delegate;
        if (!del) return event;
        if ([del focusMonitorShouldIgnoreCGPoint:loc]) {
            return event;
        }
        uint64_t gen = ++mon->_evalGeneration;
        // Fast check at 70ms, with a 220ms follow-up for WebKit / Chromium / Electron focus transitions.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(70 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
            if (mon->_evalGeneration != gen) return;
            TKFocusedFieldInfo *info = [mon queryFieldWithOptionalHitPoint:&loc];
            if (info.isEditableTextField) {
                [del focusMonitorDidDetectField:info triggeredByTouch:isTouch];
            } else {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(150 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                    if (mon->_evalGeneration != gen) return;
                    TKFocusedFieldInfo *lateInfo = [mon queryFieldWithOptionalHitPoint:&loc];
                    [del focusMonitorDidDetectField:lateInfo triggeredByTouch:isTouch];
                });
            }
        });
    }
    return event;
}

- (BOOL)_installEventTapWithRetryRemaining:(int)retriesLeft generation:(uint64_t)gen {
    if (_eventTap) return YES;
    if (gen != _retryGeneration) return NO;

    CGEventMask mask = CGEventMaskBit(kCGEventLeftMouseUp) |
                       CGEventMaskBit(kCGEventKeyDown) |
                       (1ULL << 37);
    _eventTap = CGEventTapCreate(kCGSessionEventTap,
                                 kCGHeadInsertEventTap,
                                 kCGEventTapOptionListenOnly,
                                 mask,
                                 eventTapCallback,
                                 (__bridge void *)self);
    if (!_eventTap) {
        if (retriesLeft > 0) {
            if (retriesLeft == 15) {
                fprintf(stderr, "[TKFocusMonitor] CGEventTapCreate pending TCC authorization; retrying...\n");
            }
            if (retriesLeft == 10) {
                if (pAXIsProcessTrustedWithOptions && !self.accessibilityTrusted) {
                    NSDictionary *opts = @{@"AXTrustedCheckOptionPrompt": @YES};
                    pAXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)opts);
                }
                if (!CGPreflightPostEventAccess()) {
                    CGRequestPostEventAccess();
                }
            }
            __weak typeof(self) weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [weakSelf _installEventTapWithRetryRemaining:(retriesLeft - 1) generation:gen];
            });
        } else {
            fprintf(stderr, "[TKFocusMonitor] WARNING: CGEventTapCreate failed (grant Input Monitoring & Accessibility permissions).\n");
        }
        return NO;
    }
    _runLoopSource = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, _eventTap, 0);
    CFRunLoopAddSource(CFRunLoopGetMain(), _runLoopSource, kCFRunLoopCommonModes);
    CGEventTapEnable(_eventTap, true);
    fprintf(stderr, "[TKFocusMonitor] Started (AXTrusted=%d, hwKbd=%d, triggerMode=%ld)\n",
            self.accessibilityTrusted, _hardwareKeyboardConnected, (long)self.triggerMode);
    fflush(stderr);
    return YES;
}

- (BOOL)start {
    [self startHIDMonitors];
    if (_eventTap) return YES;
    uint64_t gen = ++_retryGeneration;
    return [self _installEventTapWithRetryRemaining:15 generation:gen];
}

- (void)stop {
    _retryGeneration++;
    [self stopHIDMonitors];
    if (_runLoopSource) {
        CFRunLoopRemoveSource(CFRunLoopGetMain(), _runLoopSource, kCFRunLoopCommonModes);
        CFRelease(_runLoopSource);
        _runLoopSource = NULL;
    }
    if (_eventTap) {
        CFRelease(_eventTap);
        _eventTap = NULL;
    }
}

- (void)dealloc {
    [self stop];
}

@end
