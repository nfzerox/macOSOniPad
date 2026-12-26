#import <Foundation/Foundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <VideoToolbox/VideoToolbox.h>
#import <mach/mach.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <notify.h>
#include <os/lock.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>

static _Thread_local int g_in_start = 0;
static _Thread_local int g_in_hook = 0;
static _Thread_local int g_last_filter_count = -1;
static _Thread_local __unsafe_unretained NSString *g_want_source = nil;
static _Thread_local __unsafe_unretained NSString *g_override_name = nil;
static _Thread_local __unsafe_unretained NSUUID *g_override_uuid = nil;
static _Thread_local __unsafe_unretained id g_active_ctrl = nil;

static NSMapTable<id, id> *g_obj_to_ctrl = nil;
static NSMutableArray *g_kept_ctrls = nil;
static id g_streaming_sink_stream = nil;
static __unsafe_unretained id g_front_stream = nil;
static dispatch_semaphore_t g_stop_sem = nil;
static _Atomic bool g_stopping = false;

/* Rear LED flashlight controller (via CMCapture's FigFlashlightLocal -> H10ISP) */
static dispatch_queue_t g_flash_q = nil;
static id g_flash_obj = nil;
static int g_flash_state_tok = -1;
static int g_flash_on_tok = -1;
static int g_flash_off_tok = -1;
static _Atomic bool g_flash_on = false;

static void flashlight_publish_state(bool on) {
    atomic_store(&g_flash_on, on);
    if (g_flash_state_tok != -1) {
        /* Bit 1 = valid state published; bit 0 = ON/OFF (matches ipad_rotated) */
        notify_set_state(g_flash_state_tok, 2ULL | (on ? 1ULL : 0ULL));
        notify_post("com.macosonipad.flashlight");
    }
}

static void flashlight_set_on_queue(bool on) {
    if (on) {
        if (!g_flash_obj) {
            Class cls = objc_getClass("FigFlashlightLocal");
            if (!cls) {
                fprintf(stderr, "[cameracaptured_h10] FigFlashlightLocal class unavailable\n");
                fflush(stderr);
                flashlight_publish_state(false);
                return;
            }
            audit_token_t tok;
            memset(&tok, 0, sizeof(tok));
            mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
            task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&tok, &cnt);
            g_flash_obj = ((id (*)(id, SEL, int, audit_token_t, id))objc_msgSend)(
                ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("alloc")),
                sel_registerName("initWithClientType:clientAuditToken:clientApplicationID:"),
                0, tok, @"com.macosonipad.flashlight");
        }
        if (!g_flash_obj) {
            flashlight_publish_state(false);
            return;
        }
        int r1 = ((int (*)(id, SEL))objc_msgSend)(g_flash_obj, sel_registerName("powerOn"));
        int r2 = (r1 == 0) ? ((int (*)(id, SEL, float))objc_msgSend)(g_flash_obj, sel_registerName("setLevel:"), 1.0f) : r1;
        fprintf(stderr, "[cameracaptured_h10] flashlight ON -> powerOn=%d setLevel=%d\n", r1, r2);
        fflush(stderr);
        if (r1 == 0 && r2 == 0) {
            flashlight_publish_state(true);
        } else {
            ((int (*)(id, SEL))objc_msgSend)(g_flash_obj, sel_registerName("powerOff"));
            flashlight_publish_state(false);
        }
    } else {
        if (g_flash_obj) {
            int r1 = ((int (*)(id, SEL, float))objc_msgSend)(g_flash_obj, sel_registerName("setLevel:"), 0.0f);
            int r2 = ((int (*)(id, SEL))objc_msgSend)(g_flash_obj, sel_registerName("powerOff"));
            fprintf(stderr, "[cameracaptured_h10] flashlight OFF -> setLevel=%d powerOff=%d\n", r1, r2);
            fflush(stderr);
        }
        flashlight_publish_state(false);
    }
}

static void flashlight_init(void) {
    g_flash_q = dispatch_queue_create("com.macosonipad.flashlight", DISPATCH_QUEUE_SERIAL);
    if (notify_register_check("com.macosonipad.flashlight", &g_flash_state_tok) != NOTIFY_STATUS_OK) {
        g_flash_state_tok = -1;
    }
    flashlight_publish_state(false);
    notify_register_dispatch("com.macosonipad.flashlight.on", &g_flash_on_tok, g_flash_q, ^(int tok) {
        (void)tok;
        flashlight_set_on_queue(true);
    });
    notify_register_dispatch("com.macosonipad.flashlight.off", &g_flash_off_tok, g_flash_q, ^(int tok) {
        (void)tok;
        flashlight_set_on_queue(false);
    });
}

static os_unfair_lock g_rot_lock = OS_UNFAIR_LOCK_INIT;
static VTPixelRotationSessionRef g_rot_sess = NULL;
static CVPixelBufferPoolRef g_rot_pool = NULL;
static size_t g_rot_w = 0, g_rot_h = 0;
static OSType g_rot_fmt = 0;

static CMSampleBufferRef rotate_sb_180(CMSampleBufferRef sb) {
    CVPixelBufferRef src = CMSampleBufferGetImageBuffer(sb);
    if (!src) return NULL;
    size_t w = CVPixelBufferGetWidth(src);
    size_t h = CVPixelBufferGetHeight(src);
    OSType fmt = CVPixelBufferGetPixelFormatType(src);
    os_unfair_lock_lock(&g_rot_lock);
    if (!g_rot_sess) {
        if (VTPixelRotationSessionCreate(kCFAllocatorDefault, &g_rot_sess) != noErr) {
            os_unfair_lock_unlock(&g_rot_lock);
            return NULL;
        }
        VTSessionSetProperty(g_rot_sess, kVTPixelRotationPropertyKey_Rotation, kVTRotation_180);
    }
    if (!g_rot_pool || w != g_rot_w || h != g_rot_h || fmt != g_rot_fmt) {
        if (g_rot_pool) { CVPixelBufferPoolRelease(g_rot_pool); g_rot_pool = NULL; }
        NSDictionary *attrs = @{
            (id)kCVPixelBufferPixelFormatTypeKey: @(fmt),
            (id)kCVPixelBufferWidthKey: @(w),
            (id)kCVPixelBufferHeightKey: @(h),
            (id)kCVPixelBufferIOSurfacePropertiesKey: @{},
        };
        if (CVPixelBufferPoolCreate(kCFAllocatorDefault, NULL, (__bridge CFDictionaryRef)attrs, &g_rot_pool) != kCVReturnSuccess) {
            os_unfair_lock_unlock(&g_rot_lock);
            return NULL;
        }
        g_rot_w = w; g_rot_h = h; g_rot_fmt = fmt;
    }
    CVPixelBufferRef dst = NULL;
    if (CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, g_rot_pool, &dst) != kCVReturnSuccess || !dst) {
        os_unfair_lock_unlock(&g_rot_lock);
        return NULL;
    }
    OSStatus st = VTPixelRotationSessionRotateImage(g_rot_sess, src, dst);
    os_unfair_lock_unlock(&g_rot_lock);
    if (st != noErr) {
        CVPixelBufferRelease(dst);
        return NULL;
    }
    CMVideoFormatDescriptionRef fdesc = NULL;
    if (CMVideoFormatDescriptionCreateForImageBuffer(kCFAllocatorDefault, dst, &fdesc) != noErr || !fdesc) {
        CVPixelBufferRelease(dst);
        return NULL;
    }
    CMSampleTimingInfo timing;
    if (CMSampleBufferGetSampleTimingInfo(sb, 0, &timing) != noErr) {
        timing = (CMSampleTimingInfo){ .duration = kCMTimeInvalid, .presentationTimeStamp = CMSampleBufferGetPresentationTimeStamp(sb), .decodeTimeStamp = kCMTimeInvalid };
    }
    CMSampleBufferRef out = NULL;
    CMSampleBufferCreateReadyWithImageBuffer(kCFAllocatorDefault, dst, fdesc, &timing, &out);
    CFRelease(fdesc);
    CVPixelBufferRelease(dst);
    if (out) {
        CFDictionaryRef att = CMCopyDictionaryOfAttachments(kCFAllocatorDefault, sb, kCMAttachmentMode_ShouldPropagate);
        if (att) {
            CMSetAttachments(out, att, kCMAttachmentMode_ShouldPropagate);
            CFRelease(att);
        }
        CFArrayRef sAtts = CMSampleBufferGetSampleAttachmentsArray(sb, false);
        if (sAtts && CFArrayGetCount(sAtts) > 0) {
            CFDictionaryRef srcDict = CFArrayGetValueAtIndex(sAtts, 0);
            CFArrayRef dAtts = CMSampleBufferGetSampleAttachmentsArray(out, true);
            if (dAtts && CFArrayGetCount(dAtts) > 0 && srcDict) {
                CFMutableDictionaryRef dstDict = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(dAtts, 0);
                NSDictionary *nd = (__bridge NSDictionary *)srcDict;
                NSMutableDictionary *md = (__bridge NSMutableDictionary *)dstDict;
                [md addEntriesFromDictionary:nd];
            }
        }
    }
    return out;
}

typedef BOOL (*IsEqIMP)(id, SEL, NSString *);
static IsEqIMP orig_nsstr = NULL;
static IsEqIMP orig_cfstr = NULL;
static IsEqIMP orig_cfconst = NULL;

static BOOL check_spoof(id self, SEL _cmd, NSString *other, IsEqIMP orig) {
    if (g_in_start && !g_in_hook && other) {
        g_in_hook = 1;
        BOOL match = orig(self, _cmd, @"AppleH10CamIn") &&
                     (orig(other, _cmd, @"AppleH13CamIn") || orig(other, _cmd, @"AppleH16CamIn"));
        g_in_hook = 0;
        if (match) {
            return YES;
        }
    }
    return orig(self, _cmd, other);
}

static BOOL hook_nsstr(id self, SEL _cmd, NSString *other) { return check_spoof(self, _cmd, other, orig_nsstr); }
static BOOL hook_cfstr(id self, SEL _cmd, NSString *other) { return check_spoof(self, _cmd, other, orig_cfstr); }
static BOOL hook_cfconst(id self, SEL _cmd, NSString *other) { return check_spoof(self, _cmd, other, orig_cfconst); }

static void swizzle_iseq(Class cls, IsEqIMP hook, IsEqIMP *out_orig) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, @selector(isEqualToString:));
    if (!m) return;
    IMP cur = method_getImplementation(m);
    if (cur == (IMP)hook_nsstr || cur == (IMP)hook_cfstr || cur == (IMP)hook_cfconst) return;
    *out_orig = (IsEqIMP)cur;
    method_setImplementation(m, (IMP)hook);
}

typedef void *(*CopySourcesIMP)(id, SEL, int, audit_token_t *, BOOL);
static CopySourcesIMP orig_copy_sources = NULL;
static int g_logged_sources = 0;

static void *hook_copy_sources(id self, SEL _cmd, int type, audit_token_t *tok, BOOL bincompat) {
    NSArray *arr = (__bridge_transfer NSArray *)orig_copy_sources(self, _cmd, type, tok, bincompat);
    if (!g_logged_sources && arr) {
        g_logged_sources = 1;
        fprintf(stderr, "[cameracaptured_h10] copySourcesWithType(%d) count=%lu:\n", type, (unsigned long)arr.count);
        for (id s in arr) {
            fprintf(stderr, "  source: %s\n", [[s description] UTF8String]);
        }
        fflush(stderr);
    }
    NSString *want = g_want_source;
    if (want && arr.count > 0) {
        NSMutableArray *filtered = [NSMutableArray array];
        for (id s in arr) {
            if ([[s description] containsString:want]) {
                [filtered addObject:s];
                break;
            }
        }
        g_last_filter_count = (int)filtered.count;
        fprintf(stderr, "[cameracaptured_h10] filter '%s' -> %lu source(s)\n",
                [want UTF8String], (unsigned long)filtered.count);
        fflush(stderr);
        return (__bridge_retained void *)filtered;
    }
    return (__bridge_retained void *)arr;
}

typedef void *(*InitDevIMP)(void *, SEL, void *, void *, void *, void *);
static InitDevIMP orig_init_dev = NULL;

static void *hook_init_dev(void *self, SEL _cmd, void *name, void *uuid, void *legacyID, void *source) {
    NSString *ovName = g_override_name;
    NSUUID *ovUUID = g_override_uuid;
    NSString *ovLegacy = ovUUID ? [ovUUID UUIDString] : nil;
    if (!ovName && uuid && [[(__bridge NSUUID *)uuid UUIDString] hasSuffix:@"-000000000001"]) {
        ovName = @"iPad Pro Front Camera";
    }
    if (ovName) name = (__bridge void *)ovName;
    if (ovUUID) {
        uuid = (__bridge void *)ovUUID;
        legacyID = (__bridge void *)ovLegacy;
    }
    void *dev = orig_init_dev(self, _cmd, name, uuid, legacyID, source);
    fprintf(stderr, "[cameracaptured_h10] initDev name='%s' uuid=%s dev=%p\n",
            name ? [[(__bridge NSString *)name description] UTF8String] : "nil",
            uuid ? [[(__bridge NSUUID *)uuid UUIDString] UTF8String] : "nil",
            dev);
    fflush(stderr);
    id ctrl = g_active_ctrl;
    if (dev && ctrl) {
        @synchronized(g_obj_to_ctrl) {
            [g_obj_to_ctrl setObject:ctrl forKey:(__bridge id)dev];
            if (source) {
                [g_obj_to_ctrl setObject:ctrl forKey:(__bridge id)source];
            }
        }
    }
    return dev;
}

typedef id (*CtrlIMP)(id, SEL);
static CtrlIMP orig_get_ctrl = NULL;

static id hook_get_ctrl(id self, SEL _cmd) {
    if (g_active_ctrl) return g_active_ctrl;
    return orig_get_ctrl(self, _cmd);
}

static id lookup_ctrl(id obj) {
    if (!obj) return nil;
    @synchronized(g_obj_to_ctrl) {
        id c = [g_obj_to_ctrl objectForKey:obj];
        if (c) return c;
    }
    if ([obj respondsToSelector:sel_registerName("device")]) {
        id dev = ((id (*)(id, SEL))objc_msgSend)(obj, sel_registerName("device"));
        @synchronized(g_obj_to_ctrl) {
            return [g_obj_to_ctrl objectForKey:dev];
        }
    }
    return nil;
}

typedef void *(*InitStreamIMP)(void *, SEL, long, void *);
static InitStreamIMP orig_init_stream = NULL;
static void *hook_init_stream(void *self, SEL _cmd, long type, void *dev) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl((__bridge id)dev) ?: g_active_ctrl;
    if (c) g_active_ctrl = c;
    void *s = orig_init_stream(self, _cmd, type, dev);
    if (s && c) {
        @synchronized(g_obj_to_ctrl) {
            [g_obj_to_ctrl setObject:c forKey:(__bridge id)s];
        }
    }
    g_active_ctrl = prev;
    return s;
}

typedef void (*VoidIMP)(id, SEL);
static VoidIMP orig_configure_stream = NULL;
static void hook_configure_stream(id self, SEL _cmd) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self) ?: g_active_ctrl;
    if (c) g_active_ctrl = c;
    fprintf(stderr, "[cameracaptured_h10] configureStream self=%p ctrl=%p\n", (__bridge void *)self, (__bridge void *)c);
    fflush(stderr);
    orig_configure_stream(self, _cmd);
    g_active_ctrl = prev;
}

static VoidIMP orig_cfg_sess_props = NULL;
static void hook_cfg_sess_props(id self, SEL _cmd) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self) ?: g_active_ctrl;
    if (c) g_active_ctrl = c;
    orig_cfg_sess_props(self, _cmd);
    g_active_ctrl = prev;
}

typedef void (*AssocIMP)(id, SEL, id, id);
static AssocIMP orig_assoc_stream = NULL;
static void hook_assoc_stream(id self, SEL _cmd, id stream, id sink) {
    id target = lookup_ctrl(stream) ?: self;
    fprintf(stderr, "[cameracaptured_h10] associateStream %p (%s) sink=%s (self=%p -> target=%p)\n",
            (__bridge void *)stream, stream ? class_getName([stream class]) : "nil",
            sink ? [[sink description] UTF8String] : "nil",
            (__bridge void *)self, (__bridge void *)target);
    fflush(stderr);
    orig_assoc_stream(target, _cmd, stream, sink);
}

typedef BOOL (*SessStreamErrIMP)(id, SEL, id, NSError **);
static SessStreamErrIMP orig_sess_start = NULL;
static SessStreamErrIMP orig_sess_stop = NULL;
static BOOL hook_sess_stop(id self, SEL _cmd, id stream, NSError **err);

static void wait_for_stop_idle(void) {
    if (!atomic_load(&g_stopping)) return;
    fprintf(stderr, "[cameracaptured_h10] waiting for previous H10ISP session to finish stopping...\n");
    fflush(stderr);
    long r = dispatch_semaphore_wait(g_stop_sem, dispatch_time(DISPATCH_TIME_NOW, 3LL * NSEC_PER_SEC));
    atomic_store(&g_stopping, false);
    fprintf(stderr, "[cameracaptured_h10] previous session stop wait done (timeout=%ld)\n", r);
    fflush(stderr);
}

static BOOL hook_sess_start(id self, SEL _cmd, id stream, NSError **err) {
    if (atomic_load(&g_flash_on) && g_flash_q) {
        dispatch_sync(g_flash_q, ^{
            flashlight_set_on_queue(false);
        });
    }
    id target = lookup_ctrl(stream) ?: self;
    id prevStream = nil;
    @synchronized(g_obj_to_ctrl) {
        if (g_streaming_sink_stream && g_streaming_sink_stream != stream) {
            prevStream = g_streaming_sink_stream;
        }
    }
    if (prevStream && !atomic_load(&g_stopping)) {
        NSError *stopErr = nil;
        hook_sess_stop(self, @selector(stopSessionForStream:outError:), prevStream, &stopErr);
    }
    wait_for_stop_idle();
    @synchronized(g_obj_to_ctrl) {
        g_streaming_sink_stream = stream;
    }
    fprintf(stderr, "[cameracaptured_h10] startSession stream=%p target=%p\n",
            (__bridge void *)stream, (__bridge void *)target);
    fflush(stderr);
    BOOL ok = orig_sess_start(target, _cmd, stream, err);
    if (!ok) {
        @synchronized(g_obj_to_ctrl) {
            if (g_streaming_sink_stream == stream) g_streaming_sink_stream = nil;
        }
    }
    return ok;
}
static BOOL hook_sess_stop(id self, SEL _cmd, id stream, NSError **err) {
    id target = lookup_ctrl(stream) ?: self;
    BOOL wasRunning = NO;
    @synchronized(g_obj_to_ctrl) {
        if (g_streaming_sink_stream == stream) {
            g_streaming_sink_stream = nil;
            wasRunning = YES;
        }
    }
    if (wasRunning) {
        while (dispatch_semaphore_wait(g_stop_sem, DISPATCH_TIME_NOW) == 0) {}
        atomic_store(&g_stopping, true);
    }
    fprintf(stderr, "[cameracaptured_h10] stopSession stream=%p target=%p (wasRunning=%d)\n",
            (__bridge void *)stream, (__bridge void *)target, wasRunning);
    fflush(stderr);
    BOOL ok = orig_sess_stop(target, _cmd, stream, err);
    if (!ok && wasRunning) {
        atomic_store(&g_stopping, false);
    }
    return ok;
}

typedef struct opaqueCMNotificationCenter *CMNotificationCenterRef;
extern CMNotificationCenterRef CMNotificationCenterGetDefaultLocalCenter(void);
extern OSStatus CMNotificationCenterAddListener(CMNotificationCenterRef, const void *, void (*)(CMNotificationCenterRef, const void *, CFStringRef, const void *, CFTypeRef), CFStringRef, const void *, UInt32);

static void on_did_stop_running(CMNotificationCenterRef center, const void *listener, CFStringRef name, const void *object, CFTypeRef userInfo) {
    (void)center; (void)listener; (void)name; (void)object; (void)userInfo;
    if (atomic_exchange(&g_stopping, false)) {
        fprintf(stderr, "[cameracaptured_h10] DidStopRunning received -> signalling stop_sem\n");
        fflush(stderr);
        dispatch_semaphore_signal(g_stop_sem);
    }
}

typedef void (*PostNotifIMP)(id, SEL, id, id);
static PostNotifIMP orig_bw_post_notif = NULL;
static void hook_bw_post_notif(id self, SEL _cmd, id notif, id payload) {
    orig_bw_post_notif(self, _cmd, notif, payload);
    if (notif && [[notif description] isEqualToString:@"DidStopRunning"] && atomic_exchange(&g_stopping, false)) {
        fprintf(stderr, "[cameracaptured_h10] BWFigCaptureSession DidStopRunning -> signalling stop_sem\n");
        fflush(stderr);
        dispatch_semaphore_signal(g_stop_sem);
    }
}

typedef void (*TakeBackIMP)(id, SEL, id, int, BOOL, BOOL);
static TakeBackIMP orig_take_back = NULL;
static void hook_take_back(id self, SEL _cmd, id dev, int clientID, BOOL inform, BOOL prefersInv) {
    orig_take_back(self, _cmd, dev, clientID, inform, prefersInv);
    if (atomic_exchange(&g_stopping, false)) {
        fprintf(stderr, "[cameracaptured_h10] BWFigCaptureDeviceVendor takeBackDevice (client=%d) -> signalling stop_sem\n", clientID);
        fflush(stderr);
        dispatch_semaphore_signal(g_stop_sem);
    }
}

typedef void (*SendSBIMP)(id, SEL, void *);
static SendSBIMP orig_send_sb = NULL;
static NSMutableSet<NSValue *> *g_logged_sb = nil;
static void hook_send_sb(id self, SEL _cmd, void *sb) {
    NSValue *k = [NSValue valueWithPointer:(__bridge const void *)self];
    @synchronized(g_logged_sb) {
        if (![g_logged_sb containsObject:k]) {
            [g_logged_sb addObject:k];
            fprintf(stderr, "[cameracaptured_h10] FIRST FRAME sendSampleBuffer self=%p sb=%p (front=%d)\n",
                    (__bridge void *)self, sb, self == g_front_stream);
            fflush(stderr);
        }
    }
    if (self == g_front_stream && sb) {
        CMSampleBufferRef rot = rotate_sb_180((CMSampleBufferRef)sb);
        if (rot) {
            orig_send_sb(self, _cmd, rot);
            CFRelease(rot);
            return;
        }
    }
    orig_send_sb(self, _cmd, sb);
}

typedef void (*HandleNotifIMP)(id, SEL, id, id);
static HandleNotifIMP orig_handle_notif = NULL;
static void hook_handle_notif(id self, SEL _cmd, id notif, id payload) {
    id active = nil;
    @synchronized(g_obj_to_ctrl) { active = g_streaming_sink_stream; }
    if (active && self != active) {
        return;
    }
    orig_handle_notif(self, _cmd, notif, payload);
}

typedef void (*SessUpdateIMP)(id, SEL, id);
static SessUpdateIMP orig_sess_update = NULL;
static void hook_sess_update(id self, SEL _cmd, id stream) {
    id target = lookup_ctrl(stream) ?: self;
    orig_sess_update(target, _cmd, stream);
}

typedef BOOL (*StartStopIMP)(id, SEL, NSError **);
typedef BOOL (*SetPropsIMP)(id, SEL, id, NSError **);
static StartStopIMP orig_start_stream = NULL;
static StartStopIMP orig_stop_stream = NULL;
static SetPropsIMP orig_set_stream_props = NULL;
static SetPropsIMP orig_set_dev_props = NULL;

static BOOL hook_start_stream(id self, SEL _cmd, NSError **err) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self);
    if (c) g_active_ctrl = c;
    BOOL r = orig_start_stream(self, _cmd, err);
    g_active_ctrl = prev;
    fprintf(stderr, "[cameracaptured_h10] startStream self=%p ctrl=%p -> %d (err=%s)\n",
            (__bridge void *)self, (__bridge void *)c, r,
            (err && *err) ? [[*err description] UTF8String] : "none");
    fflush(stderr);
    return r;
}
static BOOL hook_stop_stream(id self, SEL _cmd, NSError **err) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self);
    if (c) g_active_ctrl = c;
    BOOL r = orig_stop_stream(self, _cmd, err);
    g_active_ctrl = prev;
    return r;
}

static BOOL hook_set_stream_props(id self, SEL _cmd, id props, NSError **err) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self);
    if (c) g_active_ctrl = c;
    BOOL r = orig_set_stream_props(self, _cmd, props, err);
    g_active_ctrl = prev;
    return r;
}
static BOOL hook_set_dev_props(id self, SEL _cmd, id props, NSError **err) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self);
    if (c) g_active_ctrl = c;
    BOOL r = orig_set_dev_props(self, _cmd, props, err);
    g_active_ctrl = prev;
    return r;
}

typedef id (*GetPropsIMP)(id, SEL, id, NSError **);
static GetPropsIMP orig_get_stream_props = NULL;
static GetPropsIMP orig_get_dev_props = NULL;

static id hook_get_stream_props(id self, SEL _cmd, id props, NSError **err) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self);
    if (c) g_active_ctrl = c;
    id r = orig_get_stream_props(self, _cmd, props, err);
    g_active_ctrl = prev;
    return r;
}
static id hook_get_dev_props(id self, SEL _cmd, id props, NSError **err) {
    id prev = g_active_ctrl;
    id c = lookup_ctrl(self);
    if (c) g_active_ctrl = c;
    id r = orig_get_dev_props(self, _cmd, props, err);
    g_active_ctrl = prev;
    return r;
}

static void swizzle_sel(Class cls, const char *selName, IMP hook, IMP *origOut) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, sel_registerName(selName));
    if (!m) {
        fprintf(stderr, "[cameracaptured_h10] WARN: missing %s.%s\n", class_getName(cls), selName);
        return;
    }
    *origOut = method_getImplementation(m);
    method_setImplementation(m, hook);
}

int main(void) {
    @autoreleasepool {
        g_obj_to_ctrl = [NSMapTable weakToStrongObjectsMapTable];
        g_kept_ctrls = [NSMutableArray array];
        g_logged_sb = [NSMutableSet set];
        g_stop_sem = dispatch_semaphore_create(0);

        void *h = dlopen("/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture", RTLD_NOW);
        if (!h) {
            fprintf(stderr, "dlopen CMCapture failed: %s\n", dlerror());
            return 1;
        }
        Class provCls = objc_getClass("FigCaptureCMIOExtensionProvider");
        Class srcMgrCls = objc_getClass("FigCaptureSourceManager");
        Class ctrlCls = objc_getClass("CMCaptureLocalSessionController");
        Class devCls = objc_getClass("FigCaptureCMIOExtensionDevice");
        Class baseDevCls = objc_getClass("CMIOExtensionDevice");
        Class streamCls = objc_getClass("FigCaptureCMIOExtensionStream");
        if (!provCls || !srcMgrCls || !ctrlCls || !devCls || !baseDevCls || !streamCls) {
            fprintf(stderr, "Missing required CMCapture/CMIO classes\n");
            return 2;
        }

        swizzle_iseq([NSString class], hook_nsstr, &orig_nsstr);
        swizzle_iseq(objc_getClass("__NSCFString"), hook_cfstr, &orig_cfstr);
        swizzle_iseq(objc_getClass("__NSCFConstantString"), hook_cfconst, &orig_cfconst);
        swizzle_sel(srcMgrCls, "copySourcesWithType:clientAuditToken:clientIsBincompat:", (IMP)hook_copy_sources, (IMP *)&orig_copy_sources);
        swizzle_sel(baseDevCls, "initWithLocalizedName:deviceID:legacyDeviceID:source:", (IMP)hook_init_dev, (IMP *)&orig_init_dev);
        swizzle_sel(provCls, "captureSessionController", (IMP)hook_get_ctrl, (IMP *)&orig_get_ctrl);
        Class outStreamCls = objc_getClass("CMCaptureLocalSessionOutputStream");
        if (outStreamCls) {
            swizzle_sel(outStreamCls, "handleNotification:payload:", (IMP)hook_handle_notif, (IMP *)&orig_handle_notif);
        }
        CMNotificationCenterAddListener(CMNotificationCenterGetDefaultLocalCenter(),
                                        NULL, on_did_stop_running, CFSTR("DidStopRunning"), NULL, 0);
        Class bwSessCls = objc_getClass("BWFigCaptureSession");
        if (bwSessCls) {
            swizzle_sel(bwSessCls, "postNotification:notificationPayload:",
                        (IMP)hook_bw_post_notif, (IMP *)&orig_bw_post_notif);
        }
        Class vendorCls = objc_getClass("BWFigCaptureDeviceVendor");
        if (vendorCls) {
            swizzle_sel(vendorCls, "takeBackDevice:forClient:informClientWhenDeviceAvailableAgain:prefersDeviceInvalidatedImmediately:",
                        (IMP)hook_take_back, (IMP *)&orig_take_back);
        }
        swizzle_sel(streamCls, "initWithType:forDevice:", (IMP)hook_init_stream, (IMP *)&orig_init_stream);
        swizzle_sel(streamCls, "configureStream", (IMP)hook_configure_stream, (IMP *)&orig_configure_stream);
        swizzle_sel(streamCls, "_configureStreamSessionProperties", (IMP)hook_cfg_sess_props, (IMP *)&orig_cfg_sess_props);
        swizzle_sel(ctrlCls, "associateStream:withSink:", (IMP)hook_assoc_stream, (IMP *)&orig_assoc_stream);
        swizzle_sel(ctrlCls, "startSessionForStream:outError:", (IMP)hook_sess_start, (IMP *)&orig_sess_start);
        swizzle_sel(ctrlCls, "stopSessionForStream:outError:", (IMP)hook_sess_stop, (IMP *)&orig_sess_stop);
        swizzle_sel(ctrlCls, "updateSessionConfigurationForStream:", (IMP)hook_sess_update, (IMP *)&orig_sess_update);
        swizzle_sel(streamCls, "sendSampleBuffer:", (IMP)hook_send_sb, (IMP *)&orig_send_sb);
        swizzle_sel(streamCls, "startStreamAndReturnError:", (IMP)hook_start_stream, (IMP *)&orig_start_stream);
        swizzle_sel(streamCls, "stopStreamAndReturnError:", (IMP)hook_stop_stream, (IMP *)&orig_stop_stream);
        swizzle_sel(streamCls, "setStreamProperties:error:", (IMP)hook_set_stream_props, (IMP *)&orig_set_stream_props);
        swizzle_sel(streamCls, "streamPropertiesForProperties:error:", (IMP)hook_get_stream_props, (IMP *)&orig_get_stream_props);
        swizzle_sel(devCls, "setDeviceProperties:error:", (IMP)hook_set_dev_props, (IMP *)&orig_set_dev_props);
        swizzle_sel(devCls, "devicePropertiesForProperties:error:", (IMP)hook_get_dev_props, (IMP *)&orig_get_dev_props);

        id inst = ((id (*)(id, SEL))objc_msgSend)((id)provCls, sel_registerName("sharedInstance"));

        // Start primary provider defaulting to Front Camera (standard for FaceTime/Photo Booth)
        NSUUID *frontUUID = [[NSUUID alloc] initWithUUIDString:@"6C707041-05AC-0008-0009-000000000001"];
        g_want_source = @"type:Front ";
        g_override_name = @"iPad Pro Front Camera";
        g_override_uuid = frontUUID;
        g_in_start = 1;
        ((void (*)(id, SEL))objc_msgSend)(inst, sel_registerName("start"));
        g_in_start = 0;
        id primaryCtrl = orig_get_ctrl(inst, sel_registerName("captureSessionController"));
        NSArray *existingDevs = ((id (*)(id, SEL))objc_msgSend)(inst, sel_registerName("devices"));
        for (id d in existingDevs) {
            if (primaryCtrl) {
                @synchronized(g_obj_to_ctrl) {
                    [g_obj_to_ctrl setObject:primaryCtrl forKey:d];
                    if ([d respondsToSelector:sel_registerName("source")]) {
                        id src = ((id (*)(id, SEL))objc_msgSend)(d, sel_registerName("source"));
                        if (src) [g_obj_to_ctrl setObject:primaryCtrl forKey:src];
                    }
                    if ([d respondsToSelector:sel_registerName("streams")]) {
                        for (id st in ((id (*)(id, SEL))objc_msgSend)(d, sel_registerName("streams"))) {
                            [g_obj_to_ctrl setObject:primaryCtrl forKey:st];
                            if ([st respondsToSelector:sel_registerName("source")]) {
                                id ss = ((id (*)(id, SEL))objc_msgSend)(st, sel_registerName("source"));
                                if (ss) [g_obj_to_ctrl setObject:primaryCtrl forKey:ss];
                            }
                            if ([st respondsToSelector:sel_registerName("sinkStream")]) {
                                id ss = ((id (*)(id, SEL))objc_msgSend)(st, sel_registerName("sinkStream"));
                                if (ss) [g_obj_to_ctrl setObject:primaryCtrl forKey:ss];
                                if (!g_front_stream) g_front_stream = st;
                            }
                        }
                    }
                }
            }
        }
        g_want_source = nil;
        g_override_name = nil;
        g_override_uuid = nil;

        // Add additional iPad Pro RGB cameras (Rear 1x and Rear 0.5x)
        NSArray *extras = @[
            @[@"type:BackWide ", @"iPad Pro Rear Camera (1x)", @"6C707041-05AC-0008-0009-000000000010"],
            @[@"type:SuperWide ", @"iPad Pro Rear Camera (0.5x)", @"6C707041-05AC-0008-0009-000000000011"],
        ];
        dispatch_queue_t q = ((dispatch_queue_t (*)(id, SEL))objc_msgSend)(inst, sel_registerName("queue"));
        for (NSArray *spec in extras) {
            @try {
                g_last_filter_count = 0;
                g_want_source = spec[0];
                dispatch_queue_t cq = dispatch_queue_create([spec[1] UTF8String], DISPATCH_QUEUE_SERIAL);
                id ctrl = ((id (*)(id, SEL, dispatch_queue_t))objc_msgSend)(
                    ((id (*)(id, SEL))objc_msgSend)((id)ctrlCls, sel_registerName("alloc")),
                    sel_registerName("initWithQueue:"), cq);
                g_want_source = nil;
                if (!ctrl || g_last_filter_count == 0) {
                    fprintf(stderr, "[cameracaptured_h10] skipping '%s' (no matching source)\n", [spec[1] UTF8String]);
                    fflush(stderr);
                    continue;
                }
                [g_kept_ctrls addObject:ctrl];

                NSUUID *devUUID = [[NSUUID alloc] initWithUUIDString:spec[2]];
                g_active_ctrl = ctrl;
                g_override_name = spec[1];
                g_override_uuid = devUUID;
                id dev = ((id (*)(id, SEL, long))objc_msgSend)(
                    ((id (*)(id, SEL))objc_msgSend)((id)devCls, sel_registerName("alloc")),
                    sel_registerName("initWithType:"), 0);
                if (!dev) {
                    g_active_ctrl = nil; g_override_name = nil; g_override_uuid = nil;
                    fprintf(stderr, "[cameracaptured_h10] initWithType failed for %s\n", [spec[1] UTF8String]);
                    continue;
                }
                @synchronized(g_obj_to_ctrl) {
                    [g_obj_to_ctrl setObject:ctrl forKey:dev];
                    if ([dev respondsToSelector:sel_registerName("streams")]) {
                        for (id st in ((id (*)(id, SEL))objc_msgSend)(dev, sel_registerName("streams"))) {
                            [g_obj_to_ctrl setObject:ctrl forKey:st];
                            if ([st respondsToSelector:sel_registerName("source")]) {
                                id ss = ((id (*)(id, SEL))objc_msgSend)(st, sel_registerName("source"));
                                if (ss) [g_obj_to_ctrl setObject:ctrl forKey:ss];
                            }
                        }
                    }
                }
                NSError *err = nil;
                BOOL ok = ((BOOL (*)(id, SEL, id, NSError **))objc_msgSend)(
                    inst, sel_registerName("addDevice:error:"), dev, &err);
                if ([dev respondsToSelector:sel_registerName("streams")]) {
                    for (id st in ((id (*)(id, SEL))objc_msgSend)(dev, sel_registerName("streams"))) {
                        if ([st respondsToSelector:sel_registerName("sinkStream")]) {
                            id ss = ((id (*)(id, SEL))objc_msgSend)(st, sel_registerName("sinkStream"));
                            if (ss) {
                                @synchronized(g_obj_to_ctrl) { [g_obj_to_ctrl setObject:ctrl forKey:ss]; }
                                ((void (*)(id, SEL, id, id))objc_msgSend)(
                                    ctrl, sel_registerName("associateStream:withSink:"),
                                    ss, @"CMCaptureLocalSessionSinkID_MainVideo");
                            }
                        }
                    }
                }
                g_active_ctrl = nil;
                g_override_name = nil;
                g_override_uuid = nil;
                fprintf(stderr, "[cameracaptured_h10] addDevice '%s' -> %d (err=%s)\n",
                        [spec[1] UTF8String], ok, err ? [[err description] UTF8String] : "none");
                fflush(stderr);
            } @catch (NSException *ex) {
                g_want_source = nil; g_active_ctrl = nil; g_override_name = nil; g_override_uuid = nil;
                fprintf(stderr, "[cameracaptured_h10] exception adding %s: %s\n",
                        [spec[1] UTF8String], [[ex description] UTF8String]);
                fflush(stderr);
            }
        }
        (void)q;
        flashlight_init();
        signal(SIGTERM, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        static dispatch_source_t sig_term = nil;
        static dispatch_source_t sig_int = nil;
        void (^on_exit)(void) = ^{
            if (g_flash_q) {
                dispatch_sync(g_flash_q, ^{
                    flashlight_set_on_queue(false);
                });
            }
            exit(0);
        };
        sig_term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
        dispatch_source_set_event_handler(sig_term, on_exit);
        dispatch_resume(sig_term);
        sig_int = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
        dispatch_source_set_event_handler(sig_int, on_exit);
        dispatch_resume(sig_int);
        fprintf(stderr, "[cameracaptured_h10] entering CFRunLoopRun\n");
        fflush(stderr);
        CFRunLoopRun();
    }
    return 0;
}
