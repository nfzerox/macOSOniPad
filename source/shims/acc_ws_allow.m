/*
 * acc_ws_allow.m — Minimal CoreAccessories feature plugin loaded by accessoryd.
 *
 * On macOS, IOHIDEventSystem ServicePlugins (including ApplePencilDMServicePlugin's
 * USBPairingModule for Apple Pencil USB-C 0x05AC:0x0421) run inside WindowServer
 * rather than hidd. Stock macOS WindowServer lacks the private
 * com.apple.private.accessories.transport-client entitlement, so accessoryd's
 * -[ACCTransportServer isConnectionEntitled:] rejects WindowServer's XPC connection.
 *
 * Loading this tiny plugin inside accessoryd keeps both WindowServer and accessoryd
 * 100% stock Apple-signed while allowing WindowServer (verified by exact executable
 * path via proc_pidpath) to register USB-C Apple Pencil OOB pairing endpoints.
 */
#import <Foundation/Foundation.h>
#include <libproc.h>
#include <objc/runtime.h>
#include <string.h>

static const char *const kWindowServerPath =
    "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer";

static BOOL (*g_orig_isConnectionEntitled)(id, SEL, NSXPCConnection *) = NULL;

static BOOL swz_isConnectionEntitled(id self, SEL _cmd, NSXPCConnection *conn) {
    if (g_orig_isConnectionEntitled && g_orig_isConnectionEntitled(self, _cmd, conn)) {
        return YES;
    }
    if (conn) {
        pid_t pid = conn.processIdentifier;
        char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
        if (pid > 0 && proc_pidpath(pid, path, sizeof(path)) > 0 &&
            strcmp(path, kWindowServerPath) == 0) {
            return YES;
        }
    }
    return NO;
}

__attribute__((constructor))
static void acc_ws_allow_install(void) {
    Class cls = objc_getClass("ACCTransportServer");
    if (!cls) return;
    SEL sel = sel_registerName("isConnectionEntitled:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    g_orig_isConnectionEntitled = (BOOL (*)(id, SEL, NSXPCConnection *))method_getImplementation(m);
    method_setImplementation(m, (IMP)swz_isConnectionEntitled);
}

@protocol ACCPluginProtocol <NSObject>
@property (nonatomic, readonly) NSString *pluginName;
@property (nonatomic, readonly) BOOL isRunning;
- (void)initPlugin;
- (void)startPlugin;
- (void)stopPlugin;
@end

@protocol ACCFeaturePluginProtocol <NSObject, ACCPluginProtocol>
@end

@interface ACCWSAllowFeaturePlugin : NSObject <ACCFeaturePluginProtocol>
@property (nonatomic, assign) BOOL isRunning;
@end

@implementation ACCWSAllowFeaturePlugin

- (NSString *)pluginName {
    return @"WindowServerTransportAllow";
}

- (void)initPlugin {
    self.isRunning = NO;
}

- (void)startPlugin {
    self.isRunning = YES;
}

- (void)stopPlugin {
    self.isRunning = NO;
}

@end
