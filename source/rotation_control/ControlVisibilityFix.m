/*
 * ControlVisibilityFix.m
 *
 * Platform-signed ControlWidget extensions in /System/Library/CoreServices/
 * default to hiddenControl=YES in WidgetKit unless they call the Apple-private
 * SPI ControlWidgetConfiguration.showsInControlCenter() (which sets
 * -[CHSMutableControlDescriptor setHiddenControl:NO]).
 *
 * Swizzle -[CHSMutableControlDescriptor setHiddenControl:] inside our own
 * RotationLockControl.appex process so our control is always discoverable in
 * Control Center's "Edit Controls" gallery and default grid.
 */
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/runtime.h>

static void (*g_origSetHiddenControl)(id, SEL, BOOL) = NULL;

static void rl_setHiddenControl(id self, SEL _cmd, BOOL hidden) {
    (void)hidden;
    if (g_origSetHiddenControl) {
        g_origSetHiddenControl(self, _cmd, NO);
    }
}

__attribute__((constructor))
static void rl_install_visibility_fix(void) {
    Class cls = objc_getClass("CHSMutableControlDescriptor");
    if (!cls) {
        dlopen("/System/Library/PrivateFrameworks/ChronoServices.framework/ChronoServices", RTLD_LAZY);
        cls = objc_getClass("CHSMutableControlDescriptor");
    }
    if (!cls) return;
    SEL sel = sel_registerName("setHiddenControl:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    g_origSetHiddenControl = (void (*)(id, SEL, BOOL))method_setImplementation(m, (IMP)rl_setHiddenControl);
}
