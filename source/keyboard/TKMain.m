/*
 * TKMain.m - Native macOS Touch Keyboard host (Mac Catalyst, com.mac.touchkeyboard).
 *
 * Features:
 *   - Unified native TKKeyboardView rendering 5-row or compact 4-row layouts with
 *     continuous squircle corners, true Light & Dark Mode palettes, tactile press-down
 *     highlights, key-flick dual symbols, and multi-touch modifier chords.
 *   - Non-activating floating NSPanel with behind-window NSVisualEffectView frosted glass
 *     and silky critically-damped CoreAnimation spring presentation.
 *   - Hardware keyboard awareness via IOHIDManager (automatically shows floating button
 *     only when no hardware keyboard is connected, configurable in context menu).
 *   - Built-in assistant & candidate bar (Chinese Pinyin via libmecabra.dylib,
 *     English predictive text via AppKit NSSpellChecker) + EmojiFoundation picker.
 */

#import <UIKit/UIKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <notify.h>
#import <stdio.h>
#import <sys/stat.h>

#define kTKNotifyRotLock    "com.macosonipad.rotation_lock"
#define kTKNotifyRotLockOn  "com.macosonipad.rotation_lock.on"
#define kTKNotifyRotLockOff "com.macosonipad.rotation_lock.off"
#define kTKRotLockFilePath  "/var/db/.macosonipad_rotation_lock"

#import "TKInjector.h"
#import "TKInputSources.h"
#import "TKCandidateEngine.h"
#import "TKFocusMonitor.h"
#import "TKFloatingButton.h"
#import "TKTopBar.h"
#import "TKKeyboardView.h"
#import "TKEmojiView.h"

// ---------------------------------------------------------------------------
// Global launch options
// ---------------------------------------------------------------------------

static TKLayoutStyle g_initialLayoutStyle = TKLayoutStyleFull;
static TKTriggerMode g_initialTriggerMode = TKTriggerModeTouchOnly;
static TKReturnDismissMode g_initialReturnMode = TKReturnDismissSmart;
static TKFloatingButtonMode g_initialFloatingBtnMode = TKFloatingButtonModeAutomatic;
static NSInteger g_forcedAppearance = 0; // 0=auto, 1=light, 2=dark
static BOOL g_initialFullWidth = NO;
static BOOL g_showOnLaunch = NO;
static NSString *g_dumpPngPath = nil;
static CGFloat g_dumpMacWidth = 0.0;
static NSString *g_dumpPlane = nil;
static NSString *g_dumpPressKey = nil;

static BOOL system_is_dark_mode(void) {
    if (g_forcedAppearance == 1) return NO;
    if (g_forcedAppearance == 2) return YES;
    CFPropertyListRef val = CFPreferencesCopyAppValue(CFSTR("AppleInterfaceStyle"), kCFPreferencesAnyApplication);
    BOOL isDark = NO;
    if (val) {
        if (CFGetTypeID(val) == CFStringGetTypeID()) {
            isDark = (CFStringCompare((CFStringRef)val, CFSTR("Dark"), kCFCompareCaseInsensitive) == kCFCompareEqualTo);
        }
        CFRelease(val);
    }
    return isDark;
}

static BOOL ret_NO(id self, SEL _cmd) { (void)self; (void)_cmd; return NO; }
static BOOL ret_YES_1(id self, SEL _cmd, id a) { (void)self; (void)_cmd; (void)a; return YES; }

static void swizzle(Class cls, SEL sel, IMP imp) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (m) method_setImplementation(m, imp);
}

// ---------------------------------------------------------------------------
// Non-activating NSPanel class
// ---------------------------------------------------------------------------

static Class get_or_register_keyboard_panel_class(void) {
    Class existing = objc_getClass("TKKeyboardPanel");
    if (existing) return existing;
    Class nsPanel = objc_getClass("NSPanel");
    Class sub = objc_allocateClassPair(nsPanel, "TKKeyboardPanel", 0);
    class_addMethod(sub, sel_registerName("canBecomeKeyWindow"), (IMP)ret_NO, "B16@0:8");
    class_addMethod(sub, sel_registerName("canBecomeMainWindow"), (IMP)ret_NO, "B16@0:8");
    objc_registerClassPair(sub);
    return sub;
}

// ---------------------------------------------------------------------------
// Main Keyboard Host Controller
// ---------------------------------------------------------------------------

@interface TKKeyboardHostVC : UIViewController <
    TKFocusMonitorDelegate,
    TKFloatingButtonDelegate,
    TKTopBarDelegate,
    TKKeyboardViewDelegate,
    TKEmojiViewDelegate
>
@property (nonatomic, strong) UIView *backdropTint;
@property (nonatomic, strong) TKTopBar *topBar;
@property (nonatomic, strong) TKKeyboardView *keyboardView;
@property (nonatomic, strong) TKEmojiView *emojiView;
@property (nonatomic, strong) TKCandidateEngine *candidateEngine;
@property (nonatomic, strong) TKFocusMonitor *focusMonitor;
@property (nonatomic, strong) TKFloatingButtonController *floatingBtn;
@property (nonatomic, strong) id keyboardPanel;
@property (nonatomic, strong) id panelClipContainer;
@property (nonatomic, strong) id panelVisualEffectView;
@property (nonatomic, strong) id panelSceneContainer;
@property (nonatomic, strong) id statusItem;
@property (nonatomic, strong) id statusMenu;

@property (nonatomic, strong) TKInputSource *activeInputSource;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) TKLayoutStyle layoutStyle;
@property (nonatomic, assign) TKReturnDismissMode returnDismissMode;
@property (nonatomic, assign) TKFloatingButtonMode floatingButtonMode;
@property (nonatomic, copy, nullable) NSString *focusedFieldRole;
@property (nonatomic, assign) BOOL secureFieldActive;
@property (nonatomic, assign) BOOL keyboardShown;
@property (nonatomic, assign) BOOL emojiShown;
@property (nonatomic, assign) BOOL manuallyPinned;
@property (nonatomic, assign) BOOL fullWidth;
@property (nonatomic, assign) BOOL rotationLocked;
@property (nonatomic, assign) int rotLockNotifyToken;
@property (nonatomic, assign) BOOL panelReady;
@property (nonatomic, assign) uint64_t animGeneration;
@property (nonatomic, assign) CGRect currentKeyboardRect;

- (void)onSystemAppearanceChanged;
- (void)onScreenParametersChanged;
- (void)onSystemInputSourceChanged;
- (void)onEnabledInputSourcesChanged;
- (void)handleAppReopen;
- (void)handleReopenAppleEvent:(id)event withReplyEvent:(id)reply;
@end

static __weak TKKeyboardHostVC *g_sharedHostVC = nil;

@implementation TKKeyboardHostVC

- (void)viewDidLoad {
    [super viewDidLoad];
    g_sharedHostVC = self;
    _layoutStyle = g_initialLayoutStyle;
    _returnDismissMode = g_initialReturnMode;
    _floatingButtonMode = g_initialFloatingBtnMode;
    _fullWidth = g_initialFullWidth;
    TKTriggerMode startTriggerMode = g_initialTriggerMode;

    if (!g_dumpPngPath.length) {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        if ([ud objectForKey:@"TKLayoutStyle"]) {
            NSInteger v = [ud integerForKey:@"TKLayoutStyle"];
            if (v >= TKLayoutStyleFull && v <= TKLayoutStyleCompact) _layoutStyle = (TKLayoutStyle)v;
        }
        if ([ud objectForKey:@"TKReturnDismissMode"]) {
            NSInteger v = [ud integerForKey:@"TKReturnDismissMode"];
            if (v >= TKReturnDismissSmart && v <= TKReturnDismissNever) _returnDismissMode = (TKReturnDismissMode)v;
        }
        if ([ud objectForKey:@"TKFloatingButtonMode"]) {
            NSInteger v = [ud integerForKey:@"TKFloatingButtonMode"];
            if (v >= TKFloatingButtonModeAutomatic && v <= TKFloatingButtonModeHidden) _floatingButtonMode = (TKFloatingButtonMode)v;
        }
        if ([ud objectForKey:@"TKFullWidth"]) {
            _fullWidth = [ud boolForKey:@"TKFullWidth"];
        }
        if ([ud objectForKey:@"TKTriggerMode"]) {
            NSInteger v = [ud integerForKey:@"TKTriggerMode"];
            if (v >= TKTriggerModeMouseAndTouch && v <= TKTriggerModeOff) startTriggerMode = (TKTriggerMode)v;
        }
    }
    _darkMode = system_is_dark_mode();
    self.activeInputSource = [[TKInputSources shared] currentSource];
    BOOL multiLang = ([[TKInputSources shared] enabledSources].count > 1);

    self.candidateEngine = [TKCandidateEngine new];
    [self syncCandidateEngineMode];

    self.view.backgroundColor = [UIColor clearColor];

    // Translucent glass tint over AppKit behind-window NSVisualEffectView
    self.backdropTint = [[UIView alloc] initWithFrame:self.view.bounds];
    self.backdropTint.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.backdropTint.layer.cornerRadius = 18.0;
    self.backdropTint.layer.cornerCurve = kCACornerCurveContinuous;
    self.backdropTint.layer.maskedCorners = kCALayerMinXMinYCorner | kCALayerMaxXMinYCorner;
    self.backdropTint.layer.masksToBounds = YES;
    self.backdropTint.layer.borderWidth = 0.75;
    [self.view addSubview:self.backdropTint];

    // Assistant & candidate bar (Undo/Redo/Paste | Live Candidates | [Lang] / Emoji / Dismiss)
    self.topBar = [[TKTopBar alloc] initWithFrame:CGRectMake(0, 0, 1200, 46)];
    self.topBar.delegate = self;
    self.topBar.darkMode = _darkMode;
    self.topBar.showLanguageButton = multiLang;
    self.topBar.languageBadge = self.activeInputSource.shortBadge;
    self.rotLockNotifyToken = -1;
    self.rotationLocked = [self readRotationLockedState];
    self.topBar.rotationLocked = self.rotationLocked;
    [self.view addSubview:self.topBar];

    if (!g_dumpPngPath.length) {
        __weak typeof(self) weakSelf = self;
        int tok = -1;
        if (notify_register_dispatch(kTKNotifyRotLock, &tok, dispatch_get_main_queue(), ^(int t) {
            (void)t;
            TKKeyboardHostVC *ss = weakSelf;
            if (!ss) return;
            BOOL locked = [ss readRotationLockedState];
            ss.rotationLocked = locked;
            ss.topBar.rotationLocked = locked;
        }) == NOTIFY_STATUS_OK) {
            self.rotLockNotifyToken = tok;
        }
    }

    // Unified native multi-touch keyboard view
    self.keyboardView = [[TKKeyboardView alloc] initWithFrame:CGRectZero];
    self.keyboardView.delegate = self;
    self.keyboardView.darkMode = _darkMode;
    self.keyboardView.layoutStyle = _layoutStyle;
    self.keyboardView.showGlobeKey = multiLang;
    self.keyboardView.languageBadge = self.activeInputSource.shortBadge;
    self.keyboardView.layoutVariant = self.activeInputSource.layoutVariant ?: @"QWERTY";
    [self.view addSubview:self.keyboardView];

    // Native EmojiFoundation Emoji picker drawer
    self.emojiView = [[TKEmojiView alloc] initWithFrame:CGRectZero];
    self.emojiView.delegate = self;
    self.emojiView.darkMode = _darkMode;
    self.emojiView.hidden = YES;
    [self.view addSubview:self.emojiView];

    self.focusMonitor = [TKFocusMonitor new];
    self.focusMonitor.triggerMode = startTriggerMode;
    self.focusMonitor.delegate = self;

    self.floatingBtn = [TKFloatingButtonController new];
    self.floatingBtn.delegate = self;

    Class dncCls = objc_getClass("NSDistributedNotificationCenter");
    if (dncCls) {
        id dnc = ((id (*)(id, SEL))objc_msgSend)(dncCls, sel_registerName("defaultCenter"));
        ((void (*)(id, SEL, id, SEL, id, id))objc_msgSend)(
            dnc, sel_registerName("addObserver:selector:name:object:"),
            self, sel_registerName("onSystemAppearanceChanged"),
            @"AppleInterfaceThemeChangedNotification", nil);
        ((void (*)(id, SEL, id, SEL, id, id))objc_msgSend)(
            dnc, sel_registerName("addObserver:selector:name:object:"),
            self, sel_registerName("onSystemInputSourceChanged"),
            @"com.apple.Carbon.TISNotifySelectedKeyboardInputSourceChanged", nil);
        ((void (*)(id, SEL, id, SEL, id, id))objc_msgSend)(
            dnc, sel_registerName("addObserver:selector:name:object:"),
            self, sel_registerName("onEnabledInputSourcesChanged"),
            @"com.apple.Carbon.TISNotifyEnabledKeyboardInputSourcesChanged", nil);
    }
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onScreenParametersChanged)
                                                 name:@"NSApplicationDidChangeScreenParametersNotification"
                                               object:nil];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.18 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self setupNonActivatingPanel];
    });
}

// ---------------------------------------------------------------------------
// Input Source & Candidate Engine Helpers
// ---------------------------------------------------------------------------

- (BOOL)isBuiltInMecabraPinyinSource:(TKInputSource *)src {
    if (!src) return NO;
    NSString *lowID = src.sourceID.lowercaseString;
    NSString *lowNm = src.localizedName.lowercaseString;
    return [lowID containsString:@"scim"] || [lowNm containsString:@"pinyin"] ||
           [lowID containsString:@"tcim.pinyin"] || [lowID containsString:@"shuangpin"];
}

- (void)syncCandidateEngineMode {
    TKInputSource *src = self.activeInputSource;
    if ([self isBuiltInMecabraPinyinSource:src]) {
        BOOL trad = [src.sourceID.lowercaseString containsString:@"tcim"] ||
                    [src.localizedName.lowercaseString containsString:@"traditional"];
        self.candidateEngine.mode = trad ? TKCandidateModePinyinTraditional : TKCandidateModePinyinSimplified;
        [[TKInputSources shared] selectSourceWithID:@"com.apple.keylayout.US"];
    } else if ([src.shortBadge isEqualToString:@"EN"] || [src.shortBadge isEqualToString:@"UK"]) {
        self.candidateEngine.mode = TKCandidateModeEnglish;
    } else {
        self.candidateEngine.mode = TKCandidateModeNone;
    }
    [self refreshTopBarCandidates];
}

- (void)refreshTopBarCandidates {
    BOOL isPinyin = (self.candidateEngine.mode == TKCandidateModePinyinSimplified ||
                     self.candidateEngine.mode == TKCandidateModePinyinTraditional);
    [self.topBar updateCandidates:self.candidateEngine.candidates
                  composingBuffer:self.candidateEngine.composingBuffer
                         isPinyin:isPinyin];
}

- (void)refreshMultipleInputSourceUI {
    BOOL multiLang = ([[TKInputSources shared] enabledSources].count > 1);
    self.topBar.showLanguageButton = multiLang;
    self.keyboardView.showGlobeKey = multiLang;
}

// ---------------------------------------------------------------------------
// Appearance & System Notifications
// ---------------------------------------------------------------------------

- (void)applySystemAppearance:(BOOL)dark {
    self.darkMode = dark;
    if (self.view.window) {
        self.view.window.overrideUserInterfaceStyle = dark ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight;
    }
    if (self.panelVisualEffectView) {
        Class nsAppCls = objc_getClass("NSAppearance");
        NSString *appName = dark ? @"NSAppearanceNameDarkAqua" : @"NSAppearanceNameAqua";
        id appearance = ((id (*)(id, SEL, id))objc_msgSend)(nsAppCls, sel_registerName("appearanceNamed:"), appName);
        if (appearance) {
            ((void (*)(id, SEL, id))objc_msgSend)(self.panelVisualEffectView, sel_registerName("setAppearance:"), appearance);
        }
        NSInteger mat = dark ? 13 : 11;
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(self.panelVisualEffectView, sel_registerName("setMaterial:"), mat);
    }

    if (dark) {
        self.backdropTint.backgroundColor = [UIColor colorWithRed:0.095 green:0.100 blue:0.115 alpha:0.72];
        self.backdropTint.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.14].CGColor;
    } else {
        self.backdropTint.backgroundColor = [UIColor colorWithRed:0.835 green:0.855 blue:0.885 alpha:0.76];
        self.backdropTint.layer.borderColor = [[UIColor blackColor] colorWithAlphaComponent:0.11].CGColor;
    }

    self.topBar.darkMode = dark;
    self.keyboardView.darkMode = dark;
    self.emojiView.darkMode = dark;
    self.floatingBtn.darkMode = dark;
}

- (void)onSystemAppearanceChanged {
    BOOL dark = system_is_dark_mode();
    if (dark != self.darkMode) {
        [self applySystemAppearance:dark];
    }
}

- (void)onSystemInputSourceChanged {
    [self syncFromSystemInputSourceIfNeeded];
}

- (void)onEnabledInputSourcesChanged {
    [self refreshMultipleInputSourceUI];
    [self syncFromSystemInputSourceIfNeeded];
}

- (void)syncFromSystemInputSourceIfNeeded {
    TKInputSource *live = [[TKInputSources shared] currentSource];
    if (!live || [live.sourceID isEqualToString:self.activeInputSource.sourceID]) return;
    if ([self isBuiltInMecabraPinyinSource:self.activeInputSource] &&
        [live.sourceID isEqualToString:@"com.apple.keylayout.US"]) {
        return;
    }
    self.activeInputSource = live;
    self.topBar.languageBadge = self.activeInputSource.shortBadge;
    self.keyboardView.languageBadge = self.activeInputSource.shortBadge;
    self.keyboardView.layoutVariant = self.activeInputSource.layoutVariant ?: @"QWERTY";
    [self syncCandidateEngineMode];
}

- (void)onScreenParametersChanged {
    if (!self.panelReady || !self.keyboardPanel) return;
    [self applyTargetPanelGeometry];
    [self.floatingBtn reclampToVisibleScreen];
}

// ---------------------------------------------------------------------------
// Floating Button Visibility Policy (Hardware Keyboard Aware)
// ---------------------------------------------------------------------------

- (void)updateFloatingButtonVisibilityAnimated:(BOOL)animated {
    if (g_dumpPngPath.length > 0) return;
    BOOL shouldShow = NO;
    switch (self.floatingButtonMode) {
        case TKFloatingButtonModeAutomatic:
            shouldShow = !self.focusMonitor.hardwareKeyboardConnected;
            break;
        case TKFloatingButtonModeAlways:
            shouldShow = YES;
            break;
        case TKFloatingButtonModeHidden:
            shouldShow = NO;
            break;
    }
    if (shouldShow) {
        [self.floatingBtn show];
        self.floatingBtn.keyboardVisible = self.keyboardShown;
    } else {
        [self.floatingBtn hideAnimated:animated];
    }
}

// ---------------------------------------------------------------------------
// Menu Bar Status Item & Finder/Spotlight Reopen Support
// ---------------------------------------------------------------------------

- (void)setupStatusBarItem {
    if (g_dumpPngPath.length > 0 || self.statusItem) return;
    Class sbCls = objc_getClass("NSStatusBar");
    Class menuCls = objc_getClass("NSMenu");
    if (!sbCls || !menuCls) return;

    id sysBar = ((id (*)(id, SEL))objc_msgSend)(sbCls, sel_registerName("systemStatusBar"));
    id item = ((id (*)(id, SEL, CGFloat))objc_msgSend)(sysBar, sel_registerName("statusItemWithLength:"), -1.0);
    if (!item) return;

    id btn = ((id (*)(id, SEL))objc_msgSend)(item, sel_registerName("button"));
    if (btn) {
        Class imgCls = objc_getClass("NSImage");
        id img = nil;
        if (imgCls && [imgCls respondsToSelector:sel_registerName("imageWithSystemSymbolName:accessibilityDescription:")]) {
            img = ((id (*)(id, SEL, id, id))objc_msgSend)(
                imgCls, sel_registerName("imageWithSystemSymbolName:accessibilityDescription:"),
                @"keyboard", @"Touch Keyboard");
        }
        if (img) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(img, sel_registerName("setTemplate:"), YES);
            ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setImage:"), img);
        } else {
            ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setTitle:"), @"⌨");
        }
        ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setToolTip:"), @"Touch Keyboard");
    }

    id menu = ((id (*)(id, SEL, id))objc_msgSend)([menuCls alloc], sel_registerName("initWithTitle:"), @"Keyboard");
    ((void (*)(id, SEL, id))objc_msgSend)(menu, sel_registerName("setDelegate:"), self);
    ((void (*)(id, SEL, id))objc_msgSend)(item, sel_registerName("setMenu:"), menu);
    self.statusMenu = menu;
    self.statusItem = item;
}

- (void)menuNeedsUpdate:(id)menu {
    if (menu == self.statusMenu) {
        [self.floatingBtn populateMenu:menu];
    }
}

- (void)handleAppReopen {
    if (!self.panelReady) return;
    // If the user previously hid the floating button, re-launching Keyboard.app from
    // Finder/Spotlight restores Automatic mode so the HUD is immediately reachable again.
    if (self.floatingButtonMode == TKFloatingButtonModeHidden) {
        [self floatingButtonDidSelectFloatingButtonMode:TKFloatingButtonModeAutomatic];
    } else {
        [self updateFloatingButtonVisibilityAnimated:YES];
    }
    if (!self.keyboardShown) {
        [self floatingButtonDidTapToggle:self.floatingBtn];
    }
}

- (void)handleReopenAppleEvent:(id)event withReplyEvent:(id)reply {
    (void)event; (void)reply;
    [self handleAppReopen];
}

// ---------------------------------------------------------------------------
// Non-Activating NSPanel + Behind-Window NSVisualEffectView
// ---------------------------------------------------------------------------

- (CGRect)computeKeyboardVisibleRect {
    NSArray *screens = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("screens"));
    id mainScr = screens.firstObject ?: ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
    CGRect sf = ((CGRect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("frame"));
    CGRect vf = ((CGRect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("visibleFrame"));

    BOOL is5Row = (self.layoutStyle != TKLayoutStyleCompact);
    CGFloat idealMacH = is5Row ? 378.0 : 326.0;
    CGFloat winW, winX, winY;

    if (g_dumpMacWidth > 300.0) {
        winW = g_dumpMacWidth;
        winX = sf.origin.x + (sf.size.width - winW) * 0.5;
        winY = vf.origin.y + 8.0;
    } else if (_fullWidth || sf.size.width <= 1450.0) {
        winW = sf.size.width;
        winX = sf.origin.x;
        winY = sf.origin.y;
    } else {
        winW = 1060.0;
        winX = sf.origin.x + (sf.size.width - winW) * 0.5;
        winY = vf.origin.y + 8.0;
    }
    return CGRectMake(winX, winY, winW, idealMacH);
}

- (void)applyTargetPanelGeometry {
    CGRect kbRect = [self computeKeyboardVisibleRect];
    self.currentKeyboardRect = kbRect;
    CGRect localBounds = CGRectMake(0, 0, kbRect.size.width, kbRect.size.height);
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setFrame:display:"), kbRect, YES);
    ((void (*)(id, SEL, CGRect))objc_msgSend)(self.panelClipContainer, sel_registerName("setFrame:"), localBounds);
    ((void (*)(id, SEL, CGRect))objc_msgSend)(self.panelVisualEffectView, sel_registerName("setFrame:"), localBounds);
    if (self.panelSceneContainer) {
        ((void (*)(id, SEL, CGRect))objc_msgSend)(self.panelSceneContainer, sel_registerName("setFrame:"), localBounds);
    }
    [self layoutChildViews];
}

- (void)layoutChildViews {
    CGFloat W = self.view.bounds.size.width;
    CGFloat H = self.view.bounds.size.height;
    if (W < 100.0 || H < 100.0) return;
    CGFloat barH = 46.0;
    self.backdropTint.frame = self.view.bounds;
    self.topBar.frame = CGRectMake(0, 0, W, barH);
    CGRect body = CGRectMake(0, barH, W, H - barH);
    self.keyboardView.frame = body;
    self.emojiView.frame = body;
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [self layoutChildViews];
}

- (void)setupNonActivatingPanel {
    id nsApp = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    NSArray *wins = ((id (*)(id, SEL))objc_msgSend)(nsApp, sel_registerName("windows"));
    id origWin = wins.firstObject;
    if (!origWin) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self setupNonActivatingPanel];
        });
        return;
    }

    CGRect kbRect = [self computeKeyboardVisibleRect];
    self.currentKeyboardRect = kbRect;
    CGRect panelFrame = kbRect;

    id sceneContainer = ((id (*)(id, SEL))objc_msgSend)(origWin, sel_registerName("contentView"));
    self.panelSceneContainer = sceneContainer;
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(origWin, sel_registerName("setFrame:display:"), kbRect, NO);
    ((void (*)(id, SEL, id))objc_msgSend)(origWin, sel_registerName("orderOut:"), nil);

    Class panelCls = get_or_register_keyboard_panel_class();
    self.keyboardPanel = ((id (*)(id, SEL, CGRect, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
        [panelCls alloc], sel_registerName("initWithContentRect:styleMask:backing:defer:"),
        panelFrame, (1 << 7), 2, NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setFloatingPanel:"), YES);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(self.keyboardPanel, sel_registerName("setLevel:"), 1500);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setHidesOnDeactivate:"), NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setOpaque:"), NO);
    // Window shadow disabled so a stationary panel shadow never flashes; soft shadow lives on the sliding glass layer.
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setHasShadow:"), NO);
    id clearColor = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSColor"), sel_registerName("clearColor"));
    ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("setBackgroundColor:"), clearColor);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(self.keyboardPanel, sel_registerName("setCollectionBehavior:"), (1 | 16 | 64 | 256));

    // Transparent clipping host view so the sliding visual-effect glass glides smoothly out from the bottom edge.
    Class nsViewCls = objc_getClass("NSView");
    id clipView = ((id (*)(id, SEL, CGRect))objc_msgSend)([nsViewCls alloc], sel_registerName("initWithFrame:"),
                                                          CGRectMake(0, 0, panelFrame.size.width, panelFrame.size.height));
    ((void (*)(id, SEL, BOOL))objc_msgSend)(clipView, sel_registerName("setWantsLayer:"), YES);
    CALayer *clipLayer = ((id (*)(id, SEL))objc_msgSend)(clipView, sel_registerName("layer"));
    clipLayer.backgroundColor = [UIColor clearColor].CGColor;
    clipLayer.masksToBounds = YES;
    self.panelClipContainer = clipView;

    CGRect vfxBounds = CGRectMake(0, 0, kbRect.size.width, kbRect.size.height);
    Class vfxCls = objc_getClass("NSVisualEffectView");
    id vfx = ((id (*)(id, SEL, CGRect))objc_msgSend)([vfxCls alloc], sel_registerName("initWithFrame:"), vfxBounds);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(vfx, sel_registerName("setBlendingMode:"), 0);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(vfx, sel_registerName("setState:"), 1);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(vfx, sel_registerName("setWantsLayer:"), YES);
    CALayer *vfxLayer = ((id (*)(id, SEL))objc_msgSend)(vfx, sel_registerName("layer"));
    vfxLayer.cornerRadius = 18.0;
    vfxLayer.cornerCurve = kCACornerCurveContinuous;
    vfxLayer.maskedCorners = kCALayerMinXMaxYCorner | kCALayerMaxXMaxYCorner;
    vfxLayer.masksToBounds = YES;
    self.panelVisualEffectView = vfx;

    ((void (*)(id, SEL, CGRect))objc_msgSend)(sceneContainer, sel_registerName("setFrame:"), vfxBounds);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(sceneContainer, sel_registerName("setAutoresizingMask:"), 18);
    ((void (*)(id, SEL, id))objc_msgSend)(vfx, sel_registerName("addSubview:"), sceneContainer);
    ((void (*)(id, SEL, id))objc_msgSend)(clipView, sel_registerName("addSubview:"), vfx);
    ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("setContentView:"), clipView);

    [self applySystemAppearance:system_is_dark_mode()];
    if (!g_showOnLaunch && !g_dumpPngPath.length) {
        // Keep the backing panel completely invisible while Catalyst warms up its scene
        // so there is zero visible flash on boot before orderOut:.
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        vfxLayer.transform = CATransform3DMakeTranslation(0, -kbRect.size.height, 0);
        [CATransaction commit];
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 0.0);
        ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), YES);
    }
    ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderFrontRegardless"), nil);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.18 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self layoutChildViews];
        if ([g_dumpPlane isEqualToString:@"numbers"]) {
            self.keyboardView.activePlane = TKKeyPlaneNumbers;
        } else if ([g_dumpPlane isEqualToString:@"symbols"]) {
            self.keyboardView.activePlane = TKKeyPlaneSymbols;
        } else if ([g_dumpPlane isEqualToString:@"emoji"]) {
            [self setEmojiDrawerVisible:YES];
        }
        [self.view layoutIfNeeded];
        if (g_dumpPressKey.length > 0) {
            [self.keyboardView simulatePressedKeyForDebug:g_dumpPressKey];
        }

        self.panelReady = YES;
        CALayer *sl = ((id (*)(id, SEL))objc_msgSend)(self.panelVisualEffectView, sel_registerName("layer"));
        if (!g_showOnLaunch) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            sl.transform = CATransform3DMakeTranslation(0, -kbRect.size.height, 0);
            [CATransaction commit];
            ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), YES);
            ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderOut:"), nil);
            ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 1.0);
            self.keyboardShown = NO;
        } else {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            sl.transform = CATransform3DIdentity;
            [CATransaction commit];
            ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 1.0);
            ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), NO);
            self.keyboardShown = YES;
            self.manuallyPinned = YES;
        }
        if (!g_dumpPngPath.length) {
            [self.focusMonitor start];
            [self setupStatusBarItem];
            [self updateFloatingButtonVisibilityAnimated:NO];
            Class aemCls = objc_getClass("NSAppleEventManager");
            if (aemCls) {
                id aem = ((id (*)(id, SEL))objc_msgSend)(aemCls, sel_registerName("sharedAppleEventManager"));
                ((void (*)(id, SEL, id, SEL, uint32_t, uint32_t))objc_msgSend)(
                    aem, sel_registerName("setEventHandler:andSelector:forEventClass:andEventID:"),
                    self, @selector(handleReopenAppleEvent:withReplyEvent:),
                    0x61657674u /* kCoreEventClass 'aevt' */, 0x72617070u /* kAEReopenApplication 'rapp' */);
            }
        }
        fprintf(stderr, "[TK] Ready! (AXTrusted=%d, PostEvent=%d, hwKbd=%d, theme=%s, lang=%s, style=%ld)\n",
                self.focusMonitor.accessibilityTrusted, CGPreflightPostEventAccess(),
                self.focusMonitor.hardwareKeyboardConnected,
                self.darkMode ? "Dark" : "Light",
                self.activeInputSource.localizedName.UTF8String, (long)self.layoutStyle);
        fflush(stderr);

        if (g_dumpPngPath.length > 0) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                UIGraphicsImageRendererFormat *fmt = [UIGraphicsImageRendererFormat defaultFormat];
                fmt.scale = 2.0;
                fmt.opaque = NO;
                UIGraphicsImageRenderer *r = [[UIGraphicsImageRenderer alloc] initWithSize:self.view.bounds.size format:fmt];
                UIImage *img = [r imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
                    (void)ctx;
                    UIColor *bg = self.darkMode
                        ? [UIColor colorWithRed:0.16 green:0.18 blue:0.22 alpha:1.0]
                        : [UIColor colorWithRed:0.86 green:0.88 blue:0.91 alpha:1.0];
                    [bg setFill];
                    UIRectFill(self.view.bounds);
                    [self.view drawViewHierarchyInRect:self.view.bounds afterScreenUpdates:YES];
                }];
                NSData *png = UIImagePNGRepresentation(img);
                BOOL ok = [png writeToFile:g_dumpPngPath atomically:YES];
                fprintf(stderr, "[TK] Dumped PNG (%lu bytes, ok=%d, bounds=%.1fx%.1f) -> %s\n",
                        (unsigned long)png.length, ok,
                        self.view.bounds.size.width, self.view.bounds.size.height,
                        g_dumpPngPath.UTF8String);
                fflush(stderr);
                exit(ok ? 0 : 1);
            });
        }
    });
}

// ---------------------------------------------------------------------------
// Show / Hide with Native Critically-Damped Spring Physics
// ---------------------------------------------------------------------------

- (void)animateSlidingGlassToOffsetY:(CGFloat)targetY
                           stiffness:(CGFloat)stiffness
                             damping:(CGFloat)damping
                          completion:(void (^ _Nullable)(void))completion {
    CALayer *layer = ((id (*)(id, SEL))objc_msgSend)(self.panelVisualEffectView, sel_registerName("layer"));
    if (!layer) {
        if (completion) completion();
        return;
    }
    CALayer *pres = layer.presentationLayer ?: layer;
    CGFloat fromY = pres.transform.m42;

    uint64_t gen = ++self.animGeneration;
    [layer removeAnimationForKey:@"tkSlideSpring"];

    CASpringAnimation *spring = [CASpringAnimation animationWithKeyPath:@"transform.translation.y"];
    spring.fromValue = @(fromY);
    spring.toValue = @(targetY);
    spring.mass = 1.0;
    spring.stiffness = stiffness;
    spring.damping = damping;
    spring.initialVelocity = 0.0;
    spring.duration = spring.settlingDuration;
    spring.fillMode = kCAFillModeBoth;
    spring.removedOnCompletion = YES;

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    layer.transform = CATransform3DMakeTranslation(0, targetY, 0);
    [CATransaction commit];

    [CATransaction begin];
    [CATransaction setCompletionBlock:^{
        if (self.animGeneration == gen && completion) {
            completion();
        }
    }];
    [layer addAnimation:spring forKey:@"tkSlideSpring"];
    [CATransaction commit];
}

- (void)showKeyboardAnimated:(BOOL)animated {
    if (!self.panelReady) return;
    BOOL dark = system_is_dark_mode();
    if (dark != self.darkMode) [self applySystemAppearance:dark];
    [self refreshMultipleInputSourceUI];
    [self syncFromSystemInputSourceIfNeeded];

    [self applyTargetPanelGeometry];
    CGFloat h = self.currentKeyboardRect.size.height;

    if (self.keyboardShown) {
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(self.keyboardPanel, sel_registerName("setLevel:"), 1500);
        ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderFrontRegardless"), nil);
        return;
    }

    self.keyboardShown = YES;
    self.floatingBtn.keyboardVisible = YES;
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(self.keyboardPanel, sel_registerName("setLevel:"), 1500);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), NO);
    ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 1.0);

    CALayer *layer = ((id (*)(id, SEL))objc_msgSend)(self.panelVisualEffectView, sel_registerName("layer"));
    if (animated) {
        // Ensure starting off-screen below bottom bezel before ordering front so zero flash occurs.
        if (![layer animationForKey:@"tkSlideSpring"]) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            layer.transform = CATransform3DMakeTranslation(0, -h, 0);
            [CATransaction commit];
        }
        ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderFrontRegardless"), nil);
        [self animateSlidingGlassToOffsetY:0.0 stiffness:330.0 damping:35.0 completion:nil];
    } else {
        self.animGeneration++;
        [layer removeAnimationForKey:@"tkSlideSpring"];
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        layer.transform = CATransform3DIdentity;
        [CATransaction commit];
        ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderFrontRegardless"), nil);
    }
}

- (void)hideKeyboardAnimated:(BOOL)animated {
    if (!self.panelReady || !self.keyboardShown) return;
    if (self.candidateEngine.isComposingPinyin) {
        NSString *raw = [self.candidateEngine commitRawComposingBuffer];
        if (raw.length) [TKInjector insertText:raw modifiers:0 preferVirtualKeycodes:NO];
    }
    [self.candidateEngine reset];
    [self refreshTopBarCandidates];

    self.keyboardShown = NO;
    self.manuallyPinned = NO;
    self.floatingBtn.keyboardVisible = NO;
    [self.keyboardView clearAllModifiers];
    [self setEmojiDrawerVisible:NO];
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), YES);

    CGFloat h = self.currentKeyboardRect.size.height > 10.0 ? self.currentKeyboardRect.size.height : 378.0;
    if (animated) {
        __weak typeof(self) ws = self;
        [self animateSlidingGlassToOffsetY:-h stiffness:420.0 damping:40.0 completion:^{
            TKKeyboardHostVC *ss = ws;
            if (ss && !ss.keyboardShown && ss.keyboardPanel) {
                ((void (*)(id, SEL, id))objc_msgSend)(ss.keyboardPanel, sel_registerName("orderOut:"), nil);
            }
        }];
    } else {
        CALayer *layer = ((id (*)(id, SEL))objc_msgSend)(self.panelVisualEffectView, sel_registerName("layer"));
        self.animGeneration++;
        [layer removeAnimationForKey:@"tkSlideSpring"];
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        layer.transform = CATransform3DMakeTranslation(0, -h, 0);
        [CATransaction commit];
        ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderOut:"), nil);
    }
}

- (void)setEmojiDrawerVisible:(BOOL)visible {
    if (visible) [self.keyboardView clearAllModifiers];
    self.emojiShown = visible;
    self.emojiView.hidden = !visible;
    self.keyboardView.hidden = visible;
    self.topBar.emojiActive = visible;
}

- (void)toggleEmojiPicker {
    [self setEmojiDrawerVisible:!self.emojiShown];
}

- (BOOL)shouldDismissOnReturn {
    if (self.returnDismissMode == TKReturnDismissAlways) return YES;
    if (self.returnDismissMode == TKReturnDismissNever)  return NO;
    return ([self.focusedFieldRole isEqualToString:@"AXTextField"] ||
            [self.focusedFieldRole isEqualToString:@"AXSearchField"] ||
            [self.focusedFieldRole isEqualToString:@"AXComboBox"]);
}

- (void)cycleLanguageSafely {
    if (self.emojiShown) [self setEmojiDrawerVisible:NO];
    if (self.keyboardView.activePlane != TKKeyPlaneLetters) {
        self.keyboardView.activePlane = TKKeyPlaneLetters;
    }
    if (self.candidateEngine.isComposingPinyin) {
        NSString *raw = [self.candidateEngine commitRawComposingBuffer];
        if (raw.length) [TKInjector insertText:raw modifiers:0 preferVirtualKeycodes:NO];
    }

    NSArray<TKInputSource *> *list = [[TKInputSources shared] enabledSources];
    if (list.count > 1) {
        NSUInteger idx = 0;
        for (NSUInteger i = 0; i < list.count; i++) {
            if ([list[i].sourceID isEqualToString:self.activeInputSource.sourceID]) {
                idx = (i + 1) % list.count;
                break;
            }
        }
        self.activeInputSource = list[idx];
    } else if (list.count == 1) {
        self.activeInputSource = list.firstObject;
    }

    if (![self isBuiltInMecabraPinyinSource:self.activeInputSource]) {
        [[TKInputSources shared] selectSourceWithID:self.activeInputSource.sourceID];
    }
    self.topBar.languageBadge = self.activeInputSource.shortBadge;
    self.keyboardView.languageBadge = self.activeInputSource.shortBadge;
    self.keyboardView.layoutVariant = self.activeInputSource.layoutVariant ?: @"QWERTY";
    [self syncCandidateEngineMode];
}

// ---------------------------------------------------------------------------
// TKKeyboardViewDelegate
// ---------------------------------------------------------------------------

- (void)keyboardViewDidInsertText:(NSString *)text modifiers:(CGEventFlags)modifiers preferVirtualKeycodes:(BOOL)preferVK {
    BOOL hasChord = (modifiers & (kCGEventFlagMaskCommand | kCGEventFlagMaskControl | kCGEventFlagMaskAlternate)) != 0;

    if (!self.secureFieldActive && !hasChord &&
        (self.candidateEngine.mode == TKCandidateModePinyinSimplified ||
         self.candidateEngine.mode == TKCandidateModePinyinTraditional)) {
        NSString *committed = nil;
        if ([self.candidateEngine handlePinyinCharacter:text committedOut:&committed]) {
            if (committed.length > 0) {
                [TKInjector insertText:committed modifiers:0 preferVirtualKeycodes:NO];
            }
            [self refreshTopBarCandidates];
            return;
        }
    }

    BOOL useVK = preferVK || hasChord ||
        (self.activeInputSource.usesVirtualKeycodes && ![self isBuiltInMecabraPinyinSource:self.activeInputSource]);
    [TKInjector insertText:text modifiers:modifiers preferVirtualKeycodes:useVK];

    if (!self.secureFieldActive && !hasChord && self.candidateEngine.mode == TKCandidateModeEnglish) {
        [self.candidateEngine trackEnglishCharacter:text];
        [self refreshTopBarCandidates];
    }
}

- (void)keyboardViewDidTapBackspaceWithModifiers:(CGEventFlags)modifiers {
    if (!self.secureFieldActive && modifiers == 0 && [self.candidateEngine handlePinyinBackspace]) {
        [self refreshTopBarCandidates];
        return;
    }
    [TKInjector deleteBackwardCount:1 modifiers:modifiers];
    if (!self.secureFieldActive && modifiers == 0 && self.candidateEngine.mode == TKCandidateModeEnglish) {
        [self.candidateEngine trackEnglishBackspace];
        [self refreshTopBarCandidates];
    }
}

- (void)keyboardViewDidTapEscapeWithModifiers:(CGEventFlags)modifiers {
    if (modifiers == 0 && self.candidateEngine.isComposingPinyin) {
        [self.candidateEngine reset];
        [self refreshTopBarCandidates];
        return;
    }
    [TKInjector sendEscapeWithModifiers:modifiers];
}

- (void)keyboardViewDidTapTabWithModifiers:(CGEventFlags)modifiers {
    [TKInjector sendVirtualKey:kTKKeyTab flags:modifiers];
}

- (void)keyboardViewDidTapReturnWithModifiers:(CGEventFlags)modifiers {
    if (modifiers == 0 && self.candidateEngine.isComposingPinyin) {
        NSString *raw = [self.candidateEngine commitRawComposingBuffer];
        if (raw.length) [TKInjector insertText:raw modifiers:0 preferVirtualKeycodes:NO];
        [self refreshTopBarCandidates];
        return;
    }
    [TKInjector sendVirtualKey:kTKKeyReturn flags:modifiers];
    if (modifiers == 0 && self.candidateEngine.mode == TKCandidateModeEnglish) {
        [self.candidateEngine trackEnglishCharacter:@"\n"];
        [self refreshTopBarCandidates];
    }
    if (modifiers == 0 && [self shouldDismissOnReturn]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(80 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
            [self hideKeyboardAnimated:YES];
        });
    }
}

- (void)keyboardViewDidTapSpaceWithModifiers:(CGEventFlags)modifiers {
    if (!self.secureFieldActive && modifiers == 0 && self.candidateEngine.isComposingPinyin) {
        NSString *committed = [self.candidateEngine selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL];
        if (committed.length > 0) {
            [TKInjector insertText:committed modifiers:0 preferVirtualKeycodes:NO];
        }
        [self refreshTopBarCandidates];
        return;
    }
    [TKInjector insertText:@" " modifiers:modifiers preferVirtualKeycodes:YES];
    if (!self.secureFieldActive && modifiers == 0 && self.candidateEngine.mode == TKCandidateModeEnglish) {
        [self.candidateEngine trackEnglishCharacter:@" "];
        [self refreshTopBarCandidates];
    }
}

- (void)keyboardViewDidTapArrowKeyCode:(CGKeyCode)keyCode modifiers:(CGEventFlags)modifiers {
    [TKInjector sendVirtualKey:keyCode flags:modifiers];
    if (self.candidateEngine.mode == TKCandidateModeEnglish) {
        [self.candidateEngine reset];
        [self refreshTopBarCandidates];
    }
}

- (void)keyboardViewDidTapGlobe       { [self cycleLanguageSafely]; }
- (void)keyboardViewDidLongPressGlobe { [self toggleEmojiPicker]; }
- (void)keyboardViewDidTapDismiss     { [self hideKeyboardAnimated:YES]; }

- (void)keyboardViewDidChangePlane:(TKKeyPlane)plane {
    (void)plane;
}

// ---------------------------------------------------------------------------
// TKTopBarDelegate
// ---------------------------------------------------------------------------

- (BOOL)readRotationLockedState {
    if (self.rotLockNotifyToken >= 0) {
        uint64_t state = 0;
        if (notify_get_state(self.rotLockNotifyToken, &state) == NOTIFY_STATUS_OK) {
            return (state & 1ULL) != 0;
        }
    }
    int tok = -1;
    if (notify_register_check(kTKNotifyRotLock, &tok) == NOTIFY_STATUS_OK) {
        uint64_t state = 0;
        uint32_t ok = notify_get_state(tok, &state);
        notify_cancel(tok);
        if (ok == NOTIFY_STATUS_OK) {
            return (state & 1ULL) != 0;
        }
    }
    struct stat st;
    return (stat(kTKRotLockFilePath, &st) == 0);
}

- (void)toggleRotationLock {
    BOOL nextLocked = ![self readRotationLockedState];
    self.rotationLocked = nextLocked;
    self.topBar.rotationLocked = nextLocked;
    notify_post(nextLocked ? kTKNotifyRotLockOn : kTKNotifyRotLockOff);
}

- (void)topBarDidTapUndo        { [TKInjector sendUndo]; }
- (void)topBarDidTapRedo        { [TKInjector sendRedo]; }
- (void)topBarDidTapPaste       { [TKInjector sendPaste]; }
- (void)topBarDidTapLanguage    { [self cycleLanguageSafely]; }
- (void)topBarDidTapRotationLock{ [self toggleRotationLock]; }
- (void)topBarDidTapEmoji       { [self toggleEmojiPicker]; }
- (void)topBarDidTapDismiss     { [self hideKeyboardAnimated:YES]; }

- (void)topBarDidSelectCandidateAtIndex:(NSUInteger)index {
    NSUInteger delCount = 0;
    NSString *text = [self.candidateEngine selectCandidateAtIndex:index deleteBeforeInsertOut:&delCount];
    if (delCount > 0) {
        [TKInjector deleteBackwardCount:delCount modifiers:0];
        usleep(8000);
    }
    if (text.length > 0) {
        [TKInjector insertText:text modifiers:0 preferVirtualKeycodes:NO];
    }
    [self refreshTopBarCandidates];
}

// ---------------------------------------------------------------------------
// TKEmojiViewDelegate
// ---------------------------------------------------------------------------

- (void)emojiView:(id)view didSelectEmoji:(NSString *)emoji {
    (void)view;
    [TKInjector insertText:emoji modifiers:0 preferVirtualKeycodes:NO];
}
- (void)emojiViewDidTapBackspace:(id)view {
    (void)view;
    [TKInjector deleteBackwardCount:1 modifiers:0];
}
- (void)emojiViewDidTapDismissToLetters:(id)view {
    (void)view;
    [self setEmojiDrawerVisible:NO];
}

// ---------------------------------------------------------------------------
// TKFocusMonitorDelegate
// ---------------------------------------------------------------------------

- (BOOL)focusMonitorShouldIgnoreCGPoint:(CGPoint)cgPoint {
    if ([self.floatingBtn containsCGPoint:cgPoint]) return YES;
    if (self.keyboardShown && self.keyboardPanel) {
        NSArray *screens = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("screens"));
        id primScr = screens.firstObject ?: ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
        CGRect sf = primScr ? ((CGRect (*)(id, SEL))objc_msgSend)(primScr, sel_registerName("frame")) : CGRectZero;
        CGPoint akPt = CGPointMake(cgPoint.x, sf.size.height - cgPoint.y);
        if (CGRectContainsPoint(self.currentKeyboardRect, akPt)) return YES;
    }
    return NO;
}

- (void)focusMonitorDidDetectField:(TKFocusedFieldInfo *)info triggeredByTouch:(BOOL)isTouch {
    if (self.focusMonitor.triggerMode == TKTriggerModeOff) return;
    if (info.isEditableTextField) {
        // Suppress automatic touch-keyboard presentation whenever a physical keyboard is
        // attached (Magic Keyboard, Logitech Combo Touch, USB/Bluetooth keyboard), unless
        // explicitly opted in via debug user defaults.
        BOOL allowWithHWKeyboard = [[NSUserDefaults standardUserDefaults] boolForKey:@"TKAllowAutoShowWithHardwareKeyboard"];
        if (self.focusMonitor.hardwareKeyboardConnected && !allowWithHWKeyboard) {
            return;
        }
        if (self.focusMonitor.triggerMode == TKTriggerModeTouchOnly && !isTouch) {
            return;
        }
        self.focusedFieldRole = info.role;
        self.secureFieldActive = info.isSecure;
        [self.candidateEngine reset];
        if (!info.isSecure && self.candidateEngine.mode == TKCandidateModeEnglish && info.contextText.length > 0) {
            [self.candidateEngine seedEnglishContext:info.contextText];
        }
        [self refreshTopBarCandidates];
        if (!self.keyboardShown) {
            self.manuallyPinned = NO;
            [self showKeyboardAnimated:YES];
        }
    } else {
        self.focusedFieldRole = info.role;
        self.secureFieldActive = NO;
        if (self.keyboardShown && !self.manuallyPinned) {
            [self hideKeyboardAnimated:YES];
        }
    }
}

- (void)focusMonitorDidDetectHardwareKeyPress {
    if (self.keyboardShown) {
        self.manuallyPinned = NO;
        [self hideKeyboardAnimated:YES];
    }
}

- (void)focusMonitor:(id)monitor didChangeHardwareKeyboardConnected:(BOOL)connected {
    (void)monitor;
    [self updateFloatingButtonVisibilityAnimated:YES];
    if (connected && self.keyboardShown && !self.manuallyPinned) {
        [self hideKeyboardAnimated:YES];
    } else if (!connected && !self.keyboardShown && self.focusMonitor.triggerMode != TKTriggerModeOff) {
        TKFocusedFieldInfo *info = [self.focusMonitor queryCurrentFocusedField];
        if (info.isEditableTextField) {
            self.focusedFieldRole = info.role;
            self.secureFieldActive = info.isSecure;
            [self.candidateEngine reset];
            if (!info.isSecure && self.candidateEngine.mode == TKCandidateModeEnglish && info.contextText.length > 0) {
                [self.candidateEngine seedEnglishContext:info.contextText];
            }
            [self refreshTopBarCandidates];
            self.manuallyPinned = NO;
            [self showKeyboardAnimated:YES];
        }
    }
}

// ---------------------------------------------------------------------------
// TKFloatingButtonDelegate
// ---------------------------------------------------------------------------

- (void)floatingButtonDidTapToggle:(id)sender {
    (void)sender;
    if (self.keyboardShown) {
        [self hideKeyboardAnimated:YES];
    } else {
        TKFocusedFieldInfo *info = [self.focusMonitor queryCurrentFocusedField];
        self.focusedFieldRole = info.role;
        self.secureFieldActive = info.isSecure;
        [self.candidateEngine reset];
        if (!info.isSecure && self.candidateEngine.mode == TKCandidateModeEnglish && info.contextText.length > 0) {
            [self.candidateEngine seedEnglishContext:info.contextText];
        }
        [self refreshTopBarCandidates];
        self.manuallyPinned = YES;
        [self showKeyboardAnimated:YES];
    }
}

- (void)floatingButtonDidTapEmoji:(id)sender {
    (void)sender;
    if (!self.keyboardShown) {
        self.manuallyPinned = YES;
        [self showKeyboardAnimated:YES];
    }
    [self setEmojiDrawerVisible:YES];
}

- (void)floatingButtonDidToggleRotationLock {
    [self toggleRotationLock];
}

- (void)floatingButtonDidSelectInputSourceID:(NSString *)sourceID {
    for (TKInputSource *s in [[TKInputSources shared] enabledSources]) {
        if ([s.sourceID isEqualToString:sourceID]) {
            self.activeInputSource = s;
            break;
        }
    }
    if (![self isBuiltInMecabraPinyinSource:self.activeInputSource]) {
        [[TKInputSources shared] selectSourceWithID:sourceID];
    }
    [self setEmojiDrawerVisible:NO];
    self.topBar.languageBadge = self.activeInputSource.shortBadge;
    self.keyboardView.languageBadge = self.activeInputSource.shortBadge;
    self.keyboardView.layoutVariant = self.activeInputSource.layoutVariant ?: @"QWERTY";
    [self syncCandidateEngineMode];
}

- (void)floatingButtonDidSelectTriggerMode:(TKTriggerMode)mode {
    self.focusMonitor.triggerMode = mode;
    [[NSUserDefaults standardUserDefaults] setInteger:(NSInteger)mode forKey:@"TKTriggerMode"];
}

- (void)floatingButtonDidSelectLayoutStyle:(TKLayoutStyle)style {
    self.layoutStyle = style;
    self.keyboardView.layoutStyle = style;
    [[NSUserDefaults standardUserDefaults] setInteger:(NSInteger)style forKey:@"TKLayoutStyle"];
    [self applyTargetPanelGeometry];
}

- (void)floatingButtonDidSelectReturnDismissMode:(TKReturnDismissMode)mode {
    self.returnDismissMode = mode;
    [[NSUserDefaults standardUserDefaults] setInteger:(NSInteger)mode forKey:@"TKReturnDismissMode"];
}

- (void)floatingButtonDidSelectFloatingButtonMode:(TKFloatingButtonMode)mode {
    self.floatingButtonMode = mode;
    [[NSUserDefaults standardUserDefaults] setInteger:(NSInteger)mode forKey:@"TKFloatingButtonMode"];
    [self updateFloatingButtonVisibilityAnimated:YES];
}

- (void)floatingButtonDidSelectFullWidth:(BOOL)fullWidth {
    self.fullWidth = fullWidth;
    [[NSUserDefaults standardUserDefaults] setBool:fullWidth forKey:@"TKFullWidth"];
    [self applyTargetPanelGeometry];
}

- (void)floatingButtonDidRequestQuit {
    [self.keyboardView clearAllModifiers];
    [self.focusMonitor stop];
    exit(0);
}

- (TKTriggerMode)currentTriggerMode                 { return self.focusMonitor.triggerMode; }
- (TKLayoutStyle)currentLayoutStyle                 { return self.layoutStyle; }
- (TKReturnDismissMode)currentReturnDismissMode     { return self.returnDismissMode; }
- (TKFloatingButtonMode)currentFloatingButtonMode   { return self.floatingButtonMode; }
- (BOOL)currentFullWidth                            { return self.fullWidth; }
- (BOOL)currentRotationLocked                       { return [self readRotationLockedState]; }
- (nullable NSString *)currentInputSourceID         { return self.activeInputSource.sourceID; }

@end

// ---------------------------------------------------------------------------
// Scene & App Delegates
// ---------------------------------------------------------------------------

@interface TKSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (strong, nonatomic) UIWindow *window;
@end

@implementation TKSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions {
    (void)session; (void)connectionOptions;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.backgroundColor = [UIColor clearColor];
    self.window.overrideUserInterfaceStyle = system_is_dark_mode() ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight;
    self.window.rootViewController = [TKKeyboardHostVC new];
    [self.window makeKeyAndVisible];
}
@end

@interface TKAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation TKAppDelegate
- (UISceneConfiguration *)application:(UIApplication *)application
configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession
                              options:(UISceneConnectionOptions *)options {
    (void)application; (void)options;
    UISceneConfiguration *cfg = [[UISceneConfiguration alloc] initWithName:@"Default Configuration"
                                                               sessionRole:connectingSceneSession.role];
    cfg.delegateClass = [TKSceneDelegate class];
    return cfg;
}

- (BOOL)applicationShouldHandleReopen:(id)sender hasVisibleWindows:(BOOL)flag {
    (void)sender; (void)flag;
    TKKeyboardHostVC *vc = g_sharedHostVC;
    if (vc && vc.panelReady) {
        [vc handleAppReopen];
    }
    return NO;
}
@end

static BOOL tk_catalyst_reopen(id self, SEL _cmd, id sender, BOOL flag) {
    (void)self; (void)_cmd; (void)sender; (void)flag;
    TKKeyboardHostVC *vc = g_sharedHostVC;
    if (vc && vc.panelReady) {
        [vc handleAppReopen];
    }
    return NO;
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        for (int i = 1; i < argc; i++) {
            NSString *arg = [NSString stringWithUTF8String:argv[i]];
            if ([arg isEqualToString:@"--trigger=touch"]) {
                g_initialTriggerMode = TKTriggerModeTouchOnly;
            } else if ([arg isEqualToString:@"--trigger=mouse"]) {
                g_initialTriggerMode = TKTriggerModeMouseAndTouch;
            } else if ([arg isEqualToString:@"--trigger=off"]) {
                g_initialTriggerMode = TKTriggerModeOff;
            } else if ([arg isEqualToString:@"--width=full"]) {
                g_initialFullWidth = YES;
            } else if ([arg isEqualToString:@"--width=centered"] || [arg isEqualToString:@"--width=tablet"]) {
                g_initialFullWidth = NO;
            } else if ([arg isEqualToString:@"--show"]) {
                g_showOnLaunch = YES;
            } else if ([arg isEqualToString:@"--layout=full"] || [arg isEqualToString:@"--layout=magic"]) {
                g_initialLayoutStyle = TKLayoutStyleFull;
            } else if ([arg isEqualToString:@"--layout=5row"]) {
                g_initialLayoutStyle = TKLayoutStyle5Row;
            } else if ([arg isEqualToString:@"--layout=compact"] || [arg isEqualToString:@"--layout=4row"]) {
                g_initialLayoutStyle = TKLayoutStyleCompact;
            } else if ([arg isEqualToString:@"--return-dismiss=smart"]) {
                g_initialReturnMode = TKReturnDismissSmart;
            } else if ([arg isEqualToString:@"--return-dismiss=always"]) {
                g_initialReturnMode = TKReturnDismissAlways;
            } else if ([arg isEqualToString:@"--return-dismiss=never"]) {
                g_initialReturnMode = TKReturnDismissNever;
            } else if ([arg isEqualToString:@"--floating-button=auto"]) {
                g_initialFloatingBtnMode = TKFloatingButtonModeAutomatic;
            } else if ([arg isEqualToString:@"--floating-button=always"]) {
                g_initialFloatingBtnMode = TKFloatingButtonModeAlways;
            } else if ([arg isEqualToString:@"--floating-button=hidden"]) {
                g_initialFloatingBtnMode = TKFloatingButtonModeHidden;
            } else if ([arg isEqualToString:@"--appearance=light"]) {
                g_forcedAppearance = 1;
            } else if ([arg isEqualToString:@"--appearance=dark"]) {
                g_forcedAppearance = 2;
            } else if ([arg hasPrefix:@"--dump-png="]) {
                g_dumpPngPath = [arg substringFromIndex:11];
                g_showOnLaunch = YES;
            } else if ([arg hasPrefix:@"--dump-width="]) {
                g_dumpMacWidth = [[arg substringFromIndex:13] doubleValue];
            } else if ([arg hasPrefix:@"--dump-plane="]) {
                g_dumpPlane = [arg substringFromIndex:13];
            } else if ([arg hasPrefix:@"--dump-press="]) {
                g_dumpPressKey = [arg substringFromIndex:13];
            }
        }
        swizzle(objc_getClass("UINSSceneView"), sel_registerName("acceptsFirstMouse:"), (IMP)ret_YES_1);
        swizzle(objc_getClass("UINSInputView"), sel_registerName("acceptsFirstMouse:"), (IMP)ret_YES_1);
        Class uinsDel = objc_getClass("UINSApplicationDelegate");
        if (uinsDel) {
            SEL reopenSel = sel_registerName("applicationShouldHandleReopen:hasVisibleWindows:");
            if (class_getInstanceMethod(uinsDel, reopenSel)) {
                swizzle(uinsDel, reopenSel, (IMP)tk_catalyst_reopen);
            } else {
                class_addMethod(uinsDel, reopenSel, (IMP)tk_catalyst_reopen, "B28@0:8@16B24");
            }
        }
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([TKAppDelegate class]));
    }
}
