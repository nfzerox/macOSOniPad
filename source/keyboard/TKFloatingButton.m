#import "TKFloatingButton.h"
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <math.h>
#import <stdio.h>

static const CGFloat kButtonSize = 44.0;
static const CGFloat kEdgeMargin = 10.0;
static const CGFloat kDragThresh = 5.0;

static BOOL ret_NO(id self, SEL _cmd) { (void)self; (void)_cmd; return NO; }
static BOOL ret_YES_1(id self, SEL _cmd, id a) { (void)self; (void)_cmd; (void)a; return YES; }

@interface TKFloatingButtonController () {
    id _panel;
    id _vfx;
    id _buttonView;
    NSTimer *_idleTimer;
    BOOL _isDragging;
    BOOL _isShown;
    CGPoint _dragStartMouse;
    CGPoint _dragStartOrigin;
    BOOL _movedBeyondThresh;
}
- (void)handleMouseDown:(id)nsEvent;
- (void)handleMouseDragged:(id)nsEvent;
- (void)handleMouseUp:(id)nsEvent;
- (void)handleRightMouseDown:(id)nsEvent;
- (void)drawIconInRect:(CGRect)dirtyRect;
@end

static TKFloatingButtonController *g_btnCtrl = nil;

static void btn_mouseDown(id self, SEL _cmd, id ev)      { (void)self; (void)_cmd; [g_btnCtrl handleMouseDown:ev]; }
static void btn_mouseDragged(id self, SEL _cmd, id ev)   { (void)self; (void)_cmd; [g_btnCtrl handleMouseDragged:ev]; }
static void btn_mouseUp(id self, SEL _cmd, id ev)        { (void)self; (void)_cmd; [g_btnCtrl handleMouseUp:ev]; }
static void btn_rightMouseDown(id self, SEL _cmd, id ev) { (void)self; (void)_cmd; [g_btnCtrl handleRightMouseDown:ev]; }
static void btn_drawRect(id self, SEL _cmd, CGRect r)    { (void)self; (void)_cmd; [g_btnCtrl drawIconInRect:r]; }

static Class get_or_register_button_panel_class(void) {
    Class existing = objc_getClass("TKFloatingButtonPanel");
    if (existing) return existing;
    Class nsPanel = objc_getClass("NSPanel");
    Class sub = objc_allocateClassPair(nsPanel, "TKFloatingButtonPanel", 0);
    class_addMethod(sub, sel_registerName("canBecomeKeyWindow"), (IMP)ret_NO, "B16@0:8");
    class_addMethod(sub, sel_registerName("canBecomeMainWindow"), (IMP)ret_NO, "B16@0:8");
    objc_registerClassPair(sub);
    return sub;
}

static Class get_or_register_button_view_class(void) {
    Class existing = objc_getClass("TKFloatingButtonView");
    if (existing) return existing;
    Class nsView = objc_getClass("NSView");
    Class sub = objc_allocateClassPair(nsView, "TKFloatingButtonView", 0);
    class_addMethod(sub, sel_registerName("acceptsFirstMouse:"), (IMP)ret_YES_1, "B24@0:8@16");
    class_addMethod(sub, sel_registerName("mouseDown:"), (IMP)btn_mouseDown, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("mouseDragged:"), (IMP)btn_mouseDragged, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("mouseUp:"), (IMP)btn_mouseUp, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("rightMouseDown:"), (IMP)btn_rightMouseDown, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("drawRect:"), (IMP)btn_drawRect, "v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16");
    objc_registerClassPair(sub);
    return sub;
}

static CGRect primary_screen_frame(void) {
    NSArray *screens = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("screens"));
    id scr = screens.firstObject ?: ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
    return scr ? ((CGRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("frame")) : CGRectZero;
}

static CGRect screen_visible_frame_for_point(CGPoint appKitPt) {
    NSArray *screens = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("screens"));
    for (id scr in screens) {
        CGRect f = ((CGRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("frame"));
        if (CGRectContainsPoint(f, appKitPt)) {
            return ((CGRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("visibleFrame"));
        }
    }
    id mainScr = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
    return ((CGRect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("visibleFrame"));
}

@implementation TKFloatingButtonController

- (BOOL)isShown {
    return _isShown;
}

- (void)show {
    g_btnCtrl = self;
    _isShown = YES;
    if (_panel) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setIgnoresMouseEvents:"), NO);
        ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("orderFrontRegardless"), nil);
        [self bumpActiveAlpha];
        return;
    }

    CGRect vf = screen_visible_frame_for_point(CGPointZero);
    CGFloat initX = CGRectGetMaxX(vf) - kButtonSize - kEdgeMargin;
    CGFloat initY = vf.origin.y + vf.size.height * 0.35;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud objectForKey:@"TKFloatingButtonOriginX"] && [ud objectForKey:@"TKFloatingButtonOriginY"]) {
        CGFloat sx = (CGFloat)[ud doubleForKey:@"TKFloatingButtonOriginX"];
        CGFloat sy = (CGFloat)[ud doubleForKey:@"TKFloatingButtonOriginY"];
        CGRect svf = screen_visible_frame_for_point(CGPointMake(sx + kButtonSize * 0.5, sy + kButtonSize * 0.5));
        initX = fmin(fmax(sx, svf.origin.x + kEdgeMargin), CGRectGetMaxX(svf) - kButtonSize - kEdgeMargin);
        initY = fmin(fmax(sy, svf.origin.y + kEdgeMargin), CGRectGetMaxY(svf) - kButtonSize - kEdgeMargin);
    }
    CGRect initFrame = CGRectMake(initX, initY, kButtonSize, kButtonSize);

    Class panelCls = get_or_register_button_panel_class();
    _panel = ((id (*)(id, SEL, CGRect, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
        [panelCls alloc], sel_registerName("initWithContentRect:styleMask:backing:defer:"),
        initFrame, (1 << 7), 2, NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setFloatingPanel:"), YES);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(_panel, sel_registerName("setLevel:"), 1501);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setHidesOnDeactivate:"), NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setOpaque:"), NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setHasShadow:"), YES);
    id clearColor = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSColor"), sel_registerName("clearColor"));
    ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("setBackgroundColor:"), clearColor);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(_panel, sel_registerName("setCollectionBehavior:"), (1 | 16 | 64 | 256));

    // Clean single-circle frosted glass dot (no nested inner ring or double border)
    Class vfxCls = objc_getClass("NSVisualEffectView");
    _vfx = ((id (*)(id, SEL, CGRect))objc_msgSend)([vfxCls alloc], sel_registerName("initWithFrame:"),
                                                   CGRectMake(0, 0, kButtonSize, kButtonSize));
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(_vfx, sel_registerName("setBlendingMode:"), 0 /* BehindWindow */);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(_vfx, sel_registerName("setState:"), 1 /* Active */);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_vfx, sel_registerName("setWantsLayer:"), YES);
    CALayer *vfxLayer = ((id (*)(id, SEL))objc_msgSend)(_vfx, sel_registerName("layer"));
    vfxLayer.cornerRadius = kButtonSize * 0.5;
    vfxLayer.masksToBounds = YES;
    vfxLayer.borderWidth = 0.75;

    Class viewCls = get_or_register_button_view_class();
    _buttonView = ((id (*)(id, SEL, CGRect))objc_msgSend)([viewCls alloc], sel_registerName("initWithFrame:"),
                                                          CGRectMake(0, 0, kButtonSize, kButtonSize));
    ((void (*)(id, SEL, id))objc_msgSend)(_vfx, sel_registerName("addSubview:"), _buttonView);
    ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("setContentView:"), _vfx);
    [self applyTheme];
    ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("orderFrontRegardless"), nil);

    [self bumpActiveAlpha];
    fprintf(stderr, "[TKFloatingButton] Shown circular dot (%.0fx%.0f) @ (%.0f, %.0f)\n",
            kButtonSize, kButtonSize, initFrame.origin.x, initFrame.origin.y);
}

- (void)hideAnimated:(BOOL)animated {
    _isShown = NO;
    [_idleTimer invalidate];
    _idleTimer = nil;
    if (!_panel) return;
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setIgnoresMouseEvents:"), YES);
    if (!animated) {
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(_panel, sel_registerName("setAlphaValue:"), 0.0);
        ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("orderOut:"), nil);
        return;
    }
    Class ctxCls = objc_getClass("NSAnimationContext");
    id panel = _panel;
    __weak typeof(self) ws = self;
    void (^changes)(id) = ^(id ctx) {
        ((void (*)(id, SEL, NSTimeInterval))objc_msgSend)(ctx, sel_registerName("setDuration:"), 0.18);
        id animator = ((id (*)(id, SEL))objc_msgSend)(panel, sel_registerName("animator"));
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(animator, sel_registerName("setAlphaValue:"), 0.0);
    };
    void (^done)(void) = ^{
        TKFloatingButtonController *ss = ws;
        if (ss && !ss->_isShown && ss->_panel) {
            ((void (*)(id, SEL, id))objc_msgSend)(ss->_panel, sel_registerName("orderOut:"), nil);
        }
    };
    ((void (*)(id, SEL, id, id))objc_msgSend)(ctxCls, sel_registerName("runAnimationGroup:completionHandler:"), changes, done);
}

- (void)applyTheme {
    if (_vfx) {
        Class nsAppCls = objc_getClass("NSAppearance");
        NSString *appName = _darkMode ? @"NSAppearanceNameDarkAqua" : @"NSAppearanceNameAqua";
        id appearance = ((id (*)(id, SEL, id))objc_msgSend)(nsAppCls, sel_registerName("appearanceNamed:"), appName);
        if (appearance) {
            ((void (*)(id, SEL, id))objc_msgSend)(_vfx, sel_registerName("setAppearance:"), appearance);
        }
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(_vfx, sel_registerName("setMaterial:"), _darkMode ? 13 : 11);
        CALayer *vfxLayer = ((id (*)(id, SEL))objc_msgSend)(_vfx, sel_registerName("layer"));
        CGColorRef borderCol = _darkMode
            ? CGColorCreateGenericRGB(1.0, 1.0, 1.0, 0.22)
            : CGColorCreateGenericRGB(0.0, 0.0, 0.0, 0.14);
        vfxLayer.borderColor = borderCol;
        CGColorRelease(borderCol);
    }
    if (_buttonView) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(_buttonView, sel_registerName("setNeedsDisplay:"), YES);
    }
}

- (void)setDarkMode:(BOOL)darkMode {
    if (_darkMode == darkMode) return;
    _darkMode = darkMode;
    [self applyTheme];
}

- (void)setKeyboardVisible:(BOOL)keyboardVisible {
    _keyboardVisible = keyboardVisible;
    if (_buttonView) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(_buttonView, sel_registerName("setNeedsDisplay:"), YES);
    }
    if (_isShown) [self bumpActiveAlpha];
}

- (void)bumpActiveAlpha {
    [_idleTimer invalidate];
    if (!_isShown || !_panel) return;
    ((void (*)(id, SEL, CGFloat))objc_msgSend)(_panel, sel_registerName("setAlphaValue:"), 0.88);
    __weak typeof(self) weakSelf = self;
    _idleTimer = [NSTimer scheduledTimerWithTimeInterval:2.6 repeats:NO block:^(NSTimer * _Nonnull timer) {
        (void)timer;
        TKFloatingButtonController *strong = weakSelf;
        if (!strong || !strong->_isShown || !strong->_panel || strong->_isDragging) return;
        CGFloat idleAlpha = strong->_keyboardVisible ? 0.65 : 0.42;
        id animator = ((id (*)(id, SEL))objc_msgSend)(strong->_panel, sel_registerName("animator"));
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(animator, sel_registerName("setAlphaValue:"), idleAlpha);
    }];
}

- (BOOL)containsCGPoint:(CGPoint)cgPoint {
    if (!_isShown || !_panel) return NO;
    CGRect sf = primary_screen_frame();
    CGPoint akPt = CGPointMake(cgPoint.x, sf.size.height - cgPoint.y);
    CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
    return CGRectContainsPoint(CGRectInset(pf, -4, -4), akPt);
}

- (void)drawIconInRect:(CGRect)dirtyRect {
    (void)dirtyRect;
    id curCtx = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSGraphicsContext"), sel_registerName("currentContext"));
    CGContextRef ctx = ((CGContextRef (*)(id, SEL))objc_msgSend)(curCtx, sel_registerName("CGContext"));
    if (!ctx) return;

    CGContextSaveGState(ctx);
    CGContextSetAllowsAntialiasing(ctx, true);

    // Subtle solid tint inside the single outer circle (no inner ring/double border)
    CGFloat rgb = _darkMode ? 1.0 : 0.08;
    if (_keyboardVisible) {
        CGContextSetRGBFillColor(ctx, rgb, rgb, rgb, _darkMode ? 0.14 : 0.08);
        CGContextFillEllipseInRect(ctx, CGRectMake(0, 0, kButtonSize, kButtonSize));
    }

    // Minimal crisp vector keyboard glyph centered inside the 44x44 circle
    CGRect kbBody = CGRectMake(11.0, 14.5, 22.0, 15.0);
    CGPathRef kbPath = CGPathCreateWithRoundedRect(kbBody, 2.8, 2.8, NULL);
    CGContextSetRGBStrokeColor(ctx, rgb, rgb, rgb, _darkMode ? 0.92 : 0.86);
    CGContextSetLineWidth(ctx, 1.35);
    CGContextAddPath(ctx, kbPath);
    CGContextStrokePath(ctx);
    CGPathRelease(kbPath);

    CGContextSetRGBFillColor(ctx, rgb, rgb, rgb, _darkMode ? 0.92 : 0.86);
    for (int col = 0; col < 5; col++) {
        CGContextFillRect(ctx, CGRectMake(13.6 + col * 3.55, 24.4, 2.2, 2.1));
        CGContextFillRect(ctx, CGRectMake(13.6 + col * 3.55, 20.9, 2.2, 2.1));
    }
    CGContextFillRect(ctx, CGRectMake(16.2, 17.2, 11.6, 2.0));

    CGContextRestoreGState(ctx);
}

static CGPoint current_mouse_location_appkit(void) {
    return ((CGPoint (*)(id, SEL))objc_msgSend)(objc_getClass("NSEvent"), sel_registerName("mouseLocation"));
}

- (void)handleMouseDown:(id)nsEvent {
    (void)nsEvent;
    [self bumpActiveAlpha];
    _isDragging = YES;
    _movedBeyondThresh = NO;
    _dragStartMouse = current_mouse_location_appkit();
    CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
    _dragStartOrigin = pf.origin;
}

- (void)handleMouseDragged:(id)nsEvent {
    (void)nsEvent;
    if (!_isDragging) return;
    CGPoint cur = current_mouse_location_appkit();
    CGFloat dx = cur.x - _dragStartMouse.x;
    CGFloat dy = cur.y - _dragStartMouse.y;
    if (hypot(dx, dy) > kDragThresh) _movedBeyondThresh = YES;
    if (_movedBeyondThresh) {
        CGPoint newOrigin = CGPointMake(_dragStartOrigin.x + dx, _dragStartOrigin.y + dy);
        ((void (*)(id, SEL, CGPoint))objc_msgSend)(_panel, sel_registerName("setFrameOrigin:"), newOrigin);
    }
}

- (void)handleMouseUp:(id)nsEvent {
    (void)nsEvent;
    if (!_isDragging) return;
    _isDragging = NO;
    if (!_movedBeyondThresh) {
        [self.delegate floatingButtonDidTapToggle:self];
    } else {
        [self snapToNearestEdge];
    }
    [self bumpActiveAlpha];
}

- (void)snapToNearestEdge {
    CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
    CGPoint center = CGPointMake(CGRectGetMidX(pf), CGRectGetMidY(pf));
    CGRect vf = screen_visible_frame_for_point(center);

    CGFloat minX = vf.origin.x + kEdgeMargin;
    CGFloat maxX = CGRectGetMaxX(vf) - kButtonSize - kEdgeMargin;
    CGFloat minY = vf.origin.y + kEdgeMargin;
    CGFloat maxY = CGRectGetMaxY(vf) - kButtonSize - kEdgeMargin;

    CGFloat clampedX = fmin(fmax(pf.origin.x, minX), maxX);
    CGFloat clampedY = fmin(fmax(pf.origin.y, minY), maxY);

    CGFloat dLeft   = fabs(clampedX - minX);
    CGFloat dRight  = fabs(maxX - clampedX);
    CGFloat dBottom = fabs(clampedY - minY);
    CGFloat dTop    = fabs(maxY - clampedY);

    CGPoint target = CGPointMake(clampedX, clampedY);
    CGFloat minDist = fmin(fmin(dLeft, dRight), fmin(dBottom, dTop));
    if (minDist == dLeft)        target.x = minX;
    else if (minDist == dRight)  target.x = maxX;
    else if (minDist == dBottom) target.y = minY;
    else                         target.y = maxY;

    CGRect targetFrame = CGRectMake(target.x, target.y, kButtonSize, kButtonSize);
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setDouble:(double)target.x forKey:@"TKFloatingButtonOriginX"];
    [ud setDouble:(double)target.y forKey:@"TKFloatingButtonOriginY"];
    Class ctxCls = objc_getClass("NSAnimationContext");
    ((void (*)(id, SEL))objc_msgSend)(ctxCls, sel_registerName("beginGrouping"));
    id curCtx = ((id (*)(id, SEL))objc_msgSend)(ctxCls, sel_registerName("currentContext"));
    ((void (*)(id, SEL, double))objc_msgSend)(curCtx, sel_registerName("setDuration:"), 0.24);
    id animator = ((id (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("animator"));
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(animator, sel_registerName("setFrame:display:"), targetFrame, YES);
    ((void (*)(id, SEL))objc_msgSend)(ctxCls, sel_registerName("endGrouping"));
}

- (void)reclampToVisibleScreen {
    if (!_panel) return;
    [self snapToNearestEdge];
}

// ---------------------------------------------------------------------------
// Context Menu (Clean Native Submenus)
// ---------------------------------------------------------------------------

- (void)menuToggleKeyboard:(id)sender { (void)sender; [self.delegate floatingButtonDidTapToggle:self]; }
- (void)menuOpenEmoji:(id)sender      { (void)sender; [self.delegate floatingButtonDidTapEmoji:self]; }
- (void)menuSelectLang:(id)sender {
    NSString *sid = ((id (*)(id, SEL))objc_msgSend)(sender, sel_registerName("representedObject"));
    if (sid.length) [self.delegate floatingButtonDidSelectInputSourceID:sid];
}
- (void)menuModeTouch:(id)sender      { (void)sender; [self.delegate floatingButtonDidSelectTriggerMode:TKTriggerModeTouchOnly]; }
- (void)menuModeMouse:(id)sender      { (void)sender; [self.delegate floatingButtonDidSelectTriggerMode:TKTriggerModeMouseAndTouch]; }
- (void)menuModeOff:(id)sender        { (void)sender; [self.delegate floatingButtonDidSelectTriggerMode:TKTriggerModeOff]; }
- (void)menuLayoutFull:(id)sender     { (void)sender; [self.delegate floatingButtonDidSelectLayoutStyle:TKLayoutStyleFull]; }
- (void)menuLayout5Row:(id)sender     { (void)sender; [self.delegate floatingButtonDidSelectLayoutStyle:TKLayoutStyle5Row]; }
- (void)menuLayoutCompact:(id)sender  { (void)sender; [self.delegate floatingButtonDidSelectLayoutStyle:TKLayoutStyleCompact]; }
- (void)menuRetSmart:(id)sender       { (void)sender; [self.delegate floatingButtonDidSelectReturnDismissMode:TKReturnDismissSmart]; }
- (void)menuRetAlways:(id)sender      { (void)sender; [self.delegate floatingButtonDidSelectReturnDismissMode:TKReturnDismissAlways]; }
- (void)menuRetNever:(id)sender       { (void)sender; [self.delegate floatingButtonDidSelectReturnDismissMode:TKReturnDismissNever]; }
- (void)menuBtnAuto:(id)sender        { (void)sender; [self.delegate floatingButtonDidSelectFloatingButtonMode:TKFloatingButtonModeAutomatic]; }
- (void)menuBtnAlways:(id)sender      { (void)sender; [self.delegate floatingButtonDidSelectFloatingButtonMode:TKFloatingButtonModeAlways]; }
- (void)menuBtnHidden:(id)sender      { (void)sender; [self.delegate floatingButtonDidSelectFloatingButtonMode:TKFloatingButtonModeHidden]; }
- (void)menuWidthCentered:(id)sender  { (void)sender; [self.delegate floatingButtonDidSelectFullWidth:NO]; }
- (void)menuWidthFull:(id)sender      { (void)sender; [self.delegate floatingButtonDidSelectFullWidth:YES]; }
- (void)menuQuit:(id)sender           { (void)sender; [self.delegate floatingButtonDidRequestQuit]; }

static id make_menu_item(NSString *title, SEL action, id target, BOOL checked, id repObj) {
    Class miCls = objc_getClass("NSMenuItem");
    id item = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(
        [miCls alloc], sel_registerName("initWithTitle:action:keyEquivalent:"), title, action, @"");
    ((void (*)(id, SEL, id))objc_msgSend)(item, sel_registerName("setTarget:"), target);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(item, sel_registerName("setState:"), checked ? 1 : 0);
    if (repObj) ((void (*)(id, SEL, id))objc_msgSend)(item, sel_registerName("setRepresentedObject:"), repObj);
    return item;
}

static id make_submenu_item(NSString *title, NSArray *children) {
    Class menuCls = objc_getClass("NSMenu");
    Class miCls   = objc_getClass("NSMenuItem");
    id sub = ((id (*)(id, SEL, id))objc_msgSend)([menuCls alloc], sel_registerName("initWithTitle:"), title);
    for (id ch in children) {
        ((void (*)(id, SEL, id))objc_msgSend)(sub, sel_registerName("addItem:"), ch);
    }
    id item = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(
        [miCls alloc], sel_registerName("initWithTitle:action:keyEquivalent:"), title, NULL, @"");
    ((void (*)(id, SEL, id))objc_msgSend)(item, sel_registerName("setSubmenu:"), sub);
    return item;
}

- (void)handleRightMouseDown:(id)nsEvent {
    [self bumpActiveAlpha];
    Class menuCls = objc_getClass("NSMenu");
    Class miCls   = objc_getClass("NSMenuItem");
    id menu = ((id (*)(id, SEL, id))objc_msgSend)([menuCls alloc], sel_registerName("initWithTitle:"), @"Keyboard");

    TKTriggerMode mode           = [self.delegate currentTriggerMode];
    TKLayoutStyle style          = [self.delegate currentLayoutStyle];
    TKReturnDismissMode retMode  = [self.delegate currentReturnDismissMode];
    TKFloatingButtonMode btnMode = [self.delegate currentFloatingButtonMode];
    BOOL fullW                   = [self.delegate currentFullWidth];

    void (^add)(id) = ^(id it) { ((void (*)(id, SEL, id))objc_msgSend)(menu, sel_registerName("addItem:"), it); };
    id (^sep)(void) = ^{ return ((id (*)(id, SEL))objc_msgSend)(miCls, sel_registerName("separatorItem")); };

    add(make_menu_item(_keyboardVisible ? @"Hide Keyboard" : @"Show Keyboard", @selector(menuToggleKeyboard:), self, NO, nil));
    add(make_menu_item(@"Emoji & Symbols", @selector(menuOpenEmoji:), self, NO, nil));
    add(sep());

    // Input Source submenu (only shown when more than one keyboard input method is configured)
    NSArray<TKInputSource *> *sources = [[TKInputSources shared] enabledSources];
    if (sources.count > 1) {
        NSString *activeID = [self.delegate currentInputSourceID] ?: [[TKInputSources shared] currentSource].sourceID;
        NSMutableArray *langItems = [NSMutableArray arrayWithCapacity:sources.count];
        for (TKInputSource *src in sources) {
            [langItems addObject:make_menu_item(src.localizedName, @selector(menuSelectLang:), self,
                                                [src.sourceID isEqualToString:activeID], src.sourceID)];
        }
        add(make_submenu_item(@"Input Source", langItems));
    }

    // Layout submenu
    add(make_submenu_item(@"Layout", @[
        make_menu_item(@"Full Keyboard", @selector(menuLayoutFull:), self, style == TKLayoutStyleFull, nil),
        make_menu_item(@"5-Row",         @selector(menuLayout5Row:), self, style == TKLayoutStyle5Row, nil),
        make_menu_item(@"Compact",       @selector(menuLayoutCompact:), self, style == TKLayoutStyleCompact, nil),
        sep(),
        make_menu_item(@"Centered",      @selector(menuWidthCentered:), self, !fullW, nil),
        make_menu_item(@"Full Width",    @selector(menuWidthFull:), self, fullW, nil),
    ]));

    // Floating Button submenu
    add(make_submenu_item(@"Floating Button", @[
        make_menu_item(@"Automatic",   @selector(menuBtnAuto:), self, btnMode == TKFloatingButtonModeAutomatic, nil),
        make_menu_item(@"Always Show", @selector(menuBtnAlways:), self, btnMode == TKFloatingButtonModeAlways, nil),
        make_menu_item(@"Hide",        @selector(menuBtnHidden:), self, btnMode == TKFloatingButtonModeHidden, nil),
    ]));

    // Auto-Show submenu
    add(make_submenu_item(@"Auto-Show", @[
        make_menu_item(@"On Touch",         @selector(menuModeTouch:), self, mode == TKTriggerModeTouchOnly, nil),
        make_menu_item(@"On Touch & Click", @selector(menuModeMouse:), self, mode == TKTriggerModeMouseAndTouch, nil),
        make_menu_item(@"Off",              @selector(menuModeOff:), self, mode == TKTriggerModeOff, nil),
    ]));

    // Dismiss on Return submenu
    add(make_submenu_item(@"Dismiss on Return", @[
        make_menu_item(@"Smart",  @selector(menuRetSmart:), self, retMode == TKReturnDismissSmart, nil),
        make_menu_item(@"Always", @selector(menuRetAlways:), self, retMode == TKReturnDismissAlways, nil),
        make_menu_item(@"Never",  @selector(menuRetNever:), self, retMode == TKReturnDismissNever, nil),
    ]));

    add(sep());
    add(make_menu_item(@"Quit Keyboard", @selector(menuQuit:), self, NO, nil));

    ((void (*)(id, SEL, id, id, id))objc_msgSend)(
        menuCls, sel_registerName("popUpContextMenu:withEvent:forView:"), menu, nsEvent, _buttonView);
}

@end
