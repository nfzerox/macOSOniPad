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
static CGRect panel_constrain_passthrough(id self, SEL _cmd, CGRect frameRect, id screen) {
    (void)self; (void)_cmd; (void)screen;
    return frameRect;
}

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
    class_addMethod(sub, sel_registerName("constrainFrameRect:toScreen:"),
                    (IMP)panel_constrain_passthrough,
                    "{CGRect={CGPoint=dd}{CGSize=dd}}56@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16@48");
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

/* Snap bounds for the screen nearest to appKitPt: full physical screen frame on
 * left, right, and bottom edges (so Dock/Stage Manager never trap the floating dot
 * away from an edge), keeping only the top edge below the menu bar. */
static CGRect screen_snap_bounds_for_point(CGPoint appKitPt) {
    NSArray *screens = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("screens"));
    id bestScr = nil;
    CGFloat bestDistSq = INFINITY;
    for (id scr in screens) {
        CGRect f = ((CGRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("frame"));
        if (CGRectContainsPoint(f, appKitPt)) {
            bestScr = scr;
            break;
        }
        CGFloat cx = fmin(fmax(appKitPt.x, CGRectGetMinX(f)), CGRectGetMaxX(f));
        CGFloat cy = fmin(fmax(appKitPt.y, CGRectGetMinY(f)), CGRectGetMaxY(f));
        CGFloat dx = appKitPt.x - cx, dy = appKitPt.y - cy;
        CGFloat d2 = dx * dx + dy * dy;
        if (d2 < bestDistSq) {
            bestDistSq = d2;
            bestScr = scr;
        }
    }
    if (!bestScr) {
        bestScr = screens.firstObject ?: ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
    }
    if (!bestScr) return CGRectMake(0, 0, 1024, 768);
    CGRect f  = ((CGRect (*)(id, SEL))objc_msgSend)(bestScr, sel_registerName("frame"));
    CGRect vf = ((CGRect (*)(id, SEL))objc_msgSend)(bestScr, sel_registerName("visibleFrame"));
    CGFloat topLimit = (vf.size.height > 0 && CGRectGetMaxY(vf) <= CGRectGetMaxY(f))
        ? CGRectGetMaxY(vf) : CGRectGetMaxY(f);
    CGFloat h = topLimit - f.origin.y;
    if (h < kButtonSize + 2.0 * kEdgeMargin) h = f.size.height;
    return CGRectMake(f.origin.x, f.origin.y, f.size.width, h);
}

/* Edge encoding: 0 = Left, 1 = Right, 2 = Bottom, 3 = Top */
static CGPoint origin_for_edge_fraction(CGRect b, NSInteger edge, CGFloat frac) {
    CGFloat minX = b.origin.x + kEdgeMargin;
    CGFloat maxX = fmax(minX, CGRectGetMaxX(b) - kButtonSize - kEdgeMargin);
    CGFloat minY = b.origin.y + kEdgeMargin;
    CGFloat maxY = fmax(minY, CGRectGetMaxY(b) - kButtonSize - kEdgeMargin);
    frac = fmin(fmax(frac, 0.0), 1.0);
    switch (edge) {
        case 0:  return CGPointMake(minX, minY + frac * (maxY - minY));
        case 1:  return CGPointMake(maxX, minY + frac * (maxY - minY));
        case 2:  return CGPointMake(minX + frac * (maxX - minX), minY);
        case 3:  return CGPointMake(minX + frac * (maxX - minX), maxY);
        default: return CGPointMake(maxX, minY + 0.35 * (maxY - minY));
    }
}

static CGPoint nearest_edge_origin(CGRect b, CGPoint curOrigin, NSInteger *outEdge, CGFloat *outFrac) {
    CGFloat minX = b.origin.x + kEdgeMargin;
    CGFloat maxX = fmax(minX, CGRectGetMaxX(b) - kButtonSize - kEdgeMargin);
    CGFloat minY = b.origin.y + kEdgeMargin;
    CGFloat maxY = fmax(minY, CGRectGetMaxY(b) - kButtonSize - kEdgeMargin);

    CGFloat cx = fmin(fmax(curOrigin.x, minX), maxX);
    CGFloat cy = fmin(fmax(curOrigin.y, minY), maxY);

    CGFloat dLeft   = cx - minX;
    CGFloat dRight  = maxX - cx;
    CGFloat dBottom = cy - minY;
    CGFloat dTop    = maxY - cy;

    NSInteger edge = 1;
    CGFloat frac = 0.35;
    CGPoint target = CGPointMake(cx, cy);
    CGFloat minDist = fmin(fmin(dLeft, dRight), fmin(dBottom, dTop));
    if (minDist == dLeft) {
        edge = 0;
        target.x = minX;
        frac = (maxY > minY) ? (cy - minY) / (maxY - minY) : 0.5;
    } else if (minDist == dRight) {
        edge = 1;
        target.x = maxX;
        frac = (maxY > minY) ? (cy - minY) / (maxY - minY) : 0.5;
    } else if (minDist == dBottom) {
        edge = 2;
        target.y = minY;
        frac = (maxX > minX) ? (cx - minX) / (maxX - minX) : 0.5;
    } else {
        edge = 3;
        target.y = maxY;
        frac = (maxX > minX) ? (cx - minX) / (maxX - minX) : 0.5;
    }
    if (outEdge) *outEdge = edge;
    if (outFrac) *outFrac = fmin(fmax(frac, 0.0), 1.0);
    return target;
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

    CGRect sb = screen_snap_bounds_for_point(CGPointZero);
    CGPoint initOrigin = origin_for_edge_fraction(sb, 1, 0.35);
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud objectForKey:@"TKFloatingButtonEdge"] && [ud objectForKey:@"TKFloatingButtonFraction"]) {
        NSInteger savedEdge = [ud integerForKey:@"TKFloatingButtonEdge"];
        CGFloat savedFrac = (CGFloat)[ud doubleForKey:@"TKFloatingButtonFraction"];
        initOrigin = origin_for_edge_fraction(sb, savedEdge, savedFrac);
    } else if ([ud objectForKey:@"TKFloatingButtonOriginX"] && [ud objectForKey:@"TKFloatingButtonOriginY"]) {
        CGFloat sx = (CGFloat)[ud doubleForKey:@"TKFloatingButtonOriginX"];
        CGFloat sy = (CGFloat)[ud doubleForKey:@"TKFloatingButtonOriginY"];
        CGRect ssb = screen_snap_bounds_for_point(CGPointMake(sx + kButtonSize * 0.5, sy + kButtonSize * 0.5));
        initOrigin = nearest_edge_origin(ssb, CGPointMake(sx, sy), NULL, NULL);
    }
    CGRect initFrame = CGRectMake(initOrigin.x, initOrigin.y, kButtonSize, kButtonSize);

    Class panelCls = get_or_register_button_panel_class();
    _panel = ((id (*)(id, SEL, CGRect, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
        [panelCls alloc], sel_registerName("initWithContentRect:styleMask:backing:defer:"),
        initFrame, (1 << 7), 2, NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setFloatingPanel:"), YES);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setMovable:"), NO);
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
    /* Cancel any in-flight snap animation cleanly at the current frame. */
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(_panel, sel_registerName("setFrame:display:"), pf, NO);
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
        CGPoint rawOrigin = CGPointMake(_dragStartOrigin.x + dx, _dragStartOrigin.y + dy);
        CGRect sb = screen_snap_bounds_for_point(CGPointMake(rawOrigin.x + kButtonSize * 0.5, rawOrigin.y + kButtonSize * 0.5));
        CGFloat minX = sb.origin.x + kEdgeMargin;
        CGFloat maxX = fmax(minX, CGRectGetMaxX(sb) - kButtonSize - kEdgeMargin);
        CGFloat minY = sb.origin.y + kEdgeMargin;
        CGFloat maxY = fmax(minY, CGRectGetMaxY(sb) - kButtonSize - kEdgeMargin);
        CGPoint clamped = CGPointMake(fmin(fmax(rawOrigin.x, minX), maxX),
                                      fmin(fmax(rawOrigin.y, minY), maxY));
        ((void (*)(id, SEL, CGPoint))objc_msgSend)(_panel, sel_registerName("setFrameOrigin:"), clamped);
    }
}

- (void)handleMouseUp:(id)nsEvent {
    (void)nsEvent;
    if (!_isDragging) return;
    _isDragging = NO;
    if (!_movedBeyondThresh) {
        [self.delegate floatingButtonDidTapToggle:self];
    } else {
        [self snapToNearestEdgeAnimated:YES];
    }
    [self bumpActiveAlpha];
}

- (void)snapToNearestEdgeAnimated:(BOOL)animated {
    if (!_panel) return;
    CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
    CGPoint center = CGPointMake(CGRectGetMidX(pf), CGRectGetMidY(pf));
    CGRect sb = screen_snap_bounds_for_point(center);

    NSInteger edge = 1;
    CGFloat frac = 0.35;
    CGPoint target = nearest_edge_origin(sb, pf.origin, &edge, &frac);
    CGRect targetFrame = CGRectMake(target.x, target.y, kButtonSize, kButtonSize);

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setInteger:edge forKey:@"TKFloatingButtonEdge"];
    [ud setDouble:(double)frac forKey:@"TKFloatingButtonFraction"];
    [ud setDouble:(double)target.x forKey:@"TKFloatingButtonOriginX"];
    [ud setDouble:(double)target.y forKey:@"TKFloatingButtonOriginY"];

    if (!animated) {
        ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(_panel, sel_registerName("setFrame:display:"), targetFrame, YES);
        return;
    }

    Class ctxCls = objc_getClass("NSAnimationContext");
    id panel = _panel;
    __weak typeof(self) ws = self;
    void (^changes)(id) = ^(id ctx) {
        ((void (*)(id, SEL, NSTimeInterval))objc_msgSend)(ctx, sel_registerName("setDuration:"), 0.22);
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, sel_registerName("setAllowsImplicitAnimation:"), YES);
        id animator = ((id (*)(id, SEL))objc_msgSend)(panel, sel_registerName("animator"));
        ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(animator, sel_registerName("setFrame:display:"), targetFrame, YES);
    };
    void (^done)(void) = ^{
        TKFloatingButtonController *ss = ws;
        if (ss && !ss->_isDragging && ss->_panel) {
            ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(ss->_panel, sel_registerName("setFrame:display:"), targetFrame, YES);
        }
    };
    ((void (*)(id, SEL, id, id))objc_msgSend)(ctxCls, sel_registerName("runAnimationGroup:completionHandler:"), changes, done);
}

- (void)snapToNearestEdge {
    [self snapToNearestEdgeAnimated:YES];
}

- (void)reclampToVisibleScreen {
    if (!_panel) return;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud objectForKey:@"TKFloatingButtonEdge"] && [ud objectForKey:@"TKFloatingButtonFraction"]) {
        CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
        CGRect sb = screen_snap_bounds_for_point(CGPointMake(CGRectGetMidX(pf), CGRectGetMidY(pf)));
        CGPoint target = origin_for_edge_fraction(sb, [ud integerForKey:@"TKFloatingButtonEdge"],
                                                  (CGFloat)[ud doubleForKey:@"TKFloatingButtonFraction"]);
        CGRect targetFrame = CGRectMake(target.x, target.y, kButtonSize, kButtonSize);
        ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(_panel, sel_registerName("setFrame:display:"), targetFrame, YES);
        return;
    }
    [self snapToNearestEdgeAnimated:NO];
}

// ---------------------------------------------------------------------------
// Context Menu (Clean Native Submenus)
// ---------------------------------------------------------------------------

- (void)menuToggleKeyboard:(id)sender { (void)sender; [self.delegate floatingButtonDidTapToggle:self]; }
- (void)menuOpenEmoji:(id)sender      { (void)sender; [self.delegate floatingButtonDidTapEmoji:self]; }
- (void)menuToggleRotLock:(id)sender  { (void)sender; [self.delegate floatingButtonDidToggleRotationLock]; }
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

- (void)populateMenu:(id)menu {
    Class miCls = objc_getClass("NSMenuItem");
    ((void (*)(id, SEL))objc_msgSend)(menu, sel_registerName("removeAllItems"));

    TKTriggerMode mode           = [self.delegate currentTriggerMode];
    TKLayoutStyle style          = [self.delegate currentLayoutStyle];
    TKReturnDismissMode retMode  = [self.delegate currentReturnDismissMode];
    TKFloatingButtonMode btnMode = [self.delegate currentFloatingButtonMode];
    BOOL fullW                   = [self.delegate currentFullWidth];
    BOOL rotLocked               = [self.delegate currentRotationLocked];

    void (^add)(id) = ^(id it) { ((void (*)(id, SEL, id))objc_msgSend)(menu, sel_registerName("addItem:"), it); };
    id (^sep)(void) = ^{ return ((id (*)(id, SEL))objc_msgSend)(miCls, sel_registerName("separatorItem")); };

    add(make_menu_item(_keyboardVisible ? @"Hide Keyboard" : @"Show Keyboard", @selector(menuToggleKeyboard:), self, NO, nil));
    add(make_menu_item(@"Emoji & Symbols", @selector(menuOpenEmoji:), self, NO, nil));
    add(make_menu_item(@"Lock Screen Rotation", @selector(menuToggleRotLock:), self, rotLocked, nil));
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
}

- (void)handleRightMouseDown:(id)nsEvent {
    [self bumpActiveAlpha];
    Class menuCls = objc_getClass("NSMenu");
    id menu = ((id (*)(id, SEL, id))objc_msgSend)([menuCls alloc], sel_registerName("initWithTitle:"), @"Keyboard");
    [self populateMenu:menu];
    ((void (*)(id, SEL, id, id, id))objc_msgSend)(
        menuCls, sel_registerName("popUpContextMenu:withEvent:forView:"), menu, nsEvent, _buttonView);
}

@end
