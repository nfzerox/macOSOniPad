#import "TKKeyboardView.h"
#import "TKInjector.h"
#import <QuartzCore/QuartzCore.h>
#import <math.h>

typedef NS_ENUM(NSInteger, TKKeyKind) {
    TKKeyKindLetter,      // Single letter (a/A) — changes case with shift/caps
    TKKeyKindDual,        // Shifted top + unshifted bottom (! / 1, { / [, ~ / `)
    TKKeyKindCharSingle,  // Single non-letter symbol (in 123 / #+= planes)
    TKKeyKindSpace,       // Space bar
    TKKeyKindEscape,      // esc
    TKKeyKindDelete,      // ⌫ (auto-repeat)
    TKKeyKindTab,         // ⇥
    TKKeyKindCapsLock,    // • + ⇪
    TKKeyKindReturn,      // ⏎
    TKKeyKindShiftLeft,   // ⇧ left
    TKKeyKindShiftRight,  // ⇧ right
    TKKeyKindGlobe,       // 🌐 + lang badge
    TKKeyKindControl,     // ⌃ control
    TKKeyKindOptionLeft,  // ⌥ option (left)
    TKKeyKindOptionRight, // ⌥ option (right)
    TKKeyKindCommandLeft, // ⌘ command (left)
    TKKeyKindCommandRight,// ⌘ command (right)
    TKKeyKindArrowLeft,   // ◀
    TKKeyKindArrowUp,     // ▲ (half-height)
    TKKeyKindArrowDown,   // ▼ (half-height)
    TKKeyKindArrowRight,  // ▶
    TKKeyKindPlaneToggle, // 123 / ABC / #+=
    TKKeyKindDismiss,     // ⌨️ dismiss
};

typedef NS_ENUM(NSInteger, TKModState) {
    TKModOff    = 0,
    TKModSticky = 1, // One-shot for next key
    TKModLocked = 2, // Double-tapped locked
};

@interface TKKeySpec : NSObject
@property (nonatomic, assign) TKKeyKind kind;
@property (nonatomic, copy) NSString *primary;    // Unshifted char or bottom label
@property (nonatomic, copy) NSString *secondary;  // Shifted char or top symbol
@property (nonatomic, assign) CGFloat weight;     // Relative width unit
@property (nonatomic, assign) CGKeyCode keyCode;  // Optional virtual keycode (arrows)
@property (nonatomic, assign) BOOL isStackedArrow;// Up/Down half-height pair slot
+ (instancetype)letter:(NSString *)ch weight:(CGFloat)w;
+ (instancetype)dualPrimary:(NSString *)p shifted:(NSString *)s weight:(CGFloat)w;
+ (instancetype)single:(NSString *)ch weight:(CGFloat)w;
+ (instancetype)special:(TKKeyKind)kind primary:(NSString *)p secondary:(NSString *)s weight:(CGFloat)w;
@end

@implementation TKKeySpec
+ (instancetype)letter:(NSString *)ch weight:(CGFloat)w {
    TKKeySpec *k = [TKKeySpec new];
    k.kind = TKKeyKindLetter;
    k.primary = ch;
    k.secondary = [ch uppercaseString];
    k.weight = w;
    return k;
}
+ (instancetype)dualPrimary:(NSString *)p shifted:(NSString *)s weight:(CGFloat)w {
    TKKeySpec *k = [TKKeySpec new];
    k.kind = TKKeyKindDual;
    k.primary = p;
    k.secondary = s;
    k.weight = w;
    return k;
}
+ (instancetype)single:(NSString *)ch weight:(CGFloat)w {
    TKKeySpec *k = [TKKeySpec new];
    k.kind = TKKeyKindCharSingle;
    k.primary = ch;
    k.secondary = ch;
    k.weight = w;
    return k;
}
+ (instancetype)special:(TKKeyKind)kind primary:(NSString *)p secondary:(NSString *)s weight:(CGFloat)w {
    TKKeySpec *k = [TKKeySpec new];
    k.kind = kind;
    k.primary = p ?: @"";
    k.secondary = s ?: @"";
    k.weight = w;
    return k;
}
@end

// ---------------------------------------------------------------------------
// Unified Native Liquid-Glass Keycap View
// ---------------------------------------------------------------------------

@interface TKKeyView : UIView
@property (nonatomic, strong) TKKeySpec *spec;
@property (nonatomic, strong) UIView *capView;
@property (nonatomic, strong) UILabel *primaryLabel;
@property (nonatomic, strong) UILabel *secondaryLabel;
@property (nonatomic, strong, nullable) UIImageView *iconView;
@property (nonatomic, strong, nullable) UIView *ledDot;
@property (nonatomic, strong, nullable) UIView *lockUnderline;

@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) BOOL pressed;
@property (nonatomic, assign) BOOL flicked;
@property (nonatomic, assign) BOOL shiftedDisplay;
@property (nonatomic, assign) TKModState modState;
@property (nonatomic, assign) BOOL isHalfHeight;
@property (nonatomic, copy) NSString *languageBadge;

- (instancetype)initWithSpec:(TKKeySpec *)spec;
- (void)applyVisualStateAnimated:(BOOL)animated;
@end

static inline CGFloat tk_clamp(CGFloat v, CGFloat lo, CGFloat hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

@implementation TKKeyView

- (BOOL)isCharacterStyle {
    switch (self.spec.kind) {
        case TKKeyKindLetter:
        case TKKeyKindDual:
        case TKKeyKindCharSingle:
        case TKKeyKindSpace:
            return YES;
        default:
            return NO;
    }
}

- (instancetype)initWithSpec:(TKKeySpec *)spec {
    self = [super initWithFrame:CGRectZero];
    if (self) {
        _spec = spec;
        _darkMode = YES;
        _languageBadge = @"EN";
        self.userInteractionEnabled = NO; // Parent TKKeyboardView handles full multi-touch
        self.backgroundColor = [UIColor clearColor];

        _capView = [[UIView alloc] initWithFrame:CGRectZero];
        _capView.userInteractionEnabled = NO;
        _capView.layer.cornerCurve = kCACornerCurveContinuous;
        _capView.layer.borderWidth = 0.5;
        _capView.layer.shadowColor = [UIColor blackColor].CGColor;
        _capView.layer.shadowOffset = CGSizeMake(0, 1.0);
        _capView.layer.shadowRadius = 0.5;
        [self addSubview:_capView];

        _primaryLabel = [UILabel new];
        _primaryLabel.userInteractionEnabled = NO;
        _primaryLabel.adjustsFontSizeToFitWidth = YES;
        _primaryLabel.minimumScaleFactor = 0.78;
        [_capView addSubview:_primaryLabel];

        _secondaryLabel = [UILabel new];
        _secondaryLabel.userInteractionEnabled = NO;
        _secondaryLabel.adjustsFontSizeToFitWidth = YES;
        _secondaryLabel.minimumScaleFactor = 0.80;
        [_capView addSubview:_secondaryLabel];

        [self configureSubviewsForKind];
    }
    return self;
}

- (void)configureSubviewsForKind {
    switch (self.spec.kind) {
        case TKKeyKindLetter:
        case TKKeyKindCharSingle:
            self.primaryLabel.textAlignment = NSTextAlignmentCenter;
            self.primaryLabel.text = self.spec.primary;
            self.secondaryLabel.hidden = YES;
            break;

        case TKKeyKindDual:
            self.primaryLabel.textAlignment = NSTextAlignmentCenter;
            self.primaryLabel.text = self.spec.primary;
            self.secondaryLabel.textAlignment = NSTextAlignmentCenter;
            self.secondaryLabel.text = self.spec.secondary;
            self.secondaryLabel.hidden = NO;
            break;

        case TKKeyKindSpace:
            self.primaryLabel.hidden = YES;
            self.secondaryLabel.hidden = YES;
            break;

        case TKKeyKindEscape:
        case TKKeyKindPlaneToggle:
            self.primaryLabel.textAlignment = NSTextAlignmentCenter;
            self.primaryLabel.text = self.spec.primary;
            self.secondaryLabel.hidden = YES;
            break;

        case TKKeyKindDelete:
        case TKKeyKindTab:
        case TKKeyKindReturn:
        case TKKeyKindShiftLeft:
        case TKKeyKindShiftRight:
        case TKKeyKindArrowLeft:
        case TKKeyKindArrowUp:
        case TKKeyKindArrowDown:
        case TKKeyKindArrowRight:
        case TKKeyKindDismiss:
            self.primaryLabel.hidden = YES;
            self.secondaryLabel.hidden = YES;
            self.iconView = [UIImageView new];
            self.iconView.contentMode = UIViewContentModeScaleAspectFit;
            self.iconView.userInteractionEnabled = NO;
            [self.capView addSubview:self.iconView];
            break;

        case TKKeyKindCapsLock:
            self.primaryLabel.hidden = YES;
            self.secondaryLabel.hidden = YES;
            self.iconView = [UIImageView new];
            self.iconView.contentMode = UIViewContentModeScaleAspectFit;
            self.iconView.userInteractionEnabled = NO;
            [self.capView addSubview:self.iconView];
            self.ledDot = [UIView new];
            self.ledDot.userInteractionEnabled = NO;
            [self.capView addSubview:self.ledDot];
            break;

        case TKKeyKindGlobe:
            self.primaryLabel.hidden = YES;
            self.secondaryLabel.hidden = NO;
            self.secondaryLabel.textAlignment = NSTextAlignmentRight;
            self.secondaryLabel.text = self.languageBadge;
            self.iconView = [UIImageView new];
            self.iconView.contentMode = UIViewContentModeScaleAspectFit;
            self.iconView.userInteractionEnabled = NO;
            [self.capView addSubview:self.iconView];
            break;

        case TKKeyKindControl:
        case TKKeyKindOptionLeft:
        case TKKeyKindCommandLeft:
            self.primaryLabel.textAlignment = NSTextAlignmentLeft;
            self.primaryLabel.text = self.spec.primary;
            self.secondaryLabel.textAlignment = NSTextAlignmentRight;
            self.secondaryLabel.text = self.spec.secondary;
            self.lockUnderline = [UIView new];
            self.lockUnderline.layer.cornerRadius = 1.25;
            self.lockUnderline.hidden = YES;
            [self.capView addSubview:self.lockUnderline];
            break;

        case TKKeyKindOptionRight:
        case TKKeyKindCommandRight:
            self.primaryLabel.textAlignment = NSTextAlignmentRight;
            self.primaryLabel.text = self.spec.primary;
            self.secondaryLabel.textAlignment = NSTextAlignmentLeft;
            self.secondaryLabel.text = self.spec.secondary;
            self.lockUnderline = [UIView new];
            self.lockUnderline.layer.cornerRadius = 1.25;
            self.lockUnderline.hidden = YES;
            [self.capView addSubview:self.lockUnderline];
            break;
    }
}

- (NSString *)symbolNameForCurrentState {
    BOOL active = (self.modState != TKModOff);
    switch (self.spec.kind) {
        case TKKeyKindDelete:     return @"delete.left";
        case TKKeyKindTab:        return @"arrow.right.to.line";
        case TKKeyKindReturn:     return @"return.left";
        case TKKeyKindShiftLeft:
        case TKKeyKindShiftRight:
            if (self.modState == TKModLocked) return @"capslock.fill";
            return active ? @"shift.fill" : @"shift";
        case TKKeyKindCapsLock:   return active ? @"capslock.fill" : @"capslock";
        case TKKeyKindGlobe:      return @"globe";
        case TKKeyKindArrowLeft:  return @"arrowtriangle.left.fill";
        case TKKeyKindArrowUp:    return @"arrowtriangle.up.fill";
        case TKKeyKindArrowDown:  return @"arrowtriangle.down.fill";
        case TKKeyKindArrowRight: return @"arrowtriangle.right.fill";
        case TKKeyKindDismiss:    return @"keyboard.chevron.compact.down";
        default:                  return nil;
    }
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat W = self.bounds.size.width;
    CGFloat H = self.bounds.size.height;
    if (W < 4 || H < 4) return;

    self.capView.bounds = CGRectMake(0, 0, W, H);
    self.capView.center = CGPointMake(W * 0.5, H * 0.5);
    CGFloat rad = self.isHalfHeight ? tk_clamp(H * 0.24, 6.0, 8.5) : tk_clamp(H * 0.165, 8.5, 11.5);
    self.capView.layer.cornerRadius = rad;

    switch (self.spec.kind) {
        case TKKeyKindLetter: {
            CGFloat fs = tk_clamp(H * 0.365, 21.0, 27.0);
            self.primaryLabel.font = [UIFont systemFontOfSize:fs weight:UIFontWeightRegular];
            self.primaryLabel.frame = CGRectMake(2, 0, W - 4, H - 1);
            break;
        }
        case TKKeyKindCharSingle: {
            CGFloat fs = tk_clamp(H * 0.35, 20.0, 26.0);
            self.primaryLabel.font = [UIFont systemFontOfSize:fs weight:UIFontWeightRegular];
            self.primaryLabel.frame = CGRectMake(2, 0, W - 4, H - 1);
            break;
        }
        case TKKeyKindDual: {
            CGFloat topFs = tk_clamp(H * 0.225, 13.5, 17.0);
            CGFloat botFs = tk_clamp(H * 0.295, 17.5, 22.0);
            self.secondaryLabel.font = [UIFont systemFontOfSize:topFs weight:UIFontWeightMedium];
            self.primaryLabel.font   = [UIFont systemFontOfSize:botFs weight:UIFontWeightRegular];
            self.secondaryLabel.frame = CGRectMake(3, floor(H * 0.09), W - 6, ceil(H * 0.34));
            self.primaryLabel.frame   = CGRectMake(3, floor(H * 0.49), W - 6, ceil(H * 0.42));
            break;
        }
        case TKKeyKindEscape:
        case TKKeyKindPlaneToggle: {
            CGFloat fs = tk_clamp(H * 0.24, 14.0, 17.0);
            self.primaryLabel.font = [UIFont systemFontOfSize:fs weight:UIFontWeightMedium];
            self.primaryLabel.frame = CGRectMake(4, 0, W - 8, H);
            break;
        }
        case TKKeyKindDelete:
        case TKKeyKindReturn:
        case TKKeyKindShiftRight: {
            CGFloat ico = tk_clamp(H * 0.34, 21.0, 26.0);
            CGFloat insetR = tk_clamp(W * 0.11, 13.0, 20.0);
            self.iconView.frame = CGRectMake(W - insetR - ico, floor((H - ico) * 0.5), ico, ico);
            break;
        }
        case TKKeyKindTab:
        case TKKeyKindShiftLeft: {
            CGFloat ico = tk_clamp(H * 0.34, 21.0, 26.0);
            CGFloat insetL = tk_clamp(W * 0.11, 13.0, 20.0);
            self.iconView.frame = CGRectMake(insetL, floor((H - ico) * 0.5), ico, ico);
            break;
        }
        case TKKeyKindCapsLock: {
            CGFloat led = 6.0;
            CGFloat insetL = tk_clamp(W * 0.10, 12.0, 16.0);
            self.ledDot.frame = CGRectMake(insetL, 10.0, led, led);
            self.ledDot.layer.cornerRadius = led * 0.5;
            CGFloat ico = tk_clamp(H * 0.33, 20.0, 25.0);
            self.iconView.frame = CGRectMake(insetL, H - ico - 11.0, ico, ico);
            break;
        }
        case TKKeyKindGlobe: {
            CGFloat padX = tk_clamp(W * 0.12, 7.0, 11.0);
            CGFloat ico = tk_clamp(H * 0.32, 18.0, 24.0);
            self.iconView.frame = CGRectMake(padX, H - ico - tk_clamp(H * 0.14, 6.0, 10.0), ico, ico);
            self.secondaryLabel.font = [UIFont systemFontOfSize:tk_clamp(H * 0.18, 11.0, 13.5) weight:UIFontWeightSemibold];
            CGFloat badgeW = MIN(30.0, MAX(18.0, W - 2.0 * padX));
            self.secondaryLabel.frame = CGRectMake(W - padX - badgeW, tk_clamp(H * 0.11, 5.0, 8.0), badgeW, 18.0);
            break;
        }
        case TKKeyKindControl:
        case TKKeyKindOptionLeft:
        case TKKeyKindCommandLeft:
        case TKKeyKindOptionRight:
        case TKKeyKindCommandRight: {
            CGFloat padX = tk_clamp(W * 0.10, 7.0, 11.0);
            CGFloat symFs = tk_clamp(H * 0.225, 14.0, 16.5);
            CGFloat txtFs = tk_clamp(H * 0.19, 12.0, 14.0);
            self.secondaryLabel.font = [UIFont systemFontOfSize:symFs weight:UIFontWeightRegular];
            self.primaryLabel.font   = [UIFont systemFontOfSize:txtFs weight:UIFontWeightRegular];
            self.secondaryLabel.frame = CGRectMake(padX, 7.0, W - 2 * padX, 20.0);
            self.primaryLabel.frame   = CGRectMake(padX, H - 25.0, W - 2 * padX, 19.0);
            if (self.lockUnderline) {
                self.lockUnderline.frame = CGRectMake(floor((W - 18.0) * 0.5), H - 4.5, 18.0, 2.5);
            }
            break;
        }
        case TKKeyKindArrowLeft:
        case TKKeyKindArrowRight: {
            CGFloat ico = tk_clamp(H * 0.21, 13.0, 16.0);
            self.iconView.frame = CGRectMake(floor((W - ico) * 0.5), floor((H - ico) * 0.5), ico, ico);
            break;
        }
        case TKKeyKindArrowUp:
        case TKKeyKindArrowDown: {
            CGFloat ico = tk_clamp(H * 0.36, 11.0, 14.0);
            self.iconView.frame = CGRectMake(floor((W - ico) * 0.5), floor((H - ico) * 0.5), ico, ico);
            break;
        }
        case TKKeyKindDismiss: {
            CGFloat ico = tk_clamp(H * 0.34, 21.0, 26.0);
            self.iconView.frame = CGRectMake(floor((W - ico) * 0.5), floor((H - ico) * 0.5), ico, ico);
            break;
        }
        case TKKeyKindSpace:
            break;
    }

    [self refreshIconImage];
    [self applyVisualStateAnimated:NO];
}

- (void)refreshIconImage {
    if (!self.iconView) return;
    NSString *name = [self symbolNameForCurrentState];
    if (!name.length) return;
    CGFloat H = self.bounds.size.height > 4 ? self.bounds.size.height : 64.0;
    BOOL isArrow = (self.spec.kind == TKKeyKindArrowLeft || self.spec.kind == TKKeyKindArrowRight ||
                    self.spec.kind == TKKeyKindArrowUp   || self.spec.kind == TKKeyKindArrowDown);
    CGFloat pt = isArrow
        ? (self.isHalfHeight ? tk_clamp(H * 0.34, 10.5, 13.0) : tk_clamp(H * 0.20, 12.0, 14.5))
        : tk_clamp(H * 0.30, 18.5, 22.5);
    UIImageSymbolWeight wt = isArrow ? UIImageSymbolWeightMedium : UIImageSymbolWeightRegular;
    UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration configurationWithPointSize:pt weight:wt];
    self.iconView.image = [UIImage systemImageNamed:name withConfiguration:cfg];
}

- (void)applyVisualStateAnimated:(BOOL)animated {
    BOOL isChar = [self isCharacterStyle];
    BOOL active = (self.modState != TKModOff);

    if (self.spec.kind == TKKeyKindLetter) {
        self.primaryLabel.text = self.shiftedDisplay ? self.spec.secondary : self.spec.primary;
    } else if (self.spec.kind == TKKeyKindGlobe) {
        self.secondaryLabel.text = self.languageBadge;
    }
    if (self.iconView) {
        [self refreshIconImage];
    }

    UIColor *bgColor = nil;
    UIColor *borderColor = nil;
    UIColor *inkColor = nil;
    UIColor *subInkColor = nil;
    float shadowOp = 0.0f;

    if (self.darkMode) {
        if (self.pressed) {
            bgColor = isChar
                ? [UIColor colorWithRed:0.43 green:0.44 blue:0.48 alpha:0.98]
                : [UIColor colorWithRed:0.34 green:0.35 blue:0.39 alpha:0.98];
            borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.24];
            inkColor = [UIColor whiteColor];
            subInkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.86];
            shadowOp = 0.14f;
        } else if (active) {
            bgColor = [UIColor colorWithRed:0.92 green:0.93 blue:0.95 alpha:0.98];
            borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.35];
            inkColor = [UIColor colorWithWhite:0.07 alpha:1.0];
            subInkColor = [UIColor colorWithWhite:0.15 alpha:1.0];
            shadowOp = 0.34f;
        } else if (isChar) {
            bgColor = [UIColor colorWithRed:0.270 green:0.275 blue:0.300 alpha:0.93];
            borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.11];
            inkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.97];
            subInkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.54];
            shadowOp = 0.44f;
        } else {
            bgColor = [UIColor colorWithRed:0.165 green:0.172 blue:0.192 alpha:0.93];
            borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.08];
            inkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.92];
            subInkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.78];
            shadowOp = 0.40f;
        }
    } else {
        if (self.pressed) {
            bgColor = isChar
                ? [UIColor colorWithRed:0.77 green:0.80 blue:0.845 alpha:0.98]
                : [UIColor colorWithWhite:0.99 alpha:0.98];
            borderColor = [[UIColor blackColor] colorWithAlphaComponent:0.10];
            inkColor = [UIColor blackColor];
            subInkColor = [[UIColor blackColor] colorWithAlphaComponent:0.75];
            shadowOp = 0.06f;
        } else if (active) {
            bgColor = [UIColor colorWithWhite:0.99 alpha:0.99];
            borderColor = [[UIColor blackColor] colorWithAlphaComponent:0.12];
            inkColor = [UIColor blackColor];
            subInkColor = [UIColor colorWithWhite:0.14 alpha:1.0];
            shadowOp = 0.22f;
        } else if (isChar) {
            bgColor = [UIColor colorWithWhite:0.99 alpha:0.96];
            borderColor = [[UIColor blackColor] colorWithAlphaComponent:0.06];
            inkColor = [UIColor colorWithWhite:0.06 alpha:1.0];
            subInkColor = [[UIColor blackColor] colorWithAlphaComponent:0.48];
            shadowOp = 0.22f;
        } else {
            bgColor = [UIColor colorWithRed:0.73 green:0.76 blue:0.805 alpha:0.82];
            borderColor = [[UIColor blackColor] colorWithAlphaComponent:0.07];
            inkColor = [UIColor colorWithWhite:0.08 alpha:1.0];
            subInkColor = [UIColor colorWithWhite:0.16 alpha:1.0];
            shadowOp = 0.20f;
        }
    }

    BOOL highlightSecondary = (self.spec.kind == TKKeyKindDual) && (self.shiftedDisplay || self.flicked);
    if (highlightSecondary) {
        UIColor *tmp = inkColor;
        inkColor = subInkColor;
        subInkColor = tmp;
    }

    CGAffineTransform targetTransform = self.pressed
        ? CGAffineTransformMakeScale(0.968, 0.968)
        : CGAffineTransformIdentity;
    BOOL isDualFlick = (self.spec.kind == TKKeyKindDual && self.flicked);
    CGFloat secDy = isDualFlick ? tk_clamp(self.bounds.size.height * 0.16, 8.0, 12.0) : 0.0;
    CGAffineTransform secTransform = isDualFlick
        ? CGAffineTransformConcat(CGAffineTransformMakeScale(1.26, 1.26), CGAffineTransformMakeTranslation(0, secDy))
        : CGAffineTransformIdentity;
    CGFloat priAlpha = isDualFlick ? 0.22 : 1.0;

    void (^apply)(void) = ^{
        self.capView.backgroundColor = bgColor;
        self.capView.layer.borderColor = borderColor.CGColor;
        self.capView.layer.shadowOpacity = shadowOp;
        self.capView.transform = targetTransform;
        self.primaryLabel.textColor = inkColor;
        self.primaryLabel.alpha = priAlpha;
        self.secondaryLabel.textColor = isDualFlick ? [UIColor systemBlueColor] : subInkColor;
        self.secondaryLabel.transform = secTransform;
        if (self.iconView) self.iconView.tintColor = inkColor;
        if (self.ledDot) {
            self.ledDot.backgroundColor = active
                ? [UIColor colorWithRed:0.16 green:0.82 blue:0.36 alpha:1.0]
                : (self.darkMode ? [[UIColor whiteColor] colorWithAlphaComponent:0.26]
                                 : [[UIColor blackColor] colorWithAlphaComponent:0.22]);
        }
        if (self.lockUnderline) {
            self.lockUnderline.hidden = (self.modState != TKModLocked);
            self.lockUnderline.backgroundColor = [UIColor systemBlueColor];
        }
    };

    if (animated) {
        [UIView animateWithDuration:(self.pressed ? 0.04 : 0.11)
                              delay:0
                            options:UIViewAnimationOptionAllowUserInteraction | UIViewAnimationOptionBeginFromCurrentState
                         animations:apply
                         completion:nil];
    } else {
        apply();
    }
}

@end

// ---------------------------------------------------------------------------
// TKKeyboardView — Full Unified Multi-Touch Touch Keyboard
// ---------------------------------------------------------------------------

@interface TKKeyboardView ()
@property (nonatomic, strong) NSMutableArray<NSMutableArray<TKKeyView *> *> *rows;
@property (nonatomic, strong) NSMutableArray<TKKeyView *> *allKeys;
@property (nonatomic, strong) TKKeyView *arrowUpView;
@property (nonatomic, strong) TKKeyView *arrowDownView;

@property (nonatomic, assign) TKModState shiftState;
@property (nonatomic, assign) TKModState capsState;
@property (nonatomic, assign) TKModState ctrlState;
@property (nonatomic, assign) TKModState optState;
@property (nonatomic, assign) TKModState cmdState;
@property (nonatomic, assign) NSTimeInterval lastShiftTap;
@property (nonatomic, assign) NSTimeInterval lastCtrlTap;
@property (nonatomic, assign) NSTimeInterval lastOptTap;
@property (nonatomic, assign) NSTimeInterval lastCmdTap;

@property (nonatomic, strong) NSMapTable<UITouch *, TKKeyView *> *activeTouches;
@property (nonatomic, strong) NSMapTable<UITouch *, NSValue *> *touchStartPoints;
@property (nonatomic, strong) NSMapTable<UITouch *, NSNumber *> *touchMaxDownDy;
@property (nonatomic, strong) NSMutableSet<TKKeyView *> *heldModifierKeys;
@property (nonatomic, strong) NSMutableSet<TKKeyView *> *usedHeldModifiers;
@property (nonatomic, strong, nullable) NSTimer *repeatTimer;
@property (nonatomic, weak, nullable) TKKeyView *repeatingKey;
@property (nonatomic, strong, nullable) NSTimer *longPressTimer;
@property (nonatomic, weak, nullable) TKKeyView *longPressKey;
@property (nonatomic, assign) BOOL longPressFired;
@end

@implementation TKKeyboardView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        self.multipleTouchEnabled = YES;
        _darkMode = YES;
        _layoutStyle = TKLayoutStyleFull;
        _activePlane = TKKeyPlaneLetters;
        _showGlobeKey = NO;
        _languageBadge = @"EN";
        _layoutVariant = @"QWERTY";
        _rows = [NSMutableArray array];
        _allKeys = [NSMutableArray array];
        _activeTouches = [NSMapTable strongToWeakObjectsMapTable];
        _touchStartPoints = [NSMapTable strongToStrongObjectsMapTable];
        _touchMaxDownDy = [NSMapTable strongToStrongObjectsMapTable];
        _heldModifierKeys = [NSMutableSet set];
        _usedHeldModifiers = [NSMutableSet set];
        [self rebuildKeys];
    }
    return self;
}

- (void)setDarkMode:(BOOL)darkMode {
    if (_darkMode == darkMode) return;
    _darkMode = darkMode;
    for (TKKeyView *kv in self.allKeys) {
        kv.darkMode = darkMode;
        [kv applyVisualStateAnimated:NO];
    }
}

- (void)setLayoutStyle:(TKLayoutStyle)layoutStyle {
    if (_layoutStyle == layoutStyle) return;
    _layoutStyle = layoutStyle;
    [self rebuildKeys];
}

- (void)setActivePlane:(TKKeyPlane)activePlane {
    if (_activePlane == activePlane) return;
    _activePlane = activePlane;
    [self rebuildKeys];
}

- (void)setShowGlobeKey:(BOOL)showGlobeKey {
    if (_showGlobeKey == showGlobeKey) return;
    _showGlobeKey = showGlobeKey;
    [self rebuildKeys];
}

- (void)setLanguageBadge:(NSString *)languageBadge {
    _languageBadge = [languageBadge copy] ?: @"EN";
    for (TKKeyView *kv in self.allKeys) {
        if (kv.spec.kind == TKKeyKindGlobe) {
            kv.languageBadge = _languageBadge;
            [kv applyVisualStateAnimated:NO];
        }
    }
}

- (void)setLayoutVariant:(NSString *)layoutVariant {
    NSString *v = layoutVariant.length ? layoutVariant : @"QWERTY";
    if ([_layoutVariant isEqualToString:v]) return;
    _layoutVariant = [v copy];
    if (self.activePlane == TKKeyPlaneLetters) {
        [self rebuildKeys];
    }
}

- (void)toggleNumbersPlane {
    self.activePlane = (self.activePlane == TKKeyPlaneLetters) ? TKKeyPlaneNumbers : TKKeyPlaneLetters;
    [self.delegate keyboardViewDidChangePlane:self.activePlane];
}

- (BOOL)isEffectiveShifted {
    if (self.shiftState != TKModOff) return YES;
    if (self.capsState != TKModOff) return YES;
    for (TKKeyView *kv in self.heldModifierKeys) {
        if (kv.spec.kind == TKKeyKindShiftLeft || kv.spec.kind == TKKeyKindShiftRight) return YES;
    }
    return NO;
}

- (BOOL)isPhysicalShiftActive {
    if (self.shiftState != TKModOff) return YES;
    for (TKKeyView *kv in self.heldModifierKeys) {
        if (kv.spec.kind == TKKeyKindShiftLeft || kv.spec.kind == TKKeyKindShiftRight) return YES;
    }
    return NO;
}

- (CGEventFlags)sustainedModifierFlags {
    CGEventFlags f = 0;
    if (self.ctrlState  == TKModLocked) f |= kCGEventFlagMaskControl;
    if (self.optState   == TKModLocked) f |= kCGEventFlagMaskAlternate;
    if (self.cmdState   == TKModLocked) f |= kCGEventFlagMaskCommand;
    if (self.shiftState == TKModLocked) f |= kCGEventFlagMaskShift;
    for (TKKeyView *kv in self.heldModifierKeys) {
        switch (kv.spec.kind) {
            case TKKeyKindControl:      f |= kCGEventFlagMaskControl; break;
            case TKKeyKindOptionLeft:
            case TKKeyKindOptionRight:  f |= kCGEventFlagMaskAlternate; break;
            case TKKeyKindCommandLeft:
            case TKKeyKindCommandRight: f |= kCGEventFlagMaskCommand; break;
            case TKKeyKindShiftLeft:
            case TKKeyKindShiftRight:   f |= kCGEventFlagMaskShift; break;
            default: break;
        }
    }
    return f;
}

- (CGEventFlags)activeModifierFlags {
    CGEventFlags f = [self sustainedModifierFlags];
    if (self.ctrlState != TKModOff) f |= kCGEventFlagMaskControl;
    if (self.optState  != TKModOff) f |= kCGEventFlagMaskAlternate;
    if (self.cmdState  != TKModOff) f |= kCGEventFlagMaskCommand;
    return f;
}

- (void)consumeOneShotModifiers {
    BOOL changed = NO;
    if (self.shiftState == TKModSticky) { self.shiftState = TKModOff; changed = YES; }
    if (self.ctrlState  == TKModSticky) { self.ctrlState  = TKModOff; changed = YES; }
    if (self.optState   == TKModSticky) { self.optState   = TKModOff; changed = YES; }
    if (self.cmdState   == TKModSticky) { self.cmdState   = TKModOff; changed = YES; }
    if (changed) [self syncAllKeyStates];
}

- (void)clearAllModifiers {
    [self stopTimers];
    [self.activeTouches removeAllObjects];
    [self.touchStartPoints removeAllObjects];
    [self.touchMaxDownDy removeAllObjects];
    for (TKKeyView *kv in self.allKeys) {
        if (kv.pressed || kv.flicked) {
            kv.pressed = NO;
            kv.flicked = NO;
            [kv applyVisualStateAnimated:NO];
        }
    }
    self.shiftState = TKModOff;
    self.ctrlState  = TKModOff;
    self.optState   = TKModOff;
    self.cmdState   = TKModOff;
    [self.heldModifierKeys removeAllObjects];
    [self.usedHeldModifiers removeAllObjects];
    [TKInjector syncHeldModifiers:0];
    [self syncAllKeyStates];
}

- (void)syncAllKeyStates {
    [TKInjector syncHeldModifiers:[self sustainedModifierFlags]];
    BOOL lettersShifted = [self isEffectiveShifted];
    BOOL dualShifted    = [self isPhysicalShiftActive];
    for (TKKeyView *kv in self.allKeys) {
        switch (kv.spec.kind) {
            case TKKeyKindLetter:
                kv.shiftedDisplay = lettersShifted;
                break;
            case TKKeyKindDual:
                kv.shiftedDisplay = dualShifted;
                break;
            case TKKeyKindShiftLeft:
            case TKKeyKindShiftRight:
                kv.modState = self.shiftState;
                break;
            case TKKeyKindCapsLock:
                kv.modState = self.capsState;
                break;
            case TKKeyKindControl:
                kv.modState = self.ctrlState;
                break;
            case TKKeyKindOptionLeft:
            case TKKeyKindOptionRight:
                kv.modState = self.optState;
                break;
            case TKKeyKindCommandLeft:
            case TKKeyKindCommandRight:
                kv.modState = self.cmdState;
                break;
            default:
                break;
        }
        [kv applyVisualStateAnimated:NO];
    }
}

// ---------------------------------------------------------------------------
// Keyplane Specification Builder
// ---------------------------------------------------------------------------

- (NSArray<NSArray<TKKeySpec *> *> *)buildSpecsForCurrentConfiguration {
    BOOL is4Row = (self.layoutStyle == TKLayoutStyleCompact);
    BOOL isFull = (self.layoutStyle == TKLayoutStyleFull);

    if (self.activePlane == TKKeyPlaneNumbers || self.activePlane == TKKeyPlaneSymbols) {
        BOOL sym = (self.activePlane == TKKeyPlaneSymbols);
        NSArray<TKKeySpec *> *r1 = @[
            [TKKeySpec single:sym ? @"[" : @"1" weight:1.0],
            [TKKeySpec single:sym ? @"]" : @"2" weight:1.0],
            [TKKeySpec single:sym ? @"{" : @"3" weight:1.0],
            [TKKeySpec single:sym ? @"}" : @"4" weight:1.0],
            [TKKeySpec single:sym ? @"#" : @"5" weight:1.0],
            [TKKeySpec single:sym ? @"%" : @"6" weight:1.0],
            [TKKeySpec single:sym ? @"^" : @"7" weight:1.0],
            [TKKeySpec single:sym ? @"*" : @"8" weight:1.0],
            [TKKeySpec single:sym ? @"+" : @"9" weight:1.0],
            [TKKeySpec single:sym ? @"=" : @"0" weight:1.0],
            [TKKeySpec special:TKKeyKindDelete primary:@"" secondary:@"" weight:1.45],
        ];
        NSArray<TKKeySpec *> *r2 = @[
            [TKKeySpec single:sym ? @"_" : @"-" weight:1.0],
            [TKKeySpec single:sym ? @"\\" : @"/" weight:1.0],
            [TKKeySpec single:sym ? @"|" : @":" weight:1.0],
            [TKKeySpec single:sym ? @"~" : @";" weight:1.0],
            [TKKeySpec single:sym ? @"<" : @"(" weight:1.0],
            [TKKeySpec single:sym ? @">" : @")" weight:1.0],
            [TKKeySpec single:sym ? @"€" : @"$" weight:1.0],
            [TKKeySpec single:sym ? @"£" : @"&" weight:1.0],
            [TKKeySpec single:sym ? @"¥" : @"@" weight:1.0],
            [TKKeySpec single:sym ? @"•" : @"\"" weight:1.0],
            [TKKeySpec special:TKKeyKindReturn primary:@"" secondary:@"" weight:1.45],
        ];
        NSString *swapLbl = sym ? @"123" : @"#+=";
        NSString *r3RightLbl = isFull ? @"ABC" : swapLbl;
        NSArray<TKKeySpec *> *r3 = @[
            [TKKeySpec special:TKKeyKindPlaneToggle primary:swapLbl secondary:@"" weight:1.55],
            [TKKeySpec single:@"." weight:1.0],
            [TKKeySpec single:@"," weight:1.0],
            [TKKeySpec single:@"?" weight:1.0],
            [TKKeySpec single:@"!" weight:1.0],
            [TKKeySpec single:@"'" weight:1.0],
            [TKKeySpec single:@"`" weight:1.0],
            [TKKeySpec single:@"…" weight:1.0],
            [TKKeySpec single:@"—" weight:1.0],
            [TKKeySpec special:TKKeyKindPlaneToggle primary:r3RightLbl secondary:@"" weight:1.90],
        ];
        NSArray<TKKeySpec *> *rBot = isFull
            ? [self buildFullBottomRowWithPlaneLabel:@"ABC"]
            : [self buildCompactBottomRowWithPlaneLabel:@"ABC"];
        if (is4Row) {
            return @[r1, r2, r3, rBot];
        }
        NSArray<TKKeySpec *> *r0 = @[
            [TKKeySpec special:TKKeyKindEscape primary:@"esc" secondary:@"" weight:1.15],
            [TKKeySpec single:@"§" weight:1.0],
            [TKKeySpec single:@"±" weight:1.0],
            [TKKeySpec single:@"°" weight:1.0],
            [TKKeySpec single:@"·" weight:1.0],
            [TKKeySpec single:@"×" weight:1.0],
            [TKKeySpec single:@"÷" weight:1.0],
            [TKKeySpec single:@"≤" weight:1.0],
            [TKKeySpec single:@"≥" weight:1.0],
            [TKKeySpec single:@"≠" weight:1.0],
            [TKKeySpec single:@"©" weight:1.0],
            [TKKeySpec single:@"™" weight:1.0],
            [TKKeySpec special:TKKeyKindPlaneToggle primary:@"ABC" secondary:@"" weight:1.60],
        ];
        return @[r0, r1, r2, r3, rBot];
    }

    // Letter layouts: US QWERTY (default), French AZERTY, German QWERTZ
    NSArray<NSString *> *rowQ = @[@"q",@"w",@"e",@"r",@"t",@"y",@"u",@"i",@"o",@"p"];
    NSArray<NSString *> *rowA = @[@"a",@"s",@"d",@"f",@"g",@"h",@"j",@"k",@"l"];
    NSArray<NSString *> *rowZ = @[@"z",@"x",@"c",@"v",@"b",@"n",@"m"];
    if ([self.layoutVariant isEqualToString:@"AZERTY"]) {
        rowQ = @[@"a",@"z",@"e",@"r",@"t",@"y",@"u",@"i",@"o",@"p"];
        rowA = @[@"q",@"s",@"d",@"f",@"g",@"h",@"j",@"k",@"l"];
        rowZ = @[@"w",@"x",@"c",@"v",@"b",@"n",@"m"];
    } else if ([self.layoutVariant isEqualToString:@"QWERTZ"]) {
        rowQ = @[@"q",@"w",@"e",@"r",@"t",@"z",@"u",@"i",@"o",@"p"];
        rowZ = @[@"y",@"x",@"c",@"v",@"b",@"n",@"m"];
    }

    if (is4Row) {
        NSMutableArray<TKKeySpec *> *r1 = [NSMutableArray array];
        for (NSString *c in rowQ) [r1 addObject:[TKKeySpec letter:c weight:1.0]];
        [r1 addObject:[TKKeySpec special:TKKeyKindDelete primary:@"" secondary:@"" weight:1.40]];

        NSMutableArray<TKKeySpec *> *r2 = [NSMutableArray array];
        for (NSString *c in rowA) [r2 addObject:[TKKeySpec letter:c weight:1.0]];
        [r2 addObject:[TKKeySpec special:TKKeyKindReturn primary:@"" secondary:@"" weight:1.75]];

        NSMutableArray<TKKeySpec *> *r3 = [NSMutableArray array];
        [r3 addObject:[TKKeySpec special:TKKeyKindShiftLeft primary:@"" secondary:@"" weight:1.25]];
        for (NSString *c in rowZ) [r3 addObject:[TKKeySpec letter:c weight:1.0]];
        [r3 addObject:[TKKeySpec dualPrimary:@"," shifted:@"!" weight:1.0]];
        [r3 addObject:[TKKeySpec dualPrimary:@"." shifted:@"?" weight:1.0]];
        [r3 addObject:[TKKeySpec special:TKKeyKindShiftRight primary:@"" secondary:@"" weight:1.25]];

        return @[r1, r2, r3, [self buildCompactBottomRowWithPlaneLabel:@"123"]];
    }

    // 5-Row Full ANSI Keyboard (balanced 14.50u grid)
    NSMutableArray<TKKeySpec *> *r1 = [NSMutableArray array];
    if (isFull) {
        [r1 addObject:[TKKeySpec special:TKKeyKindEscape primary:@"esc" secondary:@"" weight:1.00]];
        [r1 addObject:[TKKeySpec dualPrimary:@"`" shifted:@"~" weight:0.90]];
    } else {
        [r1 addObject:[TKKeySpec dualPrimary:@"`" shifted:@"~" weight:1.00]];
    }
    NSArray<NSArray<NSString *> *> *numPairs = @[
        @[@"1",@"!"], @[@"2",@"@"], @[@"3",@"#"], @[@"4",@"$"], @[@"5",@"%"], @[@"6",@"^"],
        @[@"7",@"&"], @[@"8",@"*"], @[@"9",@"("], @[@"0",@")"], @[@"-",@"_"], @[@"=",@"+"],
    ];
    CGFloat numW = isFull ? 0.90 : 0.96;
    for (NSArray<NSString *> *p in numPairs) {
        [r1 addObject:[TKKeySpec dualPrimary:p[0] shifted:p[1] weight:numW]];
    }
    [r1 addObject:[TKKeySpec special:TKKeyKindDelete primary:@"" secondary:@"" weight:(isFull ? 1.80 : 1.98)]];

    NSMutableArray<TKKeySpec *> *r2 = [NSMutableArray array];
    [r2 addObject:[TKKeySpec special:TKKeyKindTab primary:@"" secondary:@"" weight:1.50]];
    for (NSString *c in rowQ) [r2 addObject:[TKKeySpec letter:c weight:1.00]];
    [r2 addObject:[TKKeySpec dualPrimary:@"[" shifted:@"{" weight:1.00]];
    [r2 addObject:[TKKeySpec dualPrimary:@"]" shifted:@"}" weight:1.00]];
    [r2 addObject:[TKKeySpec dualPrimary:@"\\" shifted:@"|" weight:1.00]];

    NSMutableArray<TKKeySpec *> *r3 = [NSMutableArray array];
    [r3 addObject:[TKKeySpec special:TKKeyKindCapsLock primary:@"" secondary:@"" weight:1.75]];
    for (NSString *c in rowA) [r3 addObject:[TKKeySpec letter:c weight:1.00]];
    [r3 addObject:[TKKeySpec dualPrimary:@";" shifted:@":" weight:1.00]];
    [r3 addObject:[TKKeySpec dualPrimary:@"'" shifted:@"\"" weight:1.00]];
    [r3 addObject:[TKKeySpec special:TKKeyKindReturn primary:@"" secondary:@"" weight:1.75]];

    NSMutableArray<TKKeySpec *> *r4 = [NSMutableArray array];
    [r4 addObject:[TKKeySpec special:TKKeyKindShiftLeft primary:@"" secondary:@"" weight:2.25]];
    for (NSString *c in rowZ) [r4 addObject:[TKKeySpec letter:c weight:1.00]];
    [r4 addObject:[TKKeySpec dualPrimary:@"," shifted:@"<" weight:1.00]];
    [r4 addObject:[TKKeySpec dualPrimary:@"." shifted:@">" weight:1.00]];
    [r4 addObject:[TKKeySpec dualPrimary:@"/" shifted:@"?" weight:1.00]];
    [r4 addObject:[TKKeySpec special:TKKeyKindShiftRight primary:@"" secondary:@"" weight:2.25]];

    NSArray<TKKeySpec *> *r5 = isFull
        ? [self buildFullBottomRowWithPlaneLabel:@"123"]
        : [self buildCompactBottomRowWithPlaneLabel:@"123"];

    return @[r1, r2, r3, r4, r5];
}

- (NSArray<TKKeySpec *> *)buildFullBottomRowWithPlaneLabel:(NSString *)planeLbl {
    // Bottom row always places [123/ABC] immediately after [Globe] (or leftmost when Globe is hidden),
    // and keeps Hide Keyboard as the rightmost key. Total weight = 14.50u in both configurations.
    TKKeySpec *stacked = [TKKeySpec special:TKKeyKindArrowUp primary:@"" secondary:@"" weight:(self.showGlobeKey ? 0.88 : 0.90)];
    stacked.isStackedArrow = YES;
    stacked.keyCode = kTKKeyUpArrow;

    TKKeySpec *leftArr = [TKKeySpec special:TKKeyKindArrowLeft primary:@"" secondary:@"" weight:(self.showGlobeKey ? 0.88 : 0.90)];
    leftArr.keyCode = kTKKeyLeftArrow;
    TKKeySpec *rightArr = [TKKeySpec special:TKKeyKindArrowRight primary:@"" secondary:@"" weight:(self.showGlobeKey ? 0.88 : 0.90)];
    rightArr.keyCode = kTKKeyRightArrow;

    NSMutableArray<TKKeySpec *> *row = [NSMutableArray array];
    if (self.showGlobeKey) {
        [row addObject:[TKKeySpec special:TKKeyKindGlobe primary:@"" secondary:@"" weight:0.88]];
        [row addObject:[TKKeySpec special:TKKeyKindPlaneToggle primary:planeLbl secondary:@"" weight:0.92]];
        [row addObject:[TKKeySpec special:TKKeyKindControl primary:@"control" secondary:@"⌃" weight:0.98]];
        [row addObject:[TKKeySpec special:TKKeyKindOptionLeft primary:@"option" secondary:@"⌥" weight:0.98]];
        [row addObject:[TKKeySpec special:TKKeyKindCommandLeft primary:@"command" secondary:@"⌘" weight:1.16]];
        [row addObject:[TKKeySpec special:TKKeyKindSpace primary:@"" secondary:@"" weight:3.74]];
        [row addObject:[TKKeySpec special:TKKeyKindCommandRight primary:@"command" secondary:@"⌘" weight:1.16]];
        [row addObject:[TKKeySpec special:TKKeyKindOptionRight primary:@"option" secondary:@"⌥" weight:0.98]];
        [row addObject:leftArr];
        [row addObject:stacked];
        [row addObject:rightArr];
        [row addObject:[TKKeySpec special:TKKeyKindDismiss primary:@"" secondary:@"" weight:1.06]];
    } else {
        [row addObject:[TKKeySpec special:TKKeyKindPlaneToggle primary:planeLbl secondary:@"" weight:1.00]];
        [row addObject:[TKKeySpec special:TKKeyKindControl primary:@"control" secondary:@"⌃" weight:1.06]];
        [row addObject:[TKKeySpec special:TKKeyKindOptionLeft primary:@"option" secondary:@"⌥" weight:1.06]];
        [row addObject:[TKKeySpec special:TKKeyKindCommandLeft primary:@"command" secondary:@"⌘" weight:1.24]];
        [row addObject:[TKKeySpec special:TKKeyKindSpace primary:@"" secondary:@"" weight:4.10]];
        [row addObject:[TKKeySpec special:TKKeyKindCommandRight primary:@"command" secondary:@"⌘" weight:1.24]];
        [row addObject:[TKKeySpec special:TKKeyKindOptionRight primary:@"option" secondary:@"⌥" weight:1.06]];
        [row addObject:leftArr];
        [row addObject:stacked];
        [row addObject:rightArr];
        [row addObject:[TKKeySpec special:TKKeyKindDismiss primary:@"" secondary:@"" weight:1.04]];
    }
    return row;
}

- (NSArray<TKKeySpec *> *)buildCompactBottomRowWithPlaneLabel:(NSString *)lbl {
    NSMutableArray<TKKeySpec *> *row = [NSMutableArray array];
    if (self.showGlobeKey) {
        [row addObject:[TKKeySpec special:TKKeyKindGlobe primary:@"" secondary:@"" weight:1.35]];
        [row addObject:[TKKeySpec special:TKKeyKindPlaneToggle primary:lbl secondary:@"" weight:1.65]];
        [row addObject:[TKKeySpec special:TKKeyKindSpace primary:@"" secondary:@"" weight:8.50]];
        [row addObject:[TKKeySpec special:TKKeyKindPlaneToggle primary:lbl secondary:@"" weight:1.65]];
        [row addObject:[TKKeySpec special:TKKeyKindDismiss primary:@"" secondary:@"" weight:1.35]];
    } else {
        [row addObject:[TKKeySpec special:TKKeyKindPlaneToggle primary:lbl secondary:@"" weight:1.75]];
        [row addObject:[TKKeySpec special:TKKeyKindSpace primary:@"" secondary:@"" weight:9.65]];
        [row addObject:[TKKeySpec special:TKKeyKindPlaneToggle primary:lbl secondary:@"" weight:1.75]];
        [row addObject:[TKKeySpec special:TKKeyKindDismiss primary:@"" secondary:@"" weight:1.35]];
    }
    return row;
}

- (void)rebuildKeys {
    [self stopTimers];
    [self.activeTouches removeAllObjects];
    [self.touchStartPoints removeAllObjects];
    [self.touchMaxDownDy removeAllObjects];
    [self.heldModifierKeys removeAllObjects];
    for (TKKeyView *kv in self.allKeys) [kv removeFromSuperview];
    [self.rows removeAllObjects];
    [self.allKeys removeAllObjects];
    self.arrowUpView = nil;
    self.arrowDownView = nil;

    NSArray<NSArray<TKKeySpec *> *> *specRows = [self buildSpecsForCurrentConfiguration];
    for (NSArray<TKKeySpec *> *sr in specRows) {
        NSMutableArray<TKKeyView *> *rowViews = [NSMutableArray array];
        for (TKKeySpec *sp in sr) {
            TKKeyView *kv = [[TKKeyView alloc] initWithSpec:sp];
            kv.darkMode = self.darkMode;
            kv.languageBadge = self.languageBadge;
            if (sp.isStackedArrow) {
                kv.isHalfHeight = YES;
                self.arrowUpView = kv;

                TKKeySpec *downSp = [TKKeySpec special:TKKeyKindArrowDown primary:@"" secondary:@"" weight:sp.weight];
                downSp.keyCode = kTKKeyDownArrow;
                TKKeyView *dv = [[TKKeyView alloc] initWithSpec:downSp];
                dv.darkMode = self.darkMode;
                dv.isHalfHeight = YES;
                self.arrowDownView = dv;
                [self addSubview:dv];
                [self.allKeys addObject:dv];
            }
            [self addSubview:kv];
            [rowViews addObject:kv];
            [self.allKeys addObject:kv];
        }
        [self.rows addObject:rowViews];
    }
    [self syncAllKeyStates];
    [self setNeedsLayout];
}

// ---------------------------------------------------------------------------
// Pixel-Exact Grid Layout
// ---------------------------------------------------------------------------

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat W = self.bounds.size.width;
    CGFloat H = self.bounds.size.height;
    NSUInteger numRows = self.rows.count;
    if (W < 100 || H < 80 || numRows == 0) return;

    CGFloat padX   = tk_clamp(round(W * 0.0085), 9.0, 14.0);
    CGFloat padTop = tk_clamp(round(H * 0.022), 8.0, 12.0);
    CGFloat padBot = tk_clamp(round(H * 0.028), 10.0, 14.0);
    CGFloat gapX   = tk_clamp(round(W * 0.0068), 7.0, 10.5);
    CGFloat gapY   = tk_clamp(round(H * 0.022), 7.5, 11.0);

    CGFloat contentW = W - 2.0 * padX;
    CGFloat contentH = H - padTop - padBot - (CGFloat)(numRows - 1) * gapY;

    NSMutableArray<NSNumber *> *rowHeights = [NSMutableArray arrayWithCapacity:numRows];
    CGFloat totalWeightH = 0;
    for (NSUInteger r = 0; r < numRows; r++) {
        CGFloat rw = (numRows == 5 && r == 0) ? 0.88 : 1.03;
        totalWeightH += rw;
        [rowHeights addObject:@(rw)];
    }

    CGFloat y = padTop;
    for (NSUInteger r = 0; r < numRows; r++) {
        NSArray<TKKeyView *> *row = self.rows[r];
        CGFloat rowH = (r + 1 == numRows)
            ? (H - padBot - y)
            : round(contentH * ([rowHeights[r] doubleValue] / totalWeightH));

        CGFloat weightSum = 0;
        for (TKKeyView *kv in row) weightSum += kv.spec.weight;
        CGFloat availW = contentW - (CGFloat)(row.count - 1) * gapX;

        CGFloat x = padX;
        for (NSUInteger c = 0; c < row.count; c++) {
            TKKeyView *kv = row[c];
            CGFloat kw = (c + 1 == row.count)
                ? (padX + contentW - x)
                : round(availW * (kv.spec.weight / weightSum));

            if (kv.spec.isStackedArrow && self.arrowUpView == kv && self.arrowDownView) {
                CGFloat halfGap = tk_clamp(round(gapY * 0.56), 4.0, 6.0);
                CGFloat topH = floor((rowH - halfGap) * 0.5);
                CGFloat botH = rowH - topH - halfGap;
                self.arrowUpView.frame   = CGRectMake(x, y, kw, topH);
                self.arrowDownView.frame = CGRectMake(x, y + topH + halfGap, kw, botH);
            } else {
                kv.frame = CGRectMake(x, y, kw, rowH);
            }
            x += kw + gapX;
        }
        y += rowH + gapY;
    }
}

// ---------------------------------------------------------------------------
// True Multi-Touch Key Interaction + Key-Flick + Auto-Repeat + Long-Press
// ---------------------------------------------------------------------------

- (nullable TKKeyView *)keyAtPoint:(CGPoint)pt {
    for (TKKeyView *kv in self.allKeys) {
        if (!kv.hidden && CGRectContainsPoint(kv.frame, pt)) {
            return kv;
        }
    }
    TKKeyView *best = nil;
    CGFloat bestDist = 14.0;
    for (TKKeyView *kv in self.allKeys) {
        if (kv.hidden) continue;
        CGRect f = kv.frame;
        CGFloat dx = (pt.x < CGRectGetMinX(f)) ? (CGRectGetMinX(f) - pt.x)
                   : ((pt.x > CGRectGetMaxX(f)) ? (pt.x - CGRectGetMaxX(f)) : 0.0);
        CGFloat dy = (pt.y < CGRectGetMinY(f)) ? (CGRectGetMinY(f) - pt.y)
                   : ((pt.y > CGRectGetMaxY(f)) ? (pt.y - CGRectGetMaxY(f)) : 0.0);
        CGFloat d = hypot(dx, dy);
        if (d < bestDist) {
            bestDist = d;
            best = kv;
        }
    }
    return best;
}

- (BOOL)isModifierKind:(TKKeyKind)kind {
    switch (kind) {
        case TKKeyKindShiftLeft:
        case TKKeyKindShiftRight:
        case TKKeyKindControl:
        case TKKeyKindOptionLeft:
        case TKKeyKindOptionRight:
        case TKKeyKindCommandLeft:
        case TKKeyKindCommandRight:
            return YES;
        default:
            return NO;
    }
}

- (BOOL)isAutoRepeatKind:(TKKeyKind)kind {
    switch (kind) {
        case TKKeyKindDelete:
        case TKKeyKindSpace:
        case TKKeyKindArrowLeft:
        case TKKeyKindArrowUp:
        case TKKeyKindArrowDown:
        case TKKeyKindArrowRight:
            return YES;
        default:
            return NO;
    }
}

- (void)stopTimers {
    [self.repeatTimer invalidate];
    self.repeatTimer = nil;
    self.repeatingKey = nil;
    [self.longPressTimer invalidate];
    self.longPressTimer = nil;
    self.longPressKey = nil;
    self.longPressFired = NO;
}

- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    (void)event;
    for (UITouch *t in touches) {
        CGPoint pt = [t locationInView:self];
        TKKeyView *kv = [self keyAtPoint:pt];
        if (!kv) continue;
        [self.activeTouches setObject:kv forKey:t];
        [self.touchStartPoints setObject:[NSValue valueWithCGPoint:pt] forKey:t];
        [self.touchMaxDownDy setObject:@(0.0) forKey:t];
        kv.pressed = YES;
        kv.flicked = NO;
        [kv applyVisualStateAnimated:YES];

        if ([self isModifierKind:kv.spec.kind]) {
            [self.usedHeldModifiers removeObject:kv];
            [self.heldModifierKeys addObject:kv];
            [self syncAllKeyStates];
        } else if ([self isAutoRepeatKind:kv.spec.kind]) {
            [self fireKeyAction:kv fromLongPress:NO];
            [self startAutoRepeatForKey:kv];
        } else if (kv.spec.kind == TKKeyKindDual || kv.spec.kind == TKKeyKindGlobe) {
            [self startLongPressForKey:kv];
        }
    }
}

- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    (void)event;
    for (UITouch *t in touches) {
        TKKeyView *kv = [self.activeTouches objectForKey:t];
        if (!kv) continue;
        CGPoint pt = [t locationInView:self];
        NSValue *startVal = [self.touchStartPoints objectForKey:t];
        CGPoint startPt = startVal ? startVal.CGPointValue : pt;

        if (kv.spec.kind == TKKeyKindDual) {
            CGFloat dy = pt.y - startPt.y;
            CGFloat dx = fabs(pt.x - startPt.x);
            CGFloat prevMax = [[self.touchMaxDownDy objectForKey:t] doubleValue];
            if (dy > prevMax) {
                [self.touchMaxDownDy setObject:@(dy) forKey:t];
            }
            // Key-flick: dragging down >= 10pt on any dual key (numbers/punctuation) selects
            // the top alternate symbol, with a generous vertical runway so quick swipes never cancel.
            BOOL wantsFlick = kv.flicked
                ? (dy >= 6.0 && dx <= 76.0)
                : (dy >= 10.0 && dx <= 60.0 && dy > dx * 0.50);
            CGRect hitRect = CGRectMake(CGRectGetMinX(kv.frame) - 64.0,
                                        CGRectGetMinY(kv.frame) - 24.0,
                                        kv.frame.size.width + 128.0,
                                        kv.frame.size.height + 180.0);
            BOOL inside = CGRectContainsPoint(hitRect, pt);
            BOOL changed = (kv.pressed != inside) || (kv.flicked != (inside && wantsFlick));
            kv.pressed = inside;
            kv.flicked = inside && wantsFlick;
            if ((kv.flicked || !inside) && self.longPressKey == kv) {
                [self.longPressTimer invalidate];
                self.longPressTimer = nil;
                self.longPressKey = nil;
            }
            if (changed) [kv applyVisualStateAnimated:YES];
            continue;
        }

        BOOL inside = CGRectContainsPoint(CGRectInset(kv.frame, -16.0, -16.0), pt);
        if (kv.pressed != inside) {
            kv.pressed = inside;
            [kv applyVisualStateAnimated:YES];
            if (!inside) {
                if (self.repeatingKey == kv) { [self.repeatTimer invalidate]; self.repeatTimer = nil; self.repeatingKey = nil; }
                if (self.longPressKey == kv) { [self.longPressTimer invalidate]; self.longPressTimer = nil; self.longPressKey = nil; }
            }
        }
    }
}

- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    (void)event;
    for (UITouch *t in touches) {
        TKKeyView *kv = [self.activeTouches objectForKey:t];
        NSValue *startVal = [self.touchStartPoints objectForKey:t];
        CGFloat peakDy = [[self.touchMaxDownDy objectForKey:t] doubleValue];
        [self.activeTouches removeObjectForKey:t];
        [self.touchStartPoints removeObjectForKey:t];
        [self.touchMaxDownDy removeObjectForKey:t];
        if (!kv) continue;

        CGPoint endPt = [t locationInView:self];
        CGPoint startPt = startVal ? startVal.CGPointValue : endPt;
        CGFloat endDy = endPt.y - startPt.y;
        CGFloat endDx = fabs(endPt.x - startPt.x);
        if (endDy > peakDy) peakDy = endDy;

        BOOL wasPressed = kv.pressed;
        BOOL wasFlicked = kv.flicked;
        kv.pressed = NO;
        kv.flicked = NO;
        [kv applyVisualStateAnimated:YES];

        if (self.repeatingKey == kv) {
            [self.repeatTimer invalidate];
            self.repeatTimer = nil;
            self.repeatingKey = nil;
        }
        BOOL firedLP = NO;
        if (self.longPressKey == kv) {
            firedLP = self.longPressFired;
            [self.longPressTimer invalidate];
            self.longPressTimer = nil;
            self.longPressKey = nil;
            self.longPressFired = NO;
        }

        if ([self isModifierKind:kv.spec.kind]) {
            [self.heldModifierKeys removeObject:kv];
            BOOL wasUsedInChord = [self.usedHeldModifiers containsObject:kv];
            [self.usedHeldModifiers removeObject:kv];
            if (wasPressed && !wasUsedInChord) {
                [self toggleModifierKey:kv.spec.kind];
            } else {
                [self syncAllKeyStates];
            }
        } else if (kv.spec.kind == TKKeyKindDual && !firedLP) {
            // Re-evaluate flick geometry directly on touchesEnded so fast 1-frame downward flicks
            // (where touchesMoved may not have crossed threshold) always emit the alternate symbol.
            BOOL detectedFlick = wasFlicked ||
                                 (endDy >= 10.0 && endDx <= 64.0 && endDy > endDx * 0.50) ||
                                 (peakDy >= 14.0 && endDy >= 5.0 && endDx <= 76.0);
            if (detectedFlick || wasPressed) {
                [self fireKeyAction:kv fromLongPress:detectedFlick];
            }
        } else if (![self isAutoRepeatKind:kv.spec.kind] && wasPressed && !firedLP) {
            [self fireKeyAction:kv fromLongPress:wasFlicked];
        }
    }
}

- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    (void)event;
    for (UITouch *t in touches) {
        TKKeyView *kv = [self.activeTouches objectForKey:t];
        [self.activeTouches removeObjectForKey:t];
        [self.touchStartPoints removeObjectForKey:t];
        [self.touchMaxDownDy removeObjectForKey:t];
        if (!kv) continue;
        kv.pressed = NO;
        kv.flicked = NO;
        [self.heldModifierKeys removeObject:kv];
        [self.usedHeldModifiers removeObject:kv];
        [kv applyVisualStateAnimated:YES];
    }
    [self stopTimers];
    [self syncAllKeyStates];
}

- (void)startAutoRepeatForKey:(TKKeyView *)kv {
    [self.repeatTimer invalidate];
    self.repeatingKey = kv;
    __weak typeof(self) ws = self;
    __weak TKKeyView *wkv = kv;
    self.repeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.36 repeats:NO block:^(NSTimer * _Nonnull t) {
        (void)t;
        TKKeyboardView *ss = ws;
        TKKeyView *skv = wkv;
        if (!ss || !skv || !skv.pressed) return;
        ss.repeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.065 repeats:YES block:^(NSTimer * _Nonnull t2) {
            TKKeyboardView *s2 = ws;
            TKKeyView *k2 = wkv;
            if (!s2 || !k2 || !k2.pressed) { [t2 invalidate]; return; }
            [s2 fireKeyAction:k2 fromLongPress:NO];
        }];
    }];
}

- (void)startLongPressForKey:(TKKeyView *)kv {
    [self.longPressTimer invalidate];
    self.longPressKey = kv;
    self.longPressFired = NO;
    __weak typeof(self) ws = self;
    __weak TKKeyView *wkv = kv;
    self.longPressTimer = [NSTimer scheduledTimerWithTimeInterval:0.40 repeats:NO block:^(NSTimer * _Nonnull t) {
        (void)t;
        TKKeyboardView *ss = ws;
        TKKeyView *skv = wkv;
        if (!ss || !skv || !skv.pressed) return;
        ss.longPressFired = YES;
        skv.pressed = NO;
        [skv applyVisualStateAnimated:YES];
        [ss fireKeyAction:skv fromLongPress:YES];
    }];
}

- (void)toggleModifierState:(TKModState *)state lastTap:(NSTimeInterval *)lastTap {
    NSTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (*state == TKModOff) {
        *state = TKModSticky;
    } else if (*state == TKModSticky && (now - *lastTap) < 0.42) {
        *state = TKModLocked;
    } else {
        *state = TKModOff;
    }
    *lastTap = now;
    [self syncAllKeyStates];
}

- (void)toggleModifierKey:(TKKeyKind)kind {
    switch (kind) {
        case TKKeyKindShiftLeft:
        case TKKeyKindShiftRight:
            [self toggleModifierState:&_shiftState lastTap:&_lastShiftTap];
            break;
        case TKKeyKindControl:
            [self toggleModifierState:&_ctrlState lastTap:&_lastCtrlTap];
            break;
        case TKKeyKindOptionLeft:
        case TKKeyKindOptionRight:
            [self toggleModifierState:&_optState lastTap:&_lastOptTap];
            break;
        case TKKeyKindCommandLeft:
        case TKKeyKindCommandRight:
            [self toggleModifierState:&_cmdState lastTap:&_lastCmdTap];
            break;
        default:
            break;
    }
}

- (void)fireKeyAction:(TKKeyView *)kv fromLongPress:(BOOL)longPress {
    if (self.heldModifierKeys.count > 0) {
        [self.usedHeldModifiers unionSet:self.heldModifierKeys];
    }
    CGEventFlags mods = [self activeModifierFlags];
    BOOL chordMods = (mods & (kCGEventFlagMaskCommand | kCGEventFlagMaskControl | kCGEventFlagMaskAlternate)) != 0;

    switch (kv.spec.kind) {
        case TKKeyKindLetter: {
            BOOL upper = [self isEffectiveShifted];
            if (chordMods && [self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            NSString *ch = (!chordMods && upper) ? kv.spec.secondary : kv.spec.primary;
            [self.delegate keyboardViewDidInsertText:ch modifiers:mods preferVirtualKeycodes:chordMods];
            [self consumeOneShotModifiers];
            break;
        }
        case TKKeyKindDual: {
            BOOL shiftActive = [self isPhysicalShiftActive];
            if (chordMods && shiftActive) mods |= kCGEventFlagMaskShift;
            BOOL useTop = !chordMods && (longPress || shiftActive);
            NSString *ch = useTop ? kv.spec.secondary : kv.spec.primary;
            [self.delegate keyboardViewDidInsertText:ch modifiers:mods preferVirtualKeycodes:chordMods];
            [self consumeOneShotModifiers];
            break;
        }
        case TKKeyKindCharSingle:
            if (chordMods && [self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            [self.delegate keyboardViewDidInsertText:kv.spec.primary modifiers:mods preferVirtualKeycodes:chordMods];
            [self consumeOneShotModifiers];
            break;

        case TKKeyKindSpace:
            if (chordMods && [self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            [self.delegate keyboardViewDidTapSpaceWithModifiers:mods];
            [self consumeOneShotModifiers];
            break;

        case TKKeyKindDelete:
            if (chordMods && [self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            [self.delegate keyboardViewDidTapBackspaceWithModifiers:mods];
            [self consumeOneShotModifiers];
            break;

        case TKKeyKindEscape:
            if (chordMods && [self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            [self.delegate keyboardViewDidTapEscapeWithModifiers:mods];
            [self consumeOneShotModifiers];
            break;

        case TKKeyKindTab:
            if ([self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            [self.delegate keyboardViewDidTapTabWithModifiers:mods];
            [self consumeOneShotModifiers];
            break;

        case TKKeyKindReturn:
            if ([self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            [self.delegate keyboardViewDidTapReturnWithModifiers:mods];
            [self consumeOneShotModifiers];
            break;

        case TKKeyKindCapsLock:
            self.capsState = (self.capsState == TKModOff) ? TKModLocked : TKModOff;
            [self syncAllKeyStates];
            break;

        case TKKeyKindGlobe:
            if (longPress) {
                [self.delegate keyboardViewDidLongPressGlobe];
            } else {
                [self.delegate keyboardViewDidTapGlobe];
            }
            break;

        case TKKeyKindArrowLeft:
        case TKKeyKindArrowUp:
        case TKKeyKindArrowDown:
        case TKKeyKindArrowRight:
            if ([self isPhysicalShiftActive]) mods |= kCGEventFlagMaskShift;
            [self.delegate keyboardViewDidTapArrowKeyCode:kv.spec.keyCode modifiers:mods];
            [self consumeOneShotModifiers];
            break;

        case TKKeyKindPlaneToggle: {
            NSString *lbl = kv.spec.primary;
            if ([lbl isEqualToString:@"ABC"]) {
                self.activePlane = TKKeyPlaneLetters;
            } else if ([lbl isEqualToString:@"#+="]) {
                self.activePlane = TKKeyPlaneSymbols;
            } else {
                self.activePlane = TKKeyPlaneNumbers;
            }
            [self.delegate keyboardViewDidChangePlane:self.activePlane];
            break;
        }
        case TKKeyKindDismiss:
            [self.delegate keyboardViewDidTapDismiss];
            break;

        default:
            break;
    }
}

- (void)simulatePressedKeyForDebug:(nullable NSString *)keyLabel {
    for (TKKeyView *kv in self.allKeys) {
        BOOL match = (keyLabel.length > 0) &&
            ([kv.spec.primary caseInsensitiveCompare:keyLabel] == NSOrderedSame ||
             ([keyLabel isEqualToString:@"shift"] && kv.spec.kind == TKKeyKindShiftLeft) ||
             ([keyLabel isEqualToString:@"command"] && kv.spec.kind == TKKeyKindCommandLeft) ||
             ([keyLabel isEqualToString:@"caps"] && kv.spec.kind == TKKeyKindCapsLock));
        if (match && [keyLabel isEqualToString:@"caps"]) {
            self.capsState = TKModLocked;
            [self syncAllKeyStates];
        } else if (match && [keyLabel isEqualToString:@"command"]) {
            self.cmdState = TKModSticky;
            [self syncAllKeyStates];
        } else {
            kv.pressed = match;
            [kv applyVisualStateAnimated:NO];
        }
    }
}

@end
