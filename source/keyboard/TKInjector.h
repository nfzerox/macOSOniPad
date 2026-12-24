#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

enum {
    kTKKeyReturn     = 36,
    kTKKeyTab        = 48,
    kTKKeySpace      = 49,
    kTKKeyDelete     = 51,
    kTKKeyEscape     = 53,
    kTKKeyCommand    = 55,
    kTKKeyShift      = 56,
    kTKKeyOption     = 58,
    kTKKeyControl    = 59,
    kTKKeyLeftArrow  = 123,
    kTKKeyRightArrow = 124,
    kTKKeyDownArrow  = 125,
    kTKKeyUpArrow    = 126,
};

/// Magic kCGEventSourceUserData tag ('MTK1') stamped on all events synthesized by TKInjector
/// so TKFocusMonitor distinguishes virtual taps from physical hardware keyboard presses.
static const int64_t kTKInjectedEventMagic = 0x4D544B31LL;

/// Injects native macOS HID keyboard events (modifier FlagsChanged transitions, ANSI virtual
/// keycodes for IME & system shortcuts, and Unicode strings for international characters & Emoji).
@interface TKInjector : NSObject

/// Synchronize live held/locked virtual modifiers with macOS HID state via real FlagsChanged
/// events so sustained shortcuts (e.g. holding Command+Tab for App Switcher) work natively.
+ (void)syncHeldModifiers:(CGEventFlags)heldFlags;

+ (void)insertText:(NSString *)text modifiers:(CGEventFlags)modifiers preferVirtualKeycodes:(BOOL)preferVK;
+ (void)insertText:(NSString *)text;
+ (void)deleteBackwardCount:(NSUInteger)count modifiers:(CGEventFlags)modifiers;
+ (void)deleteBackwardCount:(NSUInteger)count;
+ (void)sendVirtualKey:(CGKeyCode)keyCode flags:(CGEventFlags)flags;
+ (void)sendEscapeWithModifiers:(CGEventFlags)modifiers;
+ (void)sendUndo;
+ (void)sendRedo;
+ (void)sendPaste;
+ (void)sendCopy;
+ (void)sendCut;

@end

NS_ASSUME_NONNULL_END
