#import <UIKit/UIKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import "TKFloatingButton.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, TKKeyPlane) {
    TKKeyPlaneLetters = 0,
    TKKeyPlaneNumbers = 1,
    TKKeyPlaneSymbols = 2,
};

@protocol TKKeyboardViewDelegate <NSObject>
- (void)keyboardViewDidInsertText:(NSString *)text modifiers:(CGEventFlags)modifiers preferVirtualKeycodes:(BOOL)preferVK;
- (void)keyboardViewDidTapBackspaceWithModifiers:(CGEventFlags)modifiers;
- (void)keyboardViewDidTapEscapeWithModifiers:(CGEventFlags)modifiers;
- (void)keyboardViewDidTapTabWithModifiers:(CGEventFlags)modifiers;
- (void)keyboardViewDidTapReturnWithModifiers:(CGEventFlags)modifiers;
- (void)keyboardViewDidTapSpaceWithModifiers:(CGEventFlags)modifiers;
- (void)keyboardViewDidTapArrowKeyCode:(CGKeyCode)keyCode modifiers:(CGEventFlags)modifiers;
- (void)keyboardViewDidTapGlobe;
- (void)keyboardViewDidLongPressGlobe;
- (void)keyboardViewDidTapDismiss;
- (void)keyboardViewDidChangePlane:(TKKeyPlane)plane;
@end

@interface TKKeyboardView : UIView
@property (nonatomic, weak, nullable) id<TKKeyboardViewDelegate> delegate;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) TKLayoutStyle layoutStyle;
@property (nonatomic, assign) TKKeyPlane activePlane;
@property (nonatomic, assign) BOOL showGlobeKey;
@property (nonatomic, copy) NSString *languageBadge;
@property (nonatomic, copy) NSString *layoutVariant; // @"QWERTY", @"AZERTY", @"QWERTZ"

- (CGEventFlags)activeModifierFlags;
- (void)clearAllModifiers;
- (void)toggleNumbersPlane;
- (void)simulatePressedKeyForDebug:(nullable NSString *)keyLabel;
@end

NS_ASSUME_NONNULL_END
