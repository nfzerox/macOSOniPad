#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import "TKFocusMonitor.h"
#import "TKInputSources.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, TKLayoutStyle) {
    TKLayoutStyleFull    = 0, // Default: Full 5-row keyboard (esc + ~ + ctrl/opt/cmd + inverted-T arrows)
    TKLayoutStyle5Row    = 1, // Standard 5-row layout
    TKLayoutStyleCompact = 2, // Compact 4-row layout
};

typedef NS_ENUM(NSInteger, TKReturnDismissMode) {
    TKReturnDismissSmart  = 0, // Dismiss on single-line fields; stay open in multi-line/Terminal
    TKReturnDismissAlways = 1,
    TKReturnDismissNever  = 2,
};

typedef NS_ENUM(NSInteger, TKFloatingButtonMode) {
    TKFloatingButtonModeAutomatic = 0, // Show when no hardware keyboard is connected, hide when connected
    TKFloatingButtonModeAlways    = 1, // Always show floating button
    TKFloatingButtonModeHidden    = 2, // Always hide floating button
};

@protocol TKFloatingButtonDelegate <NSObject>
- (void)floatingButtonDidTapToggle:(id)sender;
- (void)floatingButtonDidTapEmoji:(id)sender;
- (void)floatingButtonDidToggleRotationLock;
- (void)floatingButtonDidSelectInputSourceID:(NSString *)sourceID;
- (void)floatingButtonDidSelectTriggerMode:(TKTriggerMode)mode;
- (void)floatingButtonDidSelectLayoutStyle:(TKLayoutStyle)style;
- (void)floatingButtonDidSelectReturnDismissMode:(TKReturnDismissMode)mode;
- (void)floatingButtonDidSelectFloatingButtonMode:(TKFloatingButtonMode)mode;
- (void)floatingButtonDidSelectFullWidth:(BOOL)fullWidth;
- (void)floatingButtonDidRequestQuit;
- (TKTriggerMode)currentTriggerMode;
- (TKLayoutStyle)currentLayoutStyle;
- (TKReturnDismissMode)currentReturnDismissMode;
- (TKFloatingButtonMode)currentFloatingButtonMode;
- (BOOL)currentFullWidth;
- (BOOL)currentRotationLocked;
- (nullable NSString *)currentInputSourceID;
@end

/// Minimal single-circle frosted-glass floating button with a centered keyboard glyph.
/// Draggable & snaps to screen edges; automatically appears/hides based on hardware keyboard state.
@interface TKFloatingButtonController : NSObject
@property (nonatomic, weak, nullable) id<TKFloatingButtonDelegate> delegate;
@property (nonatomic, assign) BOOL keyboardVisible;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, readonly) BOOL isShown;

- (void)show;
- (void)hideAnimated:(BOOL)animated;
- (void)reclampToVisibleScreen;
- (BOOL)containsCGPoint:(CGPoint)cgPoint;
- (void)populateMenu:(id)menu;
@end

NS_ASSUME_NONNULL_END
