#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, TKTriggerMode) {
    TKTriggerModeMouseAndTouch = 0, // Mouse clicks + touchscreen taps
    TKTriggerModeTouchOnly     = 1, // Direct touchscreen / pen taps (or when no hardware keyboard is attached)
    TKTriggerModeOff           = 2, // Manual only (never auto-show)
};

@interface TKFocusedFieldInfo : NSObject
@property (nonatomic, assign) BOOL isEditableTextField;
@property (nonatomic, assign) BOOL isSecure;
@property (nonatomic, copy, nullable) NSString *role;
@property (nonatomic, copy, nullable) NSString *contextText;
@end

@protocol TKFocusMonitorDelegate <NSObject>
/// Return YES if screen point (CG global coords, origin top-left) falls inside our keyboard or floating button.
- (BOOL)focusMonitorShouldIgnoreCGPoint:(CGPoint)cgPoint;
/// Called on the main queue after a click/tap when focus settles.
- (void)focusMonitorDidDetectField:(TKFocusedFieldInfo *)info triggeredByTouch:(BOOL)isTouch;
/// Called on the main queue when a real physical hardware keyboard key press arrives.
- (void)focusMonitorDidDetectHardwareKeyPress;
/// Called on the main queue whenever physical hardware keyboard attachment state changes.
- (void)focusMonitor:(id)monitor didChangeHardwareKeyboardConnected:(BOOL)connected;
@end

@interface TKFocusMonitor : NSObject
@property (nonatomic, weak, nullable) id<TKFocusMonitorDelegate> delegate;
@property (nonatomic, assign) TKTriggerMode triggerMode;
@property (nonatomic, readonly) BOOL accessibilityTrusted;
@property (nonatomic, readonly) BOOL hardwareKeyboardConnected;

- (BOOL)start;
- (void)stop;
- (TKFocusedFieldInfo *)queryCurrentFocusedField;
@end

NS_ASSUME_NONNULL_END
