#import <UIKit/UIKit.h>
#import "TKCandidateEngine.h"

NS_ASSUME_NONNULL_BEGIN

@protocol TKTopBarDelegate <NSObject>
- (void)topBarDidTapUndo;
- (void)topBarDidTapRedo;
- (void)topBarDidTapPaste;
- (void)topBarDidTapLanguage;
- (void)topBarDidTapRotationLock;
- (void)topBarDidTapEmoji;
- (void)topBarDidTapDismiss;
- (void)topBarDidSelectCandidateAtIndex:(NSUInteger)index;
@end

/// Assistant & candidate bar:
/// - Left:   Undo, Redo, Paste
/// - Center: Live Chinese Pinyin composing pill + paged Mecabra candidates, OR
///           3 centered English predictive text pills (hidden when empty).
/// - Right:  Language badge (hidden when only 1 input source is enabled), Emoji picker, Dismiss.
@interface TKTopBar : UIView
@property (nonatomic, weak, nullable) id<TKTopBarDelegate> delegate;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) BOOL emojiActive;
@property (nonatomic, assign) BOOL rotationLocked;
@property (nonatomic, assign) BOOL showLanguageButton;
@property (nonatomic, copy) NSString *languageBadge;

- (void)updateCandidates:(NSArray<TKCandidate *> *)candidates
         composingBuffer:(nullable NSString *)composing
                isPinyin:(BOOL)isPinyin;
@end

NS_ASSUME_NONNULL_END
