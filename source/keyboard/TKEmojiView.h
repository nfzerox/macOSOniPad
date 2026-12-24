#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@protocol TKEmojiViewDelegate <NSObject>
- (void)emojiView:(id)view didSelectEmoji:(NSString *)emoji;
- (void)emojiViewDidTapBackspace:(id)view;
- (void)emojiViewDidTapDismissToLetters:(id)view;
@end

/// Native multi-section Emoji picker powered by macOS EmojiFoundation
/// (all system categories + Recents + skin-tone variants + Backspace + ABC).
@interface TKEmojiView : UIView
@property (nonatomic, weak, nullable) id<TKEmojiViewDelegate> delegate;
@property (nonatomic, assign) BOOL darkMode;
@end

NS_ASSUME_NONNULL_END
