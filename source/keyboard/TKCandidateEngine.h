#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface TKCandidate : NSObject
@property (nonatomic, copy) NSString *surface;          // Displayed & inserted text (e.g. "你好" or "hello")
@property (nonatomic, assign) NSUInteger consumedChars; // Pinyin chars consumed (or partial word chars replaced)
@property (nonatomic, assign) BOOL appendSpace;         // YES for English word completions
@end

typedef NS_ENUM(NSInteger, TKCandidateMode) {
    TKCandidateModeEnglish = 0,
    TKCandidateModePinyinSimplified = 1,
    TKCandidateModePinyinTraditional = 2,
    TKCandidateModeNone = 3,
};

/// Native in-process candidate engine:
///   - Chinese Pinyin (Simplified & Traditional): /usr/lib/libmecabra.dylib
///   - English / Latin: AppKit NSSpellChecker completions & spell guesses.
@interface TKCandidateEngine : NSObject
@property (nonatomic, assign) TKCandidateMode mode;
@property (nonatomic, readonly) NSString *composingBuffer;
@property (nonatomic, readonly) BOOL isComposingPinyin;
@property (nonatomic, readonly) NSArray<TKCandidate *> *candidates;

- (BOOL)handlePinyinCharacter:(NSString *)ch committedOut:(NSString * _Nullable * _Nullable)outCommitted;
- (BOOL)handlePinyinBackspace;
- (nullable NSString *)selectCandidateAtIndex:(NSUInteger)index deleteBeforeInsertOut:(nullable NSUInteger *)outDeleteCount;
- (nullable NSString *)commitRawComposingBuffer;
- (void)reset;

- (void)trackEnglishCharacter:(NSString *)ch;
- (void)trackEnglishBackspace;
- (void)seedEnglishContext:(nullable NSString *)context;
@end

NS_ASSUME_NONNULL_END
