#import "TKCandidateEngine.h"
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>

typedef void *MecabraRef;
typedef void *MecabraCandidateRef;
typedef MecabraRef (*fn_MecabraCreateWithOptions)(int, CFURLRef, CFDictionaryRef);
typedef Boolean (*fn_MecabraAnalyzeString)(MecabraRef, CFStringRef, uint64_t, void *);
typedef MecabraCandidateRef (*fn_MecabraGetNextCandidate)(MecabraRef);
typedef CFStringRef (*fn_MecabraCandidateGetSurface)(MecabraCandidateRef);
typedef CFStringRef (*fn_MecabraCandidateGetAnalysisString)(MecabraCandidateRef);
typedef void (*fn_MecabraRelease)(MecabraRef);

static fn_MecabraCreateWithOptions pMecabraCreate;
static fn_MecabraAnalyzeString     pMecabraAnalyze;
static fn_MecabraGetNextCandidate  pMecabraNext;
static fn_MecabraCandidateGetSurface pMecabraSurface;
static fn_MecabraCandidateGetAnalysisString pMecabraAnalysis;
static fn_MecabraRelease           pMecabraRelease;

static void init_mecabra_symbols(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/usr/lib/libmecabra.dylib", RTLD_LAZY);
        if (!h) return;
        pMecabraCreate   = dlsym(h, "MecabraCreateWithOptions");
        pMecabraAnalyze  = dlsym(h, "MecabraAnalyzeString");
        pMecabraNext     = dlsym(h, "MecabraGetNextCandidate");
        pMecabraSurface  = dlsym(h, "MecabraCandidateGetSurface");
        pMecabraAnalysis = dlsym(h, "MecabraCandidateGetAnalysisString");
        pMecabraRelease  = dlsym(h, "MecabraRelease");
    });
}

@implementation TKCandidate
@end

@interface TKCandidateEngine ()
@property (nonatomic, assign) MecabraRef mecabraSimp;
@property (nonatomic, assign) MecabraRef mecabraTrad;
@property (nonatomic, strong, nullable) id spellChecker;
@property (nonatomic, strong) NSMutableString *buffer;
@property (nonatomic, strong) NSMutableString *englishWord;
@property (nonatomic, strong) NSArray<TKCandidate *> *currentCandidates;
@end

@implementation TKCandidateEngine

- (instancetype)init {
    self = [super init];
    if (self) {
        init_mecabra_symbols();
        _buffer = [NSMutableString string];
        _englishWord = [NSMutableString string];
        _currentCandidates = @[];
        Class scCls = objc_getClass("NSSpellChecker");
        if (scCls && [scCls respondsToSelector:sel_registerName("sharedSpellChecker")]) {
            _spellChecker = ((id (*)(id, SEL))objc_msgSend)(scCls, sel_registerName("sharedSpellChecker"));
        }
    }
    return self;
}

- (void)dealloc {
    if (_mecabraSimp && pMecabraRelease) pMecabraRelease(_mecabraSimp);
    if (_mecabraTrad && pMecabraRelease) pMecabraRelease(_mecabraTrad);
}

- (MecabraRef)activeMecabra {
    if (!pMecabraCreate) return NULL;
    if (self.mode == TKCandidateModePinyinSimplified) {
        if (!_mecabraSimp) _mecabraSimp = pMecabraCreate(2, NULL, NULL);
        return _mecabraSimp;
    }
    if (self.mode == TKCandidateModePinyinTraditional) {
        if (!_mecabraTrad) _mecabraTrad = pMecabraCreate(4, NULL, NULL);
        return _mecabraTrad;
    }
    return NULL;
}

- (NSString *)composingBuffer { return [self.buffer copy]; }
- (BOOL)isComposingPinyin {
    return (self.mode == TKCandidateModePinyinSimplified || self.mode == TKCandidateModePinyinTraditional)
        && self.buffer.length > 0;
}
- (NSArray<TKCandidate *> *)candidates { return self.currentCandidates; }

- (void)setMode:(TKCandidateMode)mode {
    if (_mode == mode) return;
    _mode = mode;
    [self reset];
}

- (void)reset {
    [self.buffer setString:@""];
    [self.englishWord setString:@""];
    self.currentCandidates = @[];
}

// ---------------------------------------------------------------------------
// Chinese Pinyin via libmecabra.dylib
// ---------------------------------------------------------------------------

- (void)refreshPinyinCandidates {
    if (self.buffer.length == 0) {
        self.currentCandidates = @[];
        return;
    }
    MecabraRef m = [self activeMecabra];
    if (!m || !pMecabraAnalyze || !pMecabraNext || !pMecabraSurface) {
        self.currentCandidates = @[];
        return;
    }
    pMecabraAnalyze(m, (__bridge CFStringRef)self.buffer, 0, NULL);
    NSMutableArray<TKCandidate *> *list = [NSMutableArray arrayWithCapacity:32];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (int i = 0; i < 36; i++) {
        MecabraCandidateRef c = pMecabraNext(m);
        if (!c) break;
        CFStringRef surfRef = pMecabraSurface(c);
        if (!surfRef) continue;
        NSString *surf = [(__bridge NSString *)surfRef copy];
        if (!surf.length || [seen containsObject:surf]) continue;
        [seen addObject:surf];

        NSUInteger consumed = self.buffer.length;
        if (pMecabraAnalysis) {
            CFStringRef analRef = pMecabraAnalysis(c);
            if (analRef) {
                NSString *anal = (__bridge NSString *)analRef;
                NSUInteger letters = 0;
                for (NSUInteger k = 0; k < anal.length; k++) {
                    unichar ch = [anal characterAtIndex:k];
                    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) letters++;
                }
                if (letters > 0) {
                    NSUInteger seenLetters = 0;
                    NSUInteger pos = 0;
                    while (pos < self.buffer.length && seenLetters < letters) {
                        unichar bc = [self.buffer characterAtIndex:pos];
                        if ((bc >= 'a' && bc <= 'z') || (bc >= 'A' && bc <= 'Z')) {
                            seenLetters++;
                        }
                        pos++;
                    }
                    if (seenLetters == letters && pos <= self.buffer.length) {
                        consumed = pos;
                    }
                }
            }
        }
        TKCandidate *item = [TKCandidate new];
        item.surface = surf;
        item.consumedChars = consumed;
        item.appendSpace = NO;
        [list addObject:item];
    }
    self.currentCandidates = list;
}

static NSString *fullwidthChinesePunctuation(unichar ch) {
    switch (ch) {
        case ',': return @"，";
        case '.': return @"。";
        case '?': return @"？";
        case '!': return @"！";
        case ':': return @"：";
        case ';': return @"；";
        case '(': return @"（";
        case ')': return @"）";
        case '\\': return @"、";
        default: return nil;
    }
}

- (BOOL)handlePinyinCharacter:(NSString *)ch committedOut:(NSString * _Nullable * _Nullable)outCommitted {
    if (outCommitted) *outCommitted = nil;
    if (self.mode != TKCandidateModePinyinSimplified && self.mode != TKCandidateModePinyinTraditional) {
        return NO;
    }
    if (ch.length != 1) return NO;
    unichar c = [ch characterAtIndex:0];

    if ((c >= 'a' && c <= 'z') || (c == '\'' && self.buffer.length > 0)) {
        if (self.buffer.length < 48) {
            [self.buffer appendString:ch];
            [self refreshPinyinCandidates];
        }
        return YES;
    }

    if (self.buffer.length > 0) {
        if (c == ' ') {
            NSString *committed = [self selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL];
            if (outCommitted) *outCommitted = committed ?: @" ";
            return YES;
        }
        if (c >= '1' && c <= '9') {
            NSUInteger idx = (NSUInteger)(c - '1');
            if (idx < self.currentCandidates.count) {
                NSString *committed = [self selectCandidateAtIndex:idx deleteBeforeInsertOut:NULL];
                if (outCommitted) *outCommitted = committed;
                return YES;
            }
        }
        if (c == '\n' || c == '\r') {
            NSString *raw = [self commitRawComposingBuffer];
            if (outCommitted) *outCommitted = raw;
            return YES;
        }
        NSString *fw = fullwidthChinesePunctuation(c);
        if (fw) {
            NSString *top = [self selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL] ?: @"";
            [self reset];
            if (outCommitted) *outCommitted = [top stringByAppendingString:fw];
            return YES;
        }
        NSString *top = [self selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL] ?: @"";
        [self reset];
        if (outCommitted) *outCommitted = [top stringByAppendingString:ch];
        return YES;
    }

    NSString *fw = fullwidthChinesePunctuation(c);
    if (fw) {
        if (outCommitted) *outCommitted = fw;
        return YES;
    }
    return NO;
}

- (BOOL)handlePinyinBackspace {
    if (self.buffer.length == 0) return NO;
    [self.buffer deleteCharactersInRange:NSMakeRange(self.buffer.length - 1, 1)];
    [self refreshPinyinCandidates];
    return YES;
}

- (nullable NSString *)commitRawComposingBuffer {
    if (self.buffer.length == 0) return nil;
    NSString *raw = [self.buffer copy];
    [self reset];
    return raw;
}

// ---------------------------------------------------------------------------
// English Predictive Text via AppKit NSSpellChecker
// ---------------------------------------------------------------------------

- (void)refreshEnglishPredictions {
    if (self.englishWord.length < 2 || !self.spellChecker) {
        self.currentCandidates = @[];
        return;
    }
    NSRange r = NSMakeRange(0, self.englishWord.length);
    NSArray<NSString *> *comps = ((id (*)(id, SEL, NSRange, id, id, NSInteger))objc_msgSend)(
        self.spellChecker,
        sel_registerName("completionsForPartialWordRange:inString:language:inSpellDocumentWithTag:"),
        r, self.englishWord, @"en", 0);

    NSMutableArray<TKCandidate *> *list = [NSMutableArray arrayWithCapacity:3];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];

    NSRange mis = ((NSRange (*)(id, SEL, id, NSInteger, id, BOOL, NSInteger, NSInteger *))objc_msgSend)(
        self.spellChecker,
        sel_registerName("checkSpellingOfString:startingAt:language:wrap:inSpellDocumentWithTag:wordCount:"),
        self.englishWord, 0, @"en", NO, 0, NULL);
    if (mis.location != NSNotFound && comps.count == 0) {
        NSArray<NSString *> *guesses = ((id (*)(id, SEL, NSRange, id, id, NSInteger))objc_msgSend)(
            self.spellChecker,
            sel_registerName("guessesForWordRange:inString:language:inSpellDocumentWithTag:"),
            mis, self.englishWord, @"en", 0);
        for (NSString *g in guesses) {
            if (list.count >= 3) break;
            if (![seen containsObject:g.lowercaseString]) {
                [seen addObject:g.lowercaseString];
                TKCandidate *it = [TKCandidate new];
                it.surface = g;
                it.consumedChars = self.englishWord.length;
                it.appendSpace = YES;
                [list addObject:it];
            }
        }
    }

    for (NSString *w in comps) {
        if (list.count >= 3) break;
        if ([seen containsObject:w.lowercaseString]) continue;
        [seen addObject:w.lowercaseString];
        TKCandidate *it = [TKCandidate new];
        it.surface = w;
        it.consumedChars = self.englishWord.length;
        it.appendSpace = YES;
        [list addObject:it];
    }
    self.currentCandidates = list;
}

- (void)trackEnglishCharacter:(NSString *)ch {
    if (self.mode != TKCandidateModeEnglish || !ch.length) return;
    if (ch.length == 1) {
        unichar c = [ch characterAtIndex:0];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '\'') {
            if (self.englishWord.length < 32) {
                [self.englishWord appendString:ch];
                [self refreshEnglishPredictions];
            }
            return;
        }
    }
    [self.englishWord setString:@""];
    self.currentCandidates = @[];
}

- (void)trackEnglishBackspace {
    if (self.mode != TKCandidateModeEnglish) return;
    if (self.englishWord.length > 0) {
        [self.englishWord deleteCharactersInRange:NSMakeRange(self.englishWord.length - 1, 1)];
        [self refreshEnglishPredictions];
    } else {
        self.currentCandidates = @[];
    }
}

- (void)seedEnglishContext:(nullable NSString *)context {
    [self.englishWord setString:@""];
    if (self.mode != TKCandidateModeEnglish || context.length == 0) {
        self.currentCandidates = @[];
        return;
    }
    NSUInteger end = context.length;
    NSUInteger start = end;
    while (start > 0 && (end - start) < 32) {
        unichar c = [context characterAtIndex:start - 1];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '\'') {
            start--;
        } else {
            break;
        }
    }
    if (start < end) {
        [self.englishWord setString:[context substringWithRange:NSMakeRange(start, end - start)]];
        [self refreshEnglishPredictions];
    } else {
        self.currentCandidates = @[];
    }
}

- (nullable NSString *)selectCandidateAtIndex:(NSUInteger)index deleteBeforeInsertOut:(nullable NSUInteger *)outDeleteCount {
    if (outDeleteCount) *outDeleteCount = 0;
    if (index >= self.currentCandidates.count) return nil;
    TKCandidate *cand = self.currentCandidates[index];
    NSString *out = cand.surface;

    if (self.mode == TKCandidateModePinyinSimplified || self.mode == TKCandidateModePinyinTraditional) {
        NSUInteger toRemove = MIN(cand.consumedChars, self.buffer.length);
        if (toRemove > 0) {
            [self.buffer deleteCharactersInRange:NSMakeRange(0, toRemove)];
        }
        while (self.buffer.length > 0 && [self.buffer characterAtIndex:0] == '\'') {
            [self.buffer deleteCharactersInRange:NSMakeRange(0, 1)];
        }
        [self refreshPinyinCandidates];
        return out;
    }

    if (self.mode == TKCandidateModeEnglish) {
        if (outDeleteCount) *outDeleteCount = cand.consumedChars;
        NSString *res = cand.appendSpace ? [out stringByAppendingString:@" "] : out;
        [self.englishWord setString:@""];
        self.currentCandidates = @[];
        return res;
    }
    return out;
}

@end
