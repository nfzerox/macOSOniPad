#import "TKInputSources.h"
#import <dlfcn.h>
#import <stdio.h>

typedef CFArrayRef (*fn_TISCreateInputSourceList)(CFDictionaryRef, Boolean);
typedef void *(*fn_TISCopyCurrentKeyboardInputSource)(void);
typedef int32_t (*fn_TISSelectInputSource)(void *);
typedef void *(*fn_TISGetInputSourceProperty)(void *, CFStringRef);

static fn_TISCreateInputSourceList pTISCreateList;
static fn_TISCopyCurrentKeyboardInputSource pTISCopyCurrent;
static fn_TISSelectInputSource pTISSelect;
static fn_TISGetInputSourceProperty pTISGetProp;
static CFStringRef kID, kName, kCat, kType, kSel, kCatKB;

static void init_tis(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *hb = dlopen("/System/Library/Frameworks/Carbon.framework/Versions/A/Frameworks/HIToolbox.framework/Versions/A/HIToolbox", RTLD_LAZY);
        if (!hb) return;
        pTISCreateList  = dlsym(hb, "TISCreateInputSourceList");
        pTISCopyCurrent = dlsym(hb, "TISCopyCurrentKeyboardInputSource");
        pTISSelect      = dlsym(hb, "TISSelectInputSource");
        pTISGetProp     = dlsym(hb, "TISGetInputSourceProperty");
        CFStringRef *p;
        if ((p = dlsym(hb, "kTISPropertyInputSourceID")))              kID = *p;
        if ((p = dlsym(hb, "kTISPropertyLocalizedName")))              kName = *p;
        if ((p = dlsym(hb, "kTISPropertyInputSourceCategory")))        kCat = *p;
        if ((p = dlsym(hb, "kTISPropertyInputSourceType")))            kType = *p;
        if ((p = dlsym(hb, "kTISPropertyInputSourceIsSelectCapable"))) kSel = *p;
        if ((p = dlsym(hb, "kTISCategoryKeyboardInputSource")))        kCatKB = *p;
    });
}

@implementation TKInputSource
@end

@interface TKInputSources ()
@property (nonatomic, copy, nullable) NSString *lastSelectedID;
@property (nonatomic, assign) NSTimeInterval lastSelectedAt;
@end

@implementation TKInputSources

+ (instancetype)shared {
    static TKInputSources *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        init_tis();
        s = [TKInputSources new];
    });
    return s;
}

static TKInputSource *buildSourceInfo(NSString *sid, NSString *name, NSString *type) {
    TKInputSource *src = [TKInputSource new];
    src.sourceID = sid ?: @"com.apple.keylayout.US";
    src.localizedName = name ?: @"U.S.";
    src.isInputMode = [type containsString:@"InputMode"];
    src.usesVirtualKeycodes = src.isInputMode;
    src.layoutVariant = @"QWERTY";
    src.shortBadge = @"EN";

    NSString *lowID = sid.lowercaseString;
    NSString *lowNm = name.lowercaseString;

    if ([lowID containsString:@"scim"] || [lowNm containsString:@"pinyin"] || [lowNm containsString:@"wubi"] || [lowNm containsString:@"shuangpin"]) {
        src.shortBadge = @"拼";
        src.usesVirtualKeycodes = YES;
    } else if ([lowID containsString:@"tcim.zhuyin"] || [lowNm containsString:@"zhuyin"]) {
        src.shortBadge = @"注";
        src.usesVirtualKeycodes = NO;
    } else if ([lowID containsString:@"cangjie"] || [lowNm containsString:@"cangjie"]) {
        src.shortBadge = @"倉";
        src.usesVirtualKeycodes = NO;
    } else if ([lowID containsString:@"sucheng"] || [lowNm containsString:@"sucheng"]) {
        src.shortBadge = @"速";
        src.usesVirtualKeycodes = NO;
    } else if ([lowID containsString:@"japanese"] || [lowID containsString:@"kotoeri"]) {
        src.shortBadge = @"あ";
        src.usesVirtualKeycodes = !([lowID containsString:@"kana"] && ![lowID containsString:@"romaji"]);
    } else if ([lowID containsString:@"korean"] || [lowNm containsString:@"korean"]) {
        src.shortBadge = @"한";
        src.usesVirtualKeycodes = NO;
    } else if ([lowID containsString:@"french"] || [lowID containsString:@"belgian"]) {
        src.shortBadge = @"FR";
        src.layoutVariant = @"AZERTY";
    } else if ([lowID containsString:@"swiss"] || [lowID containsString:@"german"] || [lowID containsString:@"austrian"]) {
        src.shortBadge = @"DE";
        src.layoutVariant = @"QWERTZ";
    } else if ([lowID containsString:@"russian"]) {
        src.shortBadge = @"RU";
    } else if ([lowID containsString:@"arabic"]) {
        src.shortBadge = @"AR";
    } else if ([lowID containsString:@"hebrew"]) {
        src.shortBadge = @"HE";
    } else if ([lowID containsString:@"greek"]) {
        src.shortBadge = @"EL";
    } else if ([lowID containsString:@"thai"]) {
        src.shortBadge = @"TH";
    } else if ([lowID containsString:@"czech"]) {
        src.shortBadge = @"CS";
    } else if ([lowID containsString:@"slovak"]) {
        src.shortBadge = @"SK";
    } else if ([lowID containsString:@"spanish"]) {
        src.shortBadge = @"ES";
    } else if ([lowID containsString:@"italian"]) {
        src.shortBadge = @"IT";
    } else if ([lowID containsString:@"portuguese"] || [lowID containsString:@"brazil"]) {
        src.shortBadge = @"PT";
    } else if ([lowID containsString:@"british"]) {
        src.shortBadge = @"UK";
    } else if ([lowID containsString:@"australian"] || [lowID containsString:@"canadian"] || [lowID containsString:@".us"] || [lowID containsString:@".abc"]) {
        src.shortBadge = @"EN";
    } else if (name.length >= 2) {
        src.shortBadge = [[name substringToIndex:2] uppercaseString];
    }
    return src;
}

- (NSArray<TKInputSource *> *)enabledSources {
    NSMutableArray<TKInputSource *> *result = [NSMutableArray array];
    if (!pTISCreateList || !pTISGetProp || !kCat || !kCatKB || !kSel || !kID) {
        [result addObject:buildSourceInfo(@"com.apple.keylayout.US", @"U.S.", @"TISTypeKeyboardLayout")];
        return result;
    }
    NSDictionary *filter = @{
        (__bridge id)kCat: (__bridge id)kCatKB,
        (__bridge id)kSel: @YES,
    };
    CFArrayRef arr = pTISCreateList((__bridge CFDictionaryRef)filter, false);
    if (arr) {
        NSArray *list = (__bridge_transfer NSArray *)arr;
        for (id raw in list) {
            NSString *sid  = (__bridge NSString *)pTISGetProp((__bridge void *)raw, kID);
            NSString *nm   = kName ? (__bridge NSString *)pTISGetProp((__bridge void *)raw, kName) : sid;
            NSString *type = kType ? (__bridge NSString *)pTISGetProp((__bridge void *)raw, kType) : @"";
            if (!sid.length) continue;
            if ([sid containsString:@"CharacterPalette"] || [sid containsString:@"PressAndHold"] ||
                [sid containsString:@"Dictation"] || [sid containsString:@"EmojiFunctionRow"]) {
                continue;
            }
            [result addObject:buildSourceInfo(sid, nm, type)];
        }
    }
    if (result.count == 0) {
        [result addObject:buildSourceInfo(@"com.apple.keylayout.US", @"U.S.", @"TISTypeKeyboardLayout")];
    }
    return result;
}

- (TKInputSource *)currentSource {
    if (pTISCopyCurrent && pTISGetProp && kID) {
        void *cur = pTISCopyCurrent();
        if (cur) {
            NSString *sid  = (__bridge NSString *)pTISGetProp(cur, kID);
            NSString *nm   = kName ? (__bridge NSString *)pTISGetProp(cur, kName) : sid;
            NSString *type = kType ? (__bridge NSString *)pTISGetProp(cur, kType) : @"";
            TKInputSource *info = buildSourceInfo(sid, nm, type);
            CFRelease(cur);
            return info;
        }
    }
    return [self enabledSources].firstObject;
}

static BOOL rawSelectSourceID(NSString *sourceID) {
    if (!pTISCreateList || !pTISSelect || !kID || !sourceID.length) return NO;
    NSDictionary *filter = @{ (__bridge id)kID: sourceID };
    CFArrayRef arr = pTISCreateList((__bridge CFDictionaryRef)filter, false);
    if (!arr) return NO;
    NSArray *list = (__bridge_transfer NSArray *)arr;
    BOOL ok = NO;
    if (list.count > 0) {
        int32_t rc = pTISSelect((__bridge void *)list.firstObject);
        ok = (rc == 0);
    }
    return ok;
}

- (BOOL)selectSourceWithID:(NSString *)sourceID {
    if (!sourceID.length) return NO;
    self.lastSelectedID = sourceID;
    self.lastSelectedAt = CFAbsoluteTimeGetCurrent();

    BOOL isIME = NO;
    NSString *asciiFallbackID = @"com.apple.keylayout.US";
    for (TKInputSource *s in [self enabledSources]) {
        if ([s.sourceID isEqualToString:sourceID]) isIME = s.isInputMode;
        if (!s.isInputMode) asciiFallbackID = s.sourceID;
    }

    NSString *targetCopy = [sourceID copy];
    NSString *asciiCopy  = [asciiFallbackID copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        BOOL ok = rawSelectSourceID(targetCopy);
        fprintf(stderr, "[TKInputSources] TISSelectInputSource(%s) -> ok=%d (IME=%d)\n",
                targetCopy.UTF8String, ok, isIME);
        fflush(stderr);
        if (isIME && ![asciiCopy isEqualToString:targetCopy]) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(55 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                if (![self.lastSelectedID isEqualToString:targetCopy]) return;
                rawSelectSourceID(asciiCopy);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(55 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                    if (![self.lastSelectedID isEqualToString:targetCopy]) return;
                    rawSelectSourceID(targetCopy);
                });
            });
        }
    });
    return YES;
}

- (TKInputSource *)cycleToNextSource {
    NSArray<TKInputSource *> *list = [self enabledSources];
    if (list.count <= 1) return list.firstObject;
    BOOL recentTap = (self.lastSelectedID.length > 0 &&
                      (CFAbsoluteTimeGetCurrent() - self.lastSelectedAt) < 0.5);
    NSString *curID = recentTap ? self.lastSelectedID : [self currentSource].sourceID;
    NSUInteger idx = 0;
    for (NSUInteger i = 0; i < list.count; i++) {
        if ([list[i].sourceID isEqualToString:curID]) {
            idx = (i + 1) % list.count;
            break;
        }
    }
    TKInputSource *next = list[idx];
    [self selectSourceWithID:next.sourceID];
    return next;
}

@end
