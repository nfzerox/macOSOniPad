#import "TKInjector.h"
#import <unistd.h>

enum {
    kTKKeyA = 0,
    kTKKeyZ = 6,
    kTKKeyX = 7,
    kTKKeyC = 8,
    kTKKeyV = 9,
};

// Device-dependent left modifier masks expected by WindowServer symbolic hotkeys and Dock.
static const CGEventFlags kTKDevCtrlMask    = 0x00000001ULL;
static const CGEventFlags kTKDevShiftMask   = 0x00000002ULL;
static const CGEventFlags kTKDevCmdMask     = 0x00000008ULL;
static const CGEventFlags kTKDevAltMask     = 0x00000020ULL;
static const CGEventFlags kTKNonCoalesced   = 0x00000100ULL;

static const CGEventFlags kTKTrackedModMask =
    kCGEventFlagMaskCommand | kCGEventFlagMaskAlternate |
    kCGEventFlagMaskControl | kCGEventFlagMaskShift;

static CGEventFlags g_heldModifiers = 0;

static CGEventSourceRef sharedEventSource(void) {
    static CGEventSourceRef s_src = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        s_src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    });
    return s_src;
}

static CGEventFlags withDeviceModifierBits(CGEventFlags flags) {
    CGEventFlags out = flags & kTKTrackedModMask;
    if (out & kCGEventFlagMaskCommand)   out |= kTKDevCmdMask;
    if (out & kCGEventFlagMaskAlternate) out |= kTKDevAltMask;
    if (out & kCGEventFlagMaskControl)   out |= kTKDevCtrlMask;
    if (out & kCGEventFlagMaskShift)     out |= kTKDevShiftMask;
    out |= kTKNonCoalesced;
    return out;
}

static void postFlagsChanged(CGKeyCode modKeyCode, CGEventFlags newModFlags) {
    CGEventRef ev = CGEventCreateKeyboardEvent(sharedEventSource(), modKeyCode, false);
    if (!ev) return;
    CGEventSetType(ev, kCGEventFlagsChanged);
    CGEventSetIntegerValueField(ev, kCGEventSourceUserData, kTKInjectedEventMagic);
    CGEventSetFlags(ev, withDeviceModifierBits(newModFlags));
    CGEventPost(kCGHIDEventTap, ev);
    CFRelease(ev);
}

static void transitionModifiers(CGEventFlags fromFlags, CGEventFlags toFlags) {
    CGEventFlags cur = fromFlags & kTKTrackedModMask;
    CGEventFlags dst = toFlags & kTKTrackedModMask;
    if (cur == dst) return;

    struct ModEntry { CGEventFlags mask; CGKeyCode keyCode; };
    static const struct ModEntry mods[] = {
        { kCGEventFlagMaskControl,   kTKKeyControl },
        { kCGEventFlagMaskAlternate, kTKKeyOption  },
        { kCGEventFlagMaskShift,     kTKKeyShift   },
        { kCGEventFlagMaskCommand,   kTKKeyCommand },
    };

    // Assert newly pressed modifiers first, then release cleared modifiers in reverse order.
    for (size_t i = 0; i < sizeof(mods) / sizeof(mods[0]); i++) {
        if (!(cur & mods[i].mask) && (dst & mods[i].mask)) {
            cur |= mods[i].mask;
            postFlagsChanged(mods[i].keyCode, cur);
        }
    }
    for (size_t i = sizeof(mods) / sizeof(mods[0]); i > 0; i--) {
        size_t idx = i - 1;
        if ((cur & mods[idx].mask) && !(dst & mods[idx].mask)) {
            cur &= ~mods[idx].mask;
            postFlagsChanged(mods[idx].keyCode, cur);
        }
    }
}

// Map ASCII printable characters to standard US ANSI macOS virtual keycodes (+ shift needed).
static BOOL asciiToVirtualKey(unichar ch, CGKeyCode *outCode, BOOL *outShift) {
    struct Entry { unichar lo; unichar hi; CGKeyCode code; };
    static const struct Entry table[] = {
        {'a', 'A', 0},  {'s', 'S', 1},  {'d', 'D', 2},  {'f', 'F', 3},
        {'h', 'H', 4},  {'g', 'G', 5},  {'z', 'Z', 6},  {'x', 'X', 7},
        {'c', 'C', 8},  {'v', 'V', 9},  {'b', 'B', 11}, {'q', 'Q', 12},
        {'w', 'W', 13}, {'e', 'E', 14}, {'r', 'R', 15}, {'y', 'Y', 16},
        {'t', 'T', 17}, {'1', '!', 18}, {'2', '@', 19}, {'3', '#', 20},
        {'4', '$', 21}, {'6', '^', 22}, {'5', '%', 23}, {'=', '+', 24},
        {'9', '(', 25}, {'7', '&', 26}, {'-', '_', 27}, {'8', '*', 28},
        {'0', ')', 29}, {']', '}', 30}, {'o', 'O', 31}, {'u', 'U', 32},
        {'[', '{', 33}, {'i', 'I', 34}, {'p', 'P', 35}, {'l', 'L', 37},
        {'j', 'J', 38}, {'\'','"', 39}, {'k', 'K', 40}, {';', ':', 41},
        {'\\','|', 42}, {',', '<', 43}, {'/', '?', 44}, {'n', 'N', 45},
        {'m', 'M', 46}, {'.', '>', 47}, {'`', '~', 50},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (ch == table[i].lo) { *outCode = table[i].code; *outShift = NO;  return YES; }
        if (ch == table[i].hi) { *outCode = table[i].code; *outShift = YES; return YES; }
    }
    return NO;
}

@implementation TKInjector

+ (void)syncHeldModifiers:(CGEventFlags)heldFlags {
    CGEventFlags clean = heldFlags & kTKTrackedModMask;
    if (clean == g_heldModifiers) return;
    CGEventFlags prev = g_heldModifiers;
    g_heldModifiers = clean;
    transitionModifiers(prev, clean);
}

static void postKeyPair(CGKeyCode keyCode, CGEventFlags flags) {
    CGEventFlags targetMods = (flags & kTKTrackedModMask) | g_heldModifiers;
    BOOL needTempTransition = (targetMods != g_heldModifiers);

    if (needTempTransition) {
        transitionModifiers(g_heldModifiers, targetMods);
        usleep(4000);
    }

    CGEventFlags eventFlags = withDeviceModifierBits(targetMods);
    CGEventSourceRef src = sharedEventSource();
    CGEventRef down = CGEventCreateKeyboardEvent(src, keyCode, true);
    CGEventRef up   = CGEventCreateKeyboardEvent(src, keyCode, false);
    if (down && up) {
        CGEventSetIntegerValueField(down, kCGEventSourceUserData, kTKInjectedEventMagic);
        CGEventSetIntegerValueField(up, kCGEventSourceUserData, kTKInjectedEventMagic);
        CGEventSetFlags(down, eventFlags);
        CGEventSetFlags(up, eventFlags);
        CGEventPost(kCGHIDEventTap, down);
        usleep(3000);
        CGEventPost(kCGHIDEventTap, up);
    }
    if (down) CFRelease(down);
    if (up) CFRelease(up);

    if (needTempTransition) {
        // Give WindowServer / Dock / loginwindow a brief window to observe held flags
        // on shortcuts (Cmd+Tab, Cmd+Opt+Esc, Cmd+Space) before releasing one-shot modifiers.
        usleep((keyCode == kTKKeyTab || keyCode == kTKKeyEscape) ? 20000 : 4000);
        transitionModifiers(targetMods, g_heldModifiers);
    }
}

static void postUnicodeChunk(CGKeyCode hintKeyCode, const UniChar *buf, UniCharCount len) {
    if (len == 0) return;
    // Use private source for plain Unicode character injection so stray Shift state never alters glyphs.
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
    CGEventRef down = CGEventCreateKeyboardEvent(src, hintKeyCode, true);
    CGEventRef up   = CGEventCreateKeyboardEvent(src, hintKeyCode, false);
    if (down && up) {
        CGEventSetIntegerValueField(down, kCGEventSourceUserData, kTKInjectedEventMagic);
        CGEventSetIntegerValueField(up, kCGEventSourceUserData, kTKInjectedEventMagic);
        CGEventSetFlags(down, 0);
        CGEventSetFlags(up, 0);
        CGEventKeyboardSetUnicodeString(down, len, buf);
        CGEventKeyboardSetUnicodeString(up, len, buf);
        CGEventPost(kCGHIDEventTap, down);
        CGEventPost(kCGHIDEventTap, up);
    }
    if (down) CFRelease(down);
    if (up) CFRelease(up);
    if (src) CFRelease(src);
}

+ (void)sendVirtualKey:(CGKeyCode)keyCode flags:(CGEventFlags)flags {
    postKeyPair(keyCode, flags);
}

+ (void)sendEscapeWithModifiers:(CGEventFlags)modifiers {
    postKeyPair(kTKKeyEscape, modifiers);
}

+ (void)deleteBackwardCount:(NSUInteger)count modifiers:(CGEventFlags)modifiers {
    for (NSUInteger i = 0; i < count; i++) {
        postKeyPair(kTKKeyDelete, modifiers);
        if (count > 1) usleep(2500);
    }
}

+ (void)deleteBackwardCount:(NSUInteger)count {
    [self deleteBackwardCount:count modifiers:0];
}

+ (void)insertText:(NSString *)text {
    [self insertText:text modifiers:0 preferVirtualKeycodes:NO];
}

+ (void)insertText:(NSString *)text modifiers:(CGEventFlags)modifiers preferVirtualKeycodes:(BOOL)preferVK {
    if (!text.length) return;

    if (text.length == 1) {
        unichar ch = [text characterAtIndex:0];
        if (ch == 0x2019 || ch == 0x2018) ch = '\'';
        if (ch == 0x201C || ch == 0x201D) ch = '"';

        if (ch == '\n' || ch == '\r') { postKeyPair(kTKKeyReturn, modifiers); return; }
        if (ch == '\t')               { postKeyPair(kTKKeyTab,    modifiers); return; }
        if (ch == ' ')                { postKeyPair(kTKKeySpace,  modifiers); return; }
        if (ch == 0x1b)               { postKeyPair(kTKKeyEscape, modifiers); return; }
        if (ch == 0x7f || ch == 0x08) { postKeyPair(kTKKeyDelete, modifiers); return; }

        CGKeyCode vk = 0;
        BOOL needShift = NO;
        BOOL mapped = asciiToVirtualKey(ch, &vk, &needShift);
        if (mapped && (modifiers != 0 || preferVK)) {
            CGEventFlags f = modifiers;
            if (needShift) f |= kCGEventFlagMaskShift;
            postKeyPair(vk, f);
            return;
        }
        if (mapped && modifiers == 0) {
            UniChar u = (UniChar)ch;
            postUnicodeChunk(vk, &u, 1);
            return;
        }
    }

    // Stream UTF-16 code units (Emoji, accented characters, CJK, Cyrillic, Arabic, Hangul, predictions)
    NSUInteger len = text.length;
    NSUInteger i = 0;
    while (i < len) {
        unichar ch = [text characterAtIndex:i];
        if (ch == '\n' || ch == '\r') { postKeyPair(kTKKeyReturn, modifiers); i++; continue; }
        if (ch == '\t')               { postKeyPair(kTKKeyTab,    modifiers); i++; continue; }
        if (ch == 0x1b)               { postKeyPair(kTKKeyEscape, modifiers); i++; continue; }
        UniChar chunk[20];
        UniCharCount clen = 0;
        while (i < len && clen < 16) {
            unichar c = [text characterAtIndex:i];
            if (c == '\n' || c == '\r' || c == '\t' || c == 0x1b) break;
            chunk[clen++] = c;
            i++;
            if (c >= 0xD800 && c <= 0xDBFF && i < len) {
                chunk[clen++] = [text characterAtIndex:i++];
            }
        }
        postUnicodeChunk(0, chunk, clen);
        if (i < len) usleep(2500);
    }
}

+ (void)sendUndo  { postKeyPair(kTKKeyZ, kCGEventFlagMaskCommand); }
+ (void)sendRedo  { postKeyPair(kTKKeyZ, kCGEventFlagMaskCommand | kCGEventFlagMaskShift); }
+ (void)sendPaste { postKeyPair(kTKKeyV, kCGEventFlagMaskCommand); }
+ (void)sendCopy  { postKeyPair(kTKKeyC, kCGEventFlagMaskCommand); }
+ (void)sendCut   { postKeyPair(kTKKeyX, kCGEventFlagMaskCommand); }

@end
