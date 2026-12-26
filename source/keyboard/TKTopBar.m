#import "TKTopBar.h"

@interface TKTopBar ()
@property (nonatomic, strong) UIButton *undoBtn;
@property (nonatomic, strong) UIButton *redoBtn;
@property (nonatomic, strong) UIButton *pasteBtn;

@property (nonatomic, strong) UIView *centerContainer;
@property (nonatomic, strong) UILabel *composingLabel;
@property (nonatomic, strong) UIView *candidateStrip;
@property (nonatomic, strong) UIButton *prevPageBtn;
@property (nonatomic, strong) UIButton *nextPageBtn;
@property (nonatomic, strong) NSMutableArray<UIView *> *candidateViews;
@property (nonatomic, assign) NSUInteger pageStartIndex;
@property (nonatomic, strong) NSMutableArray<NSNumber *> *pageHistory;

@property (nonatomic, strong) UIButton *langBtn;
@property (nonatomic, strong) UIButton *rotLockBtn;
@property (nonatomic, strong) UIButton *emojiBtn;
@property (nonatomic, strong) UIButton *dismissBtn;
@property (nonatomic, strong) UIView *bottomHairline;

@property (nonatomic, copy) NSArray<TKCandidate *> *currentCandidates;
@property (nonatomic, copy, nullable) NSString *currentComposing;
@property (nonatomic, assign) BOOL currentIsPinyin;
@property (nonatomic, assign) NSUInteger visibleEndIndex;
@end

@implementation TKTopBar

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        _darkMode = YES;
        _showLanguageButton = NO;
        _languageBadge = @"EN";
        _candidateViews = [NSMutableArray array];
        _pageHistory = [NSMutableArray array];
        [self buildUI];
        [self applyTheme];
    }
    return self;
}

- (UIButton *)makeIconButton:(NSString *)sfName action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration configurationWithPointSize:16.5 weight:UIImageSymbolWeightRegular];
    [b setImage:[UIImage systemImageNamed:sfName withConfiguration:cfg] forState:UIControlStateNormal];
    b.layer.cornerRadius = 7.0;
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:b];
    return b;
}

- (UIButton *)makeTextPillButton:(NSString *)title action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    [b setTitle:title forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightSemibold];
    b.layer.cornerRadius = 7.0;
    b.layer.cornerCurve = kCACornerCurveContinuous;
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:b];
    return b;
}

- (void)buildUI {
    self.undoBtn  = [self makeIconButton:@"arrow.uturn.backward" action:@selector(onUndo)];
    self.redoBtn  = [self makeIconButton:@"arrow.uturn.forward"  action:@selector(onRedo)];
    self.pasteBtn = [self makeIconButton:@"doc.on.clipboard"     action:@selector(onPaste)];

    self.langBtn    = [self makeTextPillButton:@"EN" action:@selector(onLang)];
    self.langBtn.hidden = !self.showLanguageButton;
    self.rotLockBtn = [self makeIconButton:@"lock.open.rotation" action:@selector(onRotLock)];
    self.emojiBtn   = [self makeIconButton:@"face.smiling" action:@selector(onEmoji)];
    self.dismissBtn = [self makeIconButton:@"keyboard.chevron.compact.down" action:@selector(onDismiss)];

    self.centerContainer = [UIView new];
    self.centerContainer.backgroundColor = [UIColor clearColor];
    self.centerContainer.hidden = YES;
    [self addSubview:self.centerContainer];

    self.composingLabel = [UILabel new];
    self.composingLabel.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightSemibold];
    self.composingLabel.textAlignment = NSTextAlignmentCenter;
    self.composingLabel.layer.cornerRadius = 6.0;
    self.composingLabel.layer.masksToBounds = YES;
    self.composingLabel.hidden = YES;
    [self.centerContainer addSubview:self.composingLabel];

    self.candidateStrip = [UIView new];
    self.candidateStrip.backgroundColor = [UIColor clearColor];
    self.candidateStrip.clipsToBounds = YES;
    [self.centerContainer addSubview:self.candidateStrip];

    UIImageSymbolConfiguration *chevCfg = [UIImageSymbolConfiguration configurationWithPointSize:13.0 weight:UIImageSymbolWeightSemibold];
    self.prevPageBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.prevPageBtn setImage:[UIImage systemImageNamed:@"chevron.left" withConfiguration:chevCfg] forState:UIControlStateNormal];
    self.prevPageBtn.layer.cornerRadius = 6.0;
    self.prevPageBtn.hidden = YES;
    [self.prevPageBtn addTarget:self action:@selector(onPrevPage) forControlEvents:UIControlEventTouchUpInside];
    [self.centerContainer addSubview:self.prevPageBtn];

    self.nextPageBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.nextPageBtn setImage:[UIImage systemImageNamed:@"chevron.right" withConfiguration:chevCfg] forState:UIControlStateNormal];
    self.nextPageBtn.layer.cornerRadius = 6.0;
    self.nextPageBtn.hidden = YES;
    [self.nextPageBtn addTarget:self action:@selector(onNextPage) forControlEvents:UIControlEventTouchUpInside];
    [self.centerContainer addSubview:self.nextPageBtn];

    self.bottomHairline = [UIView new];
    [self addSubview:self.bottomHairline];
}

- (void)setDarkMode:(BOOL)darkMode {
    if (_darkMode == darkMode) return;
    _darkMode = darkMode;
    [self applyTheme];
    [self rebuildCandidateButtons];
}

- (void)setEmojiActive:(BOOL)emojiActive {
    if (_emojiActive == emojiActive) return;
    _emojiActive = emojiActive;
    [self applyTheme];
}

- (void)setRotationLocked:(BOOL)rotationLocked {
    if (_rotationLocked == rotationLocked) return;
    _rotationLocked = rotationLocked;
    UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration configurationWithPointSize:16.5 weight:UIImageSymbolWeightRegular];
    NSString *sym = rotationLocked ? @"lock.rotation" : @"lock.open.rotation";
    [self.rotLockBtn setImage:[UIImage systemImageNamed:sym withConfiguration:cfg] forState:UIControlStateNormal];
    [self applyTheme];
}

- (void)setShowLanguageButton:(BOOL)showLanguageButton {
    if (_showLanguageButton == showLanguageButton) return;
    _showLanguageButton = showLanguageButton;
    self.langBtn.hidden = !showLanguageButton;
    [self setNeedsLayout];
}

- (void)setLanguageBadge:(NSString *)languageBadge {
    _languageBadge = [languageBadge copy] ?: @"EN";
    [self.langBtn setTitle:_languageBadge forState:UIControlStateNormal];
}

- (void)applyTheme {
    UIColor *ink = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.92]
        : [UIColor colorWithWhite:0.10 alpha:1.0];
    UIColor *pillBg = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.13]
        : [UIColor colorWithRed:0.73 green:0.76 blue:0.805 alpha:0.86];
    UIColor *activePillBg = self.darkMode
        ? [UIColor colorWithRed:0.04 green:0.52 blue:1.00 alpha:0.92]
        : [UIColor colorWithRed:0.00 green:0.48 blue:1.00 alpha:0.94];
    UIColor *activeInk = [UIColor whiteColor];

    for (UIButton *b in @[self.undoBtn, self.redoBtn, self.pasteBtn, self.dismissBtn]) {
        b.tintColor = ink;
        b.backgroundColor = [UIColor clearColor];
    }
    self.emojiBtn.tintColor = self.emojiActive ? activeInk : ink;
    self.emojiBtn.backgroundColor = self.emojiActive ? activePillBg : [UIColor clearColor];
    UIColor *rotLockBg = self.darkMode
        ? [UIColor colorWithRed:1.00 green:0.56 blue:0.12 alpha:0.92]
        : [UIColor colorWithRed:0.95 green:0.46 blue:0.06 alpha:0.94];
    self.rotLockBtn.tintColor = self.rotationLocked ? activeInk : ink;
    self.rotLockBtn.backgroundColor = self.rotationLocked ? rotLockBg : [UIColor clearColor];
    self.prevPageBtn.tintColor = ink;
    self.prevPageBtn.backgroundColor = pillBg;
    self.nextPageBtn.tintColor = ink;
    self.nextPageBtn.backgroundColor = pillBg;

    self.langBtn.tintColor = ink;
    [self.langBtn setTitleColor:ink forState:UIControlStateNormal];
    [self.langBtn setTitleColor:[ink colorWithAlphaComponent:0.65] forState:UIControlStateHighlighted];
    self.langBtn.backgroundColor = pillBg;

    self.composingLabel.textColor = self.darkMode ? [UIColor whiteColor] : [UIColor blackColor];
    self.composingLabel.backgroundColor = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.16]
        : [[UIColor blackColor] colorWithAlphaComponent:0.10];

    self.bottomHairline.backgroundColor = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.10]
        : [[UIColor blackColor] colorWithAlphaComponent:0.09];
}

- (void)updateCandidates:(NSArray<TKCandidate *> *)candidates
         composingBuffer:(nullable NSString *)composing
                isPinyin:(BOOL)isPinyin {
    self.currentCandidates = candidates ?: @[];
    self.currentComposing = composing;
    self.currentIsPinyin = isPinyin;
    self.pageStartIndex = 0;
    [self.pageHistory removeAllObjects];

    BOOL show = (self.currentCandidates.count > 0) || (isPinyin && composing.length > 0);
    self.centerContainer.hidden = !show;
    [self rebuildCandidateButtons];
    [self setNeedsLayout];
}

- (void)rebuildCandidateButtons {
    for (UIView *v in self.candidateViews) [v removeFromSuperview];
    [self.candidateViews removeAllObjects];

    CGFloat cw = self.centerContainer.bounds.size.width;
    CGFloat ch = self.centerContainer.bounds.size.height;
    if (cw < 40 || ch < 16) return;

    UIColor *textColor = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.96]
        : [UIColor colorWithWhite:0.06 alpha:1.0];
    UIColor *firstBg = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.16]
        : [[UIColor blackColor] colorWithAlphaComponent:0.09];
    UIColor *divColor = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.18]
        : [[UIColor blackColor] colorWithAlphaComponent:0.16];

    CGFloat stripX = 0;
    if (self.currentIsPinyin && self.currentComposing.length > 0) {
        self.composingLabel.hidden = NO;
        self.composingLabel.text = [NSString stringWithFormat:@" %@ ", self.currentComposing];
        CGSize sz = [self.composingLabel sizeThatFits:CGSizeMake(180, ch - 12)];
        CGFloat lw = MIN(180.0, MAX(44.0, sz.width + 12.0));
        self.composingLabel.frame = CGRectMake(0, floor((ch - 28.0) * 0.5), lw, 28.0);
        stripX = lw + 10.0;
    } else {
        self.composingLabel.hidden = YES;
    }

    NSUInteger count = self.currentCandidates.count;
    if (!self.currentIsPinyin && count > 0 && count <= 3) {
        self.prevPageBtn.hidden = YES;
        self.nextPageBtn.hidden = YES;
        self.candidateStrip.frame = CGRectMake(stripX, 0, MAX(10.0, cw - stripX), ch);
        CGFloat sw = self.candidateStrip.bounds.size.width;
        CGFloat slotW = MIN(180.0, sw / (CGFloat)count);
        CGFloat totalW = slotW * (CGFloat)count;
        CGFloat x = floor((sw - totalW) * 0.5);

        for (NSUInteger i = 0; i < count; i++) {
            TKCandidate *c = self.currentCandidates[i];
            UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
            btn.tag = (NSInteger)i;
            [btn setTitle:c.surface forState:UIControlStateNormal];
            [btn setTitleColor:textColor forState:UIControlStateNormal];
            btn.titleLabel.font = [UIFont systemFontOfSize:15.5 weight:(i == 0 ? UIFontWeightSemibold : UIFontWeightRegular)];
            btn.layer.cornerRadius = 7.0;
            btn.frame = CGRectMake(x + 4.0, floor((ch - 32.0) * 0.5), slotW - 8.0, 32.0);
            [btn addTarget:self action:@selector(onTapCandidate:) forControlEvents:UIControlEventTouchUpInside];
            [self.candidateStrip addSubview:btn];
            [self.candidateViews addObject:btn];

            x += slotW;
            if (i + 1 < count) {
                UIView *div = [[UIView alloc] initWithFrame:CGRectMake(x - 0.5, floor((ch - 18.0) * 0.5), 1.0, 18.0)];
                div.backgroundColor = divColor;
                [self.candidateStrip addSubview:div];
                [self.candidateViews addObject:div];
            }
        }
        return;
    }

    BOOL showPrev = (self.pageStartIndex > 0);
    CGFloat navReserve = 64.0;
    CGFloat availW = MAX(40.0, cw - stripX - navReserve);
    self.candidateStrip.frame = CGRectMake(stripX, 0, availW, ch);

    CGFloat x = 0;
    NSUInteger idx = self.pageStartIndex;
    while (idx < count) {
        TKCandidate *c = self.currentCandidates[idx];
        UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
        btn.tag = (NSInteger)idx;
        [btn setTitle:c.surface forState:UIControlStateNormal];
        [btn setTitleColor:textColor forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont systemFontOfSize:18.0 weight:(idx == 0 ? UIFontWeightSemibold : UIFontWeightRegular)];
        btn.layer.cornerRadius = 7.0;
        btn.backgroundColor = (idx == 0) ? firstBg : [UIColor clearColor];

        CGSize sz = [btn.titleLabel sizeThatFits:CGSizeMake(220, 32.0)];
        CGFloat bw = MAX(38.0, ceil(sz.width) + 20.0);
        if (x > 0 && x + bw > availW) break;

        btn.frame = CGRectMake(x, floor((ch - 32.0) * 0.5), bw, 32.0);
        [btn addTarget:self action:@selector(onTapCandidate:) forControlEvents:UIControlEventTouchUpInside];
        [self.candidateStrip addSubview:btn];
        [self.candidateViews addObject:btn];

        x += bw;
        idx++;
        if (idx < count && x + 7.0 < availW) {
            UIView *div = [[UIView alloc] initWithFrame:CGRectMake(x + 3.0, floor((ch - 18.0) * 0.5), 1.0, 18.0)];
            div.backgroundColor = divColor;
            [self.candidateStrip addSubview:div];
            [self.candidateViews addObject:div];
            x += 7.0;
        }
    }
    self.visibleEndIndex = idx;

    BOOL showNext = (self.visibleEndIndex < count);
    CGFloat navY = floor((ch - 26.0) * 0.5);
    self.prevPageBtn.hidden = !showPrev;
    self.nextPageBtn.hidden = !showNext;
    self.prevPageBtn.frame = CGRectMake(cw - 58.0, navY, 26.0, 26.0);
    self.nextPageBtn.frame = CGRectMake(cw - 28.0, navY, 26.0, 26.0);
}

- (void)onPrevPage {
    if (self.pageHistory.count > 0) {
        self.pageStartIndex = self.pageHistory.lastObject.unsignedIntegerValue;
        [self.pageHistory removeLastObject];
    } else {
        self.pageStartIndex = 0;
    }
    [self rebuildCandidateButtons];
}

- (void)onNextPage {
    if (self.visibleEndIndex < self.currentCandidates.count && self.visibleEndIndex > self.pageStartIndex) {
        [self.pageHistory addObject:@(self.pageStartIndex)];
        self.pageStartIndex = self.visibleEndIndex;
        [self rebuildCandidateButtons];
    }
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat W = self.bounds.size.width;
    CGFloat H = self.bounds.size.height;
    if (W < 100 || H < 20) return;

    CGFloat padX = 14.0;
    CGFloat btnH = 30.0;
    CGFloat btnY = floor((H - btnH) * 0.5);
    CGFloat iconW = 34.0;
    CGFloat gap = 6.0;

    // Left cluster: [Undo] [Redo] [Paste]
    CGFloat lx = padX;
    self.undoBtn.frame  = CGRectMake(lx, btnY, iconW, btnH); lx += iconW + gap;
    self.redoBtn.frame  = CGRectMake(lx, btnY, iconW, btnH); lx += iconW + gap;
    self.pasteBtn.frame = CGRectMake(lx, btnY, iconW, btnH); lx += iconW + 14.0;

    // Right cluster: ([EN / 拼] if multiple input sources) [🔒] [☺] [⌨️]
    CGFloat rx = W - padX;
    rx -= iconW; self.dismissBtn.frame = CGRectMake(rx, btnY, iconW, btnH); rx -= gap;
    rx -= iconW; self.emojiBtn.frame   = CGRectMake(rx, btnY, iconW, btnH); rx -= gap;
    rx -= iconW; self.rotLockBtn.frame = CGRectMake(rx, btnY, iconW, btnH); rx -= (gap + 2.0);
    if (self.showLanguageButton) {
        CGFloat langW = 38.0;
        rx -= langW;
        self.langBtn.frame = CGRectMake(rx, btnY, langW, btnH);
        rx -= 14.0;
    } else {
        self.langBtn.frame = CGRectZero;
        rx -= 8.0;
    }

    self.centerContainer.frame = CGRectMake(lx, 0, MAX(40.0, rx - lx), H);
    if (!self.centerContainer.hidden) {
        [self rebuildCandidateButtons];
    }

    self.bottomHairline.frame = CGRectMake(0, H - 0.5, W, 0.5);
}

- (void)onUndo    { [self.delegate topBarDidTapUndo]; }
- (void)onRedo    { [self.delegate topBarDidTapRedo]; }
- (void)onPaste   { [self.delegate topBarDidTapPaste]; }
- (void)onLang    { [self.delegate topBarDidTapLanguage]; }
- (void)onRotLock { [self.delegate topBarDidTapRotationLock]; }
- (void)onEmoji   { [self.delegate topBarDidTapEmoji]; }
- (void)onDismiss { [self.delegate topBarDidTapDismiss]; }
- (void)onTapCandidate:(UIButton *)sender {
    [self.delegate topBarDidSelectCandidateAtIndex:(NSUInteger)sender.tag];
}

@end
