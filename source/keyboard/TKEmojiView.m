/*
 * TKEmojiView.m - Continuous multi-section Emoji keyboard backed directly by
 *                 macOS EmojiFoundation.framework (all Apple categories,
 *                 Unicode emojis including flags, SF Symbol category tabs
 *                 synced with scroll position, and skin-tone variant chooser).
 */

#import "TKEmojiView.h"
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>

@interface TKEmojiCell : UICollectionViewCell
@property (nonatomic, strong) UIButton *button;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, copy, nullable) void (^onTap)(void);
@property (nonatomic, copy, nullable) void (^onLongPress)(UIView *anchorView);
@end

@implementation TKEmojiCell
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.button = [UIButton buttonWithType:UIButtonTypeCustom];
        self.button.frame = self.contentView.bounds;
        self.button.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        self.button.titleLabel.font = [UIFont systemFontOfSize:31.0];
        self.button.titleLabel.adjustsFontSizeToFitWidth = YES;
        self.button.titleLabel.minimumScaleFactor = 0.72;
        self.button.titleLabel.textAlignment = NSTextAlignmentCenter;
        self.button.clipsToBounds = NO;
        self.contentView.clipsToBounds = NO;
        self.button.layer.cornerRadius = 10.0;
        self.button.layer.cornerCurve = kCACornerCurveContinuous;
        [self.button addTarget:self action:@selector(handleDown) forControlEvents:UIControlEventTouchDown];
        [self.button addTarget:self action:@selector(handleCancel) forControlEvents:UIControlEventTouchCancel | UIControlEventTouchDragExit];
        [self.button addTarget:self action:@selector(handleTap) forControlEvents:UIControlEventTouchUpInside];

        UILongPressGestureRecognizer *lp = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleLongPress:)];
        lp.minimumPressDuration = 0.38;
        [self.button addGestureRecognizer:lp];
        [self.contentView addSubview:self.button];
    }
    return self;
}
- (UIColor *)highlightColor {
    return self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.22]
        : [[UIColor blackColor] colorWithAlphaComponent:0.12];
}
- (void)handleDown {
    self.button.backgroundColor = [self highlightColor];
    self.button.transform = CGAffineTransformMakeScale(1.14, 1.14);
}
- (void)prepareForReuse {
    [super prepareForReuse];
    self.onTap = nil;
    self.onLongPress = nil;
    self.button.backgroundColor = [UIColor clearColor];
    self.button.transform = CGAffineTransformIdentity;
}
- (void)handleCancel {
    self.button.backgroundColor = [UIColor clearColor];
    self.button.transform = CGAffineTransformIdentity;
}
- (void)handleTap {
    self.button.backgroundColor = [self highlightColor];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(85 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        self.button.backgroundColor = [UIColor clearColor];
        self.button.transform = CGAffineTransformIdentity;
    });
    if (self.onTap) self.onTap();
}
- (void)handleLongPress:(UILongPressGestureRecognizer *)gr {
    if (gr.state == UIGestureRecognizerStateBegan) {
        self.button.backgroundColor = [UIColor clearColor];
        self.button.transform = CGAffineTransformIdentity;
        if (self.onLongPress) self.onLongPress(self.button);
    }
}
@end

@interface TKEmojiView () <UICollectionViewDataSource, UICollectionViewDelegate, UICollectionViewDelegateFlowLayout>
@property (nonatomic, strong) UICollectionView *collectionView;
@property (nonatomic, strong) UILabel *sectionTitleLabel;
@property (nonatomic, strong) NSArray<NSArray<NSString *> *> *categoryEmojis;
@property (nonatomic, strong) NSArray<NSString *> *categoryTitles;
@property (nonatomic, strong) NSArray<NSString *> *categorySymbolNames;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSArray<NSString *> *> *skinToneMap;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSString *> *preferredSkinTones;
@property (nonatomic, strong) NSMutableArray<NSString *> *recents;
@property (nonatomic, strong) NSMutableArray<UIButton *> *tabButtons;
@property (nonatomic, assign) NSInteger selectedCategory;
@property (nonatomic, strong, nullable) UIView *skinToneOverlay;
@property (nonatomic, strong, nullable) NSTimer *delRepeatTimer;
@end

@implementation TKEmojiView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        _darkMode = YES;
        _skinToneMap = [NSMutableDictionary dictionary];
        NSDictionary *savedTones = [[NSUserDefaults standardUserDefaults] dictionaryForKey:@"TKPreferredSkinTones"];
        _preferredSkinTones = savedTones ? [savedTones mutableCopy] : [NSMutableDictionary dictionary];
        [self loadSystemEmojiCatalog];
        [self buildUI];
    }
    return self;
}

- (void)dealloc {
    [self.delRepeatTimer invalidate];
}

- (void)setDarkMode:(BOOL)darkMode {
    _darkMode = darkMode;
    [self applyTheme];
}

- (void)applyTheme {
    BOOL darkMode = _darkMode;
    UIColor *ink = darkMode ? [UIColor whiteColor] : [UIColor colorWithWhite:0.08 alpha:1.0];
    UIColor *subInk = darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.55]
        : [[UIColor blackColor] colorWithAlphaComponent:0.48];
    UIColor *btnBg = darkMode
        ? [UIColor colorWithWhite:0.27 alpha:0.94]
        : [UIColor colorWithRed:0.695 green:0.715 blue:0.745 alpha:0.96];
    CGColorRef borderCol = darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.10].CGColor
        : [[UIColor blackColor] colorWithAlphaComponent:0.06].CGColor;
    self.sectionTitleLabel.textColor = subInk;
    UIButton *abc = (UIButton *)[self viewWithTag:9001];
    UIButton *del = (UIButton *)[self viewWithTag:9002];
    if ([abc isKindOfClass:[UIButton class]]) {
        [abc setTitleColor:ink forState:UIControlStateNormal];
        abc.backgroundColor = btnBg;
        abc.layer.borderColor = borderCol;
    }
    if ([del isKindOfClass:[UIButton class]]) {
        del.tintColor = ink;
        del.backgroundColor = btnBg;
        del.layer.borderColor = borderCol;
    }
    for (TKEmojiCell *cell in self.collectionView.visibleCells) {
        cell.darkMode = darkMode;
    }
    [self updateTabHighlight];
}

- (void)loadSystemEmojiCatalog {
    dlopen("/System/Library/PrivateFrameworks/EmojiFoundation.framework/Versions/A/EmojiFoundation", RTLD_NOW);
    Class catCls = objc_getClass("EMFEmojiCategory");
    self.recents = [NSMutableArray arrayWithArray:@[
        @"😀", @"😂", @"❤️", @"🔥", @"👍", @"🎉", @"✨", @"😭", @"🙏", @"😍",
        @"🤔", @"👏", @"💯", @"🚀", @"😎", @"🥳", @"🥰", @"😅", @"🙌", @"💀",
        @"🇺🇸", @"🇬🇧", @"🇯🇵", @"🇨🇳", @"🇫🇷", @"🇩🇪", @"🇨🇦", @"🇰🇷"
    ]];
    NSArray<NSString *> *saved = [[NSUserDefaults standardUserDefaults] stringArrayForKey:@"TKRecentEmojis"];
    if (saved.count > 0) self.recents = [saved mutableCopy];

    NSMutableArray<NSArray<NSString *> *> *cats = [NSMutableArray array];
    NSMutableArray<NSString *> *titles = [NSMutableArray array];
    NSMutableArray<NSString *> *symbols = [NSMutableArray array];

    [cats addObject:self.recents];
    [titles addObject:@"FREQUENTLY USED"];
    [symbols addObject:@"clock"];

    NSDictionary<NSString *, NSArray<NSString *> *> *metaByID = @{
        @"EMFEmojiCategoryPeople":          @[@"SMILEYS & PEOPLE", @"face.smiling"],
        @"EMFEmojiCategoryNature":          @[@"ANIMALS & NATURE", @"pawprint.fill"],
        @"EMFEmojiCategoryFoodAndDrink":    @[@"FOOD & DRINK",     @"fork.knife"],
        @"EMFEmojiCategoryActivity":        @[@"ACTIVITY",         @"soccerball"],
        @"EMFEmojiCategoryTravelAndPlaces": @[@"TRAVEL & PLACES",  @"car.fill"],
        @"EMFEmojiCategoryObjects":         @[@"OBJECTS",          @"lightbulb.fill"],
        @"EMFEmojiCategorySymbols":         @[@"SYMBOLS",          @"number"],
        @"EMFEmojiCategoryFlags":           @[@"FLAGS",            @"flag.fill"],
    };

    Class locCls = objc_getClass("EMFEmojiLocaleData");
    id localeData = nil;
    if (locCls && [locCls respondsToSelector:sel_registerName("emojiLocaleDataWithLocaleIdentifier:")]) {
        localeData = ((id (*)(id, SEL, id))objc_msgSend)(locCls, sel_registerName("emojiLocaleDataWithLocaleIdentifier:"), @"en");
    }

    if (catCls) {
        SEL selList = sel_registerName("categoryIdentifierList");
        SEL selCat = sel_registerName("categoryWithIdentifier:");
        SEL selToks = sel_registerName("emojiTokensForLocaleData:");
        SEL selStr = sel_registerName("string");
        SEL selLocName = sel_registerName("localizedName");
        SEL selSupportsSkin = sel_registerName("supportsSkinToneVariants");
        SEL selSkinStrings = sel_registerName("_skinToneVariantStrings");

        NSArray<NSString *> *allIDs = [catCls respondsToSelector:selList]
            ? ((id (*)(id, SEL))objc_msgSend)(catCls, selList)
            : @[];

        for (NSString *cid in allIDs) {
            if ([cid containsString:@"Prepopulated"] || [cid containsString:@"Recents"]) continue;
            id cat = ((id (*)(id, SEL, id))objc_msgSend)(catCls, selCat, cid);
            NSArray *toks = cat ? ((id (*)(id, SEL, id))objc_msgSend)(cat, selToks, localeData) : nil;
            NSMutableArray<NSString *> *strs = [NSMutableArray arrayWithCapacity:toks.count];
            for (id tok in toks) {
                NSString *s = ((id (*)(id, SEL))objc_msgSend)(tok, selStr);
                if (!s.length) continue;
                [strs addObject:s];
                if ([tok respondsToSelector:selSupportsSkin] &&
                    ((BOOL (*)(id, SEL))objc_msgSend)(tok, selSupportsSkin) &&
                    [tok respondsToSelector:selSkinStrings]) {
                    NSArray<NSString *> *variants = ((id (*)(id, SEL))objc_msgSend)(tok, selSkinStrings);
                    if ([variants isKindOfClass:[NSArray class]] && variants.count > 1) {
                        self.skinToneMap[s] = variants;
                    }
                }
            }
            if (strs.count > 0) {
                NSArray<NSString *> *meta = metaByID[cid];
                NSString *locTitle = (cat && [cat respondsToSelector:selLocName])
                    ? [((id (*)(id, SEL))objc_msgSend)(cat, selLocName) uppercaseString]
                    : nil;
                [cats addObject:strs];
                [titles addObject:(meta ? meta[0] : (locTitle ?: @"EMOJI"))];
                [symbols addObject:(meta ? meta[1] : @"face.smiling")];
            }
        }
    }
    self.categoryEmojis = cats;
    self.categoryTitles = titles;
    self.categorySymbolNames = symbols;
    self.selectedCategory = (cats.count > 1) ? 1 : 0;
}

- (void)buildUI {
    self.sectionTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.sectionTitleLabel.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightSemibold];
    self.sectionTitleLabel.text = (self.selectedCategory < (NSInteger)self.categoryTitles.count)
        ? self.categoryTitles[(NSUInteger)self.selectedCategory] : @"EMOJI";
    [self addSubview:self.sectionTitleLabel];

    UICollectionViewFlowLayout *layout = [UICollectionViewFlowLayout new];
    layout.scrollDirection = UICollectionViewScrollDirectionHorizontal;
    layout.itemSize = CGSizeMake(52.0, 48.0);
    layout.minimumInteritemSpacing = 4.0;
    layout.minimumLineSpacing = 6.0;
    layout.sectionInset = UIEdgeInsetsMake(4, 10, 6, 18);

    self.collectionView = [[UICollectionView alloc] initWithFrame:CGRectZero collectionViewLayout:layout];
    self.collectionView.backgroundColor = [UIColor clearColor];
    self.collectionView.showsHorizontalScrollIndicator = NO;
    self.collectionView.delaysContentTouches = NO;
    self.collectionView.canCancelContentTouches = YES;
    self.collectionView.dataSource = self;
    self.collectionView.delegate = self;
    [self.collectionView registerClass:[TKEmojiCell class] forCellWithReuseIdentifier:@"emoji"];
    [self addSubview:self.collectionView];

    UIImageSymbolConfiguration *tabCfg = [UIImageSymbolConfiguration configurationWithPointSize:18.0 weight:UIImageSymbolWeightMedium];
    self.tabButtons = [NSMutableArray array];
    for (NSUInteger i = 0; i < self.categorySymbolNames.count; i++) {
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.tag = (NSInteger)i;
        UIImage *sym = [UIImage systemImageNamed:self.categorySymbolNames[i] withConfiguration:tabCfg];
        [b setImage:sym forState:UIControlStateNormal];
        b.layer.cornerRadius = 9.0;
        b.layer.cornerCurve = kCACornerCurveContinuous;
        [b addTarget:self action:@selector(onTapCategory:) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:b];
        [self.tabButtons addObject:b];
    }

    UIButton *abcBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    abcBtn.tag = 9001;
    [abcBtn setTitle:@"ABC" forState:UIControlStateNormal];
    abcBtn.titleLabel.font = [UIFont systemFontOfSize:16.5 weight:UIFontWeightMedium];
    abcBtn.layer.cornerRadius = 8.0;
    abcBtn.layer.cornerCurve = kCACornerCurveContinuous;
    abcBtn.layer.borderWidth = 0.5;
    abcBtn.layer.shadowColor = [UIColor blackColor].CGColor;
    abcBtn.layer.shadowOpacity = 0.22f;
    abcBtn.layer.shadowRadius = 0.5;
    abcBtn.layer.shadowOffset = CGSizeMake(0, 1.0);
    [abcBtn addTarget:self action:@selector(onFooterDown:) forControlEvents:UIControlEventTouchDown];
    [abcBtn addTarget:self action:@selector(onFooterUp:) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel | UIControlEventTouchDragExit];
    [abcBtn addTarget:self action:@selector(onTapABC) forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:abcBtn];

    UIButton *delBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    delBtn.tag = 9002;
    UIImageSymbolConfiguration *delCfg = [UIImageSymbolConfiguration configurationWithPointSize:19.0 weight:UIImageSymbolWeightRegular];
    [delBtn setImage:[UIImage systemImageNamed:@"delete.left" withConfiguration:delCfg] forState:UIControlStateNormal];
    delBtn.layer.cornerRadius = 8.0;
    delBtn.layer.cornerCurve = kCACornerCurveContinuous;
    delBtn.layer.borderWidth = 0.5;
    delBtn.layer.shadowColor = [UIColor blackColor].CGColor;
    delBtn.layer.shadowOpacity = 0.22f;
    delBtn.layer.shadowRadius = 0.5;
    delBtn.layer.shadowOffset = CGSizeMake(0, 1.0);
    [delBtn addTarget:self action:@selector(onDeleteDown:) forControlEvents:UIControlEventTouchDown];
    [delBtn addTarget:self action:@selector(onDeleteUp:) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel | UIControlEventTouchDragExit];
    [self addSubview:delBtn];

    [self applyTheme];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat w = self.bounds.size.width;
    CGFloat h = self.bounds.size.height;
    CGFloat headerH = 22.0;
    CGFloat footerH = 54.0;
    self.sectionTitleLabel.frame = CGRectMake(16.0, 4.0, w - 32.0, headerH - 4.0);
    self.collectionView.frame = CGRectMake(0, headerH, w, MAX(40.0, h - headerH - footerH));

    UIView *abc = [self viewWithTag:9001];
    UIView *del = [self viewWithTag:9002];
    CGFloat pad = 12.0;
    CGFloat btnH = 42.0;
    CGFloat y = h - footerH + 6.0;
    abc.frame = CGRectMake(pad, y, 88.0, btnH);
    del.frame = CGRectMake(w - pad - 88.0, y, 88.0, btnH);

    CGFloat tabsStart = CGRectGetMaxX(abc.frame) + 16.0;
    CGFloat tabsW = CGRectGetMinX(del.frame) - 16.0 - tabsStart;
    NSUInteger count = self.tabButtons.count;
    if (count > 0 && tabsW > 0) {
        CGFloat itemW = MIN(62.0, tabsW / (CGFloat)count);
        CGFloat totalW = itemW * (CGFloat)count;
        CGFloat x0 = tabsStart + (tabsW - totalW) * 0.5;
        for (NSUInteger i = 0; i < count; i++) {
            self.tabButtons[i].frame = CGRectMake(x0 + i * itemW + 3.0, y, itemW - 6.0, btnH);
        }
    }
}

- (void)updateTabHighlight {
    UIColor *hi = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.22]
        : [[UIColor blackColor] colorWithAlphaComponent:0.12];
    UIColor *activeTint = self.darkMode ? [UIColor whiteColor] : [UIColor colorWithWhite:0.08 alpha:1.0];
    UIColor *idleTint = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.52]
        : [[UIColor blackColor] colorWithAlphaComponent:0.46];
    for (NSUInteger i = 0; i < self.tabButtons.count; i++) {
        BOOL sel = ((NSInteger)i == self.selectedCategory);
        self.tabButtons[i].backgroundColor = sel ? hi : [UIColor clearColor];
        self.tabButtons[i].tintColor = sel ? activeTint : idleTint;
    }
    if (self.selectedCategory >= 0 && self.selectedCategory < (NSInteger)self.categoryTitles.count) {
        self.sectionTitleLabel.text = self.categoryTitles[(NSUInteger)self.selectedCategory];
    }
}

- (void)dismissSkinToneOverlay {
    [self.skinToneOverlay removeFromSuperview];
    self.skinToneOverlay = nil;
}

- (void)showSkinToneChooserForBaseEmoji:(NSString *)baseEmoji variants:(NSArray<NSString *> *)variants anchorView:(UIView *)anchor {
    [self dismissSkinToneOverlay];
    if (variants.count < 2) return;

    UIButton *scrim = [UIButton buttonWithType:UIButtonTypeCustom];
    scrim.frame = self.bounds;
    scrim.backgroundColor = [UIColor clearColor];
    [scrim addTarget:self action:@selector(dismissSkinToneOverlay) forControlEvents:UIControlEventTouchUpInside];

    CGFloat itemW = 48.0;
    CGFloat barW = (CGFloat)variants.count * itemW + 16.0;
    CGFloat barH = 56.0;
    CGRect anchorRect = [anchor convertRect:anchor.bounds toView:self];
    CGFloat bx = MIN(MAX(12.0, CGRectGetMidX(anchorRect) - barW * 0.5), self.bounds.size.width - barW - 12.0);
    CGFloat by = MAX(8.0, CGRectGetMinY(anchorRect) - barH - 6.0);

    UIView *pill = [[UIView alloc] initWithFrame:CGRectMake(bx, by, barW, barH)];
    pill.backgroundColor = self.darkMode
        ? [UIColor colorWithRed:0.20 green:0.21 blue:0.24 alpha:0.98]
        : [UIColor colorWithWhite:0.99 alpha:0.98];
    pill.layer.cornerRadius = 14.0;
    pill.layer.cornerCurve = kCACornerCurveContinuous;
    pill.layer.borderWidth = 0.75;
    pill.layer.borderColor = (self.darkMode ? [[UIColor whiteColor] colorWithAlphaComponent:0.22] : [[UIColor blackColor] colorWithAlphaComponent:0.12]).CGColor;
    pill.layer.shadowColor = [UIColor blackColor].CGColor;
    pill.layer.shadowOpacity = 0.30f;
    pill.layer.shadowRadius = 10.0;
    pill.layer.shadowOffset = CGSizeMake(0, 4.0);

    for (NSUInteger i = 0; i < variants.count; i++) {
        NSString *v = variants[i];
        UIButton *vb = [UIButton buttonWithType:UIButtonTypeCustom];
        vb.frame = CGRectMake(8.0 + i * itemW, 4.0, itemW, barH - 8.0);
        [vb setTitle:v forState:UIControlStateNormal];
        vb.titleLabel.font = [UIFont systemFontOfSize:30.0];
        vb.layer.cornerRadius = 9.0;
        vb.accessibilityValue = v;
        vb.accessibilityHint = baseEmoji;
        [vb addTarget:self action:@selector(onPickSkinToneVariant:) forControlEvents:UIControlEventTouchUpInside];
        [pill addSubview:vb];
    }

    [scrim addSubview:pill];
    [self addSubview:scrim];
    self.skinToneOverlay = scrim;
}

- (void)onPickSkinToneVariant:(UIButton *)sender {
    NSString *chosen = sender.accessibilityValue;
    NSString *base = sender.accessibilityHint;
    [self dismissSkinToneOverlay];
    if (base.length && chosen.length) {
        self.preferredSkinTones[base] = chosen;
        [[NSUserDefaults standardUserDefaults] setObject:self.preferredSkinTones forKey:@"TKPreferredSkinTones"];
        [self.collectionView reloadData];
    }
    if (chosen.length) {
        [self selectEmojiString:chosen];
    }
}

- (void)onTapCategory:(UIButton *)sender {
    [self dismissSkinToneOverlay];
    NSInteger sec = sender.tag;
    if (sec < 0 || sec >= (NSInteger)self.categoryEmojis.count) return;
    self.selectedCategory = sec;
    [self updateTabHighlight];
    if (self.categoryEmojis[(NSUInteger)sec].count > 0) {
        NSIndexPath *ip = [NSIndexPath indexPathForItem:0 inSection:sec];
        [self.collectionView scrollToItemAtIndexPath:ip
                                    atScrollPosition:UICollectionViewScrollPositionLeft
                                            animated:YES];
    }
}

- (void)onFooterDown:(UIButton *)sender {
    sender.backgroundColor = self.darkMode
        ? [UIColor colorWithWhite:0.52 alpha:0.96]
        : [UIColor colorWithWhite:0.96 alpha:0.98];
}

- (void)onFooterUp:(UIButton *)sender {
    sender.backgroundColor = self.darkMode
        ? [UIColor colorWithWhite:0.27 alpha:0.94]
        : [UIColor colorWithRed:0.695 green:0.715 blue:0.745 alpha:0.96];
}

- (void)onDeleteDown:(UIButton *)sender {
    [self dismissSkinToneOverlay];
    [self onFooterDown:sender];
    [self.delegate emojiViewDidTapBackspace:self];
    [self.delRepeatTimer invalidate];
    __weak typeof(self) ws = self;
    self.delRepeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.36 repeats:NO block:^(NSTimer * _Nonnull t) {
        (void)t;
        TKEmojiView *ss = ws;
        if (!ss) return;
        ss.delRepeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.075 repeats:YES block:^(NSTimer * _Nonnull t2) {
            TKEmojiView *s2 = ws;
            if (!s2) { [t2 invalidate]; return; }
            [s2.delegate emojiViewDidTapBackspace:s2];
        }];
    }];
}

- (void)onDeleteUp:(UIButton *)sender {
    [self onFooterUp:sender];
    [self.delRepeatTimer invalidate];
    self.delRepeatTimer = nil;
}

- (void)onTapABC {
    [self dismissSkinToneOverlay];
    [self.delegate emojiViewDidTapDismissToLetters:self];
}

- (void)scrollViewDidScroll:(UIScrollView *)scrollView {
    (void)scrollView;
    [self dismissSkinToneOverlay];
    NSArray<NSIndexPath *> *vis = [self.collectionView indexPathsForVisibleItems];
    if (vis.count == 0) return;
    NSInteger leftMostSection = NSIntegerMax;
    CGFloat minX = CGFLOAT_MAX;
    for (NSIndexPath *ip in vis) {
        UICollectionViewLayoutAttributes *attr = [self.collectionView layoutAttributesForItemAtIndexPath:ip];
        if (attr && attr.frame.origin.x < minX) {
            minX = attr.frame.origin.x;
            leftMostSection = ip.section;
        }
    }
    if (leftMostSection != NSIntegerMax && leftMostSection != self.selectedCategory) {
        self.selectedCategory = leftMostSection;
        [self updateTabHighlight];
    }
}

- (NSInteger)numberOfSectionsInCollectionView:(UICollectionView *)collectionView {
    (void)collectionView;
    return (NSInteger)self.categoryEmojis.count;
}

- (NSInteger)collectionView:(UICollectionView *)collectionView numberOfItemsInSection:(NSInteger)section {
    (void)collectionView;
    if (section < 0 || section >= (NSInteger)self.categoryEmojis.count) return 0;
    return (NSInteger)self.categoryEmojis[(NSUInteger)section].count;
}

- (__kindof UICollectionViewCell *)collectionView:(UICollectionView *)collectionView cellForItemAtIndexPath:(NSIndexPath *)indexPath {
    TKEmojiCell *cell = [collectionView dequeueReusableCellWithReuseIdentifier:@"emoji" forIndexPath:indexPath];
    cell.darkMode = self.darkMode;
    NSString *base = self.categoryEmojis[(NSUInteger)indexPath.section][(NSUInteger)indexPath.item];
    NSString *display = (indexPath.section > 0 && self.preferredSkinTones[base]) ? self.preferredSkinTones[base] : base;
    [cell.button setTitle:display forState:UIControlStateNormal];

    __weak typeof(self) ws = self;
    cell.onTap = ^{
        [ws selectEmojiString:display];
    };
    NSArray<NSString *> *variants = self.skinToneMap[base];
    if (variants.count > 1) {
        cell.onLongPress = ^(UIView *anchorView) {
            [ws showSkinToneChooserForBaseEmoji:base variants:variants anchorView:anchorView];
        };
    } else {
        cell.onLongPress = nil;
    }
    return cell;
}

- (void)selectEmojiString:(NSString *)emoji {
    if (!emoji.length) return;
    [self.recents removeObject:emoji];
    [self.recents insertObject:emoji atIndex:0];
    if (self.recents.count > 40) [self.recents removeLastObject];
    [[NSUserDefaults standardUserDefaults] setObject:self.recents forKey:@"TKRecentEmojis"];
    [self.delegate emojiView:self didSelectEmoji:emoji];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(95 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        [self.collectionView reloadSections:[NSIndexSet indexSetWithIndex:0]];
    });
}

- (void)collectionView:(UICollectionView *)collectionView didSelectItemAtIndexPath:(NSIndexPath *)indexPath {
    (void)collectionView;
    NSString *base = self.categoryEmojis[(NSUInteger)indexPath.section][(NSUInteger)indexPath.item];
    NSString *display = (indexPath.section > 0 && self.preferredSkinTones[base]) ? self.preferredSkinTones[base] : base;
    [self selectEmojiString:display];
}

@end
