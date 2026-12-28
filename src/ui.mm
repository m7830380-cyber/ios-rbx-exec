#include "ui.hpp"
#include "runtime.hpp"

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>

#include <algorithm>
#include <mutex>
#include <string>

@interface AlterrorOverlayController : NSObject <UITextViewDelegate>
@property(nonatomic, weak) UIWindow* hostWindow;
@property(nonatomic, strong) UIButton* toggleBtn;
@property(nonatomic, strong) UIView* panelView;
@property(nonatomic, strong) UIView* headerView;
@property(nonatomic, strong) UIView* statusDot;
@property(nonatomic, strong) UILabel* statusLabel;
@property(nonatomic, strong) UITextView* editorView;
@property(nonatomic, strong) UIButton* execBtn;
@property(nonatomic, strong) NSTimer* syncTimer;
@property(nonatomic, assign) int lastAttachedState;
@end

@implementation AlterrorOverlayController

+ (instancetype)shared {
    static AlterrorOverlayController* instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[AlterrorOverlayController alloc] init];
    });
    return instance;
}

- (instancetype)init {
    if ((self = [super init])) {
        _lastAttachedState = -1;
    }
    return self;
}

- (void)start {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self ensureAttached];
        if (!self.syncTimer) {
            self.syncTimer = [NSTimer scheduledTimerWithTimeInterval:0.75
                                                              target:self
                                                            selector:@selector(onTick)
                                                            userInfo:nil
                                                             repeats:YES];
            self.syncTimer.tolerance = 0.25;
        }
    });
}

- (UIWindow*)findActiveWindow {
    UIApplication* app = [UIApplication sharedApplication];
    if (!app) return nil;

    for (UIScene* scene in app.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene* ws = (UIWindowScene*)scene;
        if (ws.activationState != UISceneActivationStateForegroundActive &&
            ws.activationState != UISceneActivationStateForegroundInactive) {
            continue;
        }
        for (UIWindow* w in ws.windows) {
            if (w.isKeyWindow && !w.hidden && w.bounds.size.width > 100.0) {
                return w;
            }
        }
        for (UIWindow* w in ws.windows) {
            if (!w.hidden && w.bounds.size.width > 100.0 && w.bounds.size.height > 100.0) {
                return w;
            }
        }
    }
    return nil;
}

- (void)buildViewsInBounds:(CGRect)bounds {
    if (!self.toggleBtn) {
        UIButton* btn = [UIButton buttonWithType:UIButtonTypeSystem];
        btn.frame = CGRectMake(MAX(16.0, bounds.size.width - 68.0), 86.0, 48.0, 48.0);
        btn.backgroundColor = [UIColor colorWithRed:0.08 green:0.09 blue:0.12 alpha:0.90];
        [btn setTitle:@"A" forState:UIControlStateNormal];
        [btn setTitleColor:[UIColor colorWithRed:0.25 green:0.62 blue:1.0 alpha:1.0]
                  forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont boldSystemFontOfSize:22.0];
        btn.layer.cornerRadius = 14.0;
        btn.layer.borderWidth = 1.2;
        btn.layer.borderColor = [UIColor colorWithRed:0.25 green:0.62 blue:1.0 alpha:0.55].CGColor;
        btn.layer.shadowColor = [UIColor blackColor].CGColor;
        btn.layer.shadowOpacity = 0.45;
        btn.layer.shadowRadius = 6.0;
        btn.layer.shadowOffset = CGSizeMake(0, 2);
        btn.layer.shadowPath = [UIBezierPath bezierPathWithRoundedRect:btn.bounds cornerRadius:14.0].CGPath;
        btn.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleBottomMargin;

        [btn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
        UIPanGestureRecognizer* pan =
            [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onTogglePan:)];
        [btn addGestureRecognizer:pan];
        self.toggleBtn = btn;
    }

    if (!self.panelView) {
        CGFloat w = MIN(bounds.size.width - 28.0, 460.0);
        CGFloat h = MIN(bounds.size.height - 90.0, 310.0);
        CGRect frame = CGRectMake((bounds.size.width - w) * 0.5, (bounds.size.height - h) * 0.5, w, h);

        UIView* panel = [[UIView alloc] initWithFrame:frame];
        panel.backgroundColor = [UIColor colorWithRed:0.07 green:0.08 blue:0.10 alpha:0.95];
        panel.layer.cornerRadius = 14.0;
        panel.layer.borderWidth = 1.0;
        panel.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.14].CGColor;
        panel.layer.shadowColor = [UIColor blackColor].CGColor;
        panel.layer.shadowOpacity = 0.55;
        panel.layer.shadowRadius = 14.0;
        panel.layer.shadowOffset = CGSizeMake(0, 6);
        panel.layer.shadowPath = [UIBezierPath bezierPathWithRoundedRect:panel.bounds cornerRadius:14.0].CGPath;
        panel.hidden = YES;
        panel.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin |
                                 UIViewAutoresizingFlexibleRightMargin |
                                 UIViewAutoresizingFlexibleTopMargin |
                                 UIViewAutoresizingFlexibleBottomMargin;

        // Header bar
        UIView* header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, w, 42.0)];
        header.backgroundColor = [UIColor colorWithRed:0.11 green:0.12 blue:0.15 alpha:1.0];
        header.layer.cornerRadius = 14.0;
        header.layer.maskedCorners = kCALayerMinXMinYCorner | kCALayerMaxXMinYCorner;
        header.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        UIPanGestureRecognizer* hdrPan =
            [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanelPan:)];
        [header addGestureRecognizer:hdrPan];
        [panel addSubview:header];
        self.headerView = header;

        UIView* dot = [[UIView alloc] initWithFrame:CGRectMake(14.0, 16.0, 10.0, 10.0)];
        dot.layer.cornerRadius = 5.0;
        dot.backgroundColor = [UIColor colorWithRed:1.0 green:0.84 blue:0.04 alpha:1.0];
        [header addSubview:dot];
        self.statusDot = dot;

        UILabel* title = [[UILabel alloc] initWithFrame:CGRectMake(32.0, 0, 120.0, 42.0)];
        title.text = @"Alterror";
        title.textColor = [UIColor whiteColor];
        title.font = [UIFont boldSystemFontOfSize:15.0];
        [header addSubview:title];

        UILabel* status = [[UILabel alloc] initWithFrame:CGRectMake(108.0, 0, w - 160.0, 42.0)];
        status.text = @"Waiting for VM";
        status.textColor = [UIColor colorWithWhite:0.70 alpha:1.0];
        status.font = [UIFont systemFontOfSize:12.0];
        status.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        [header addSubview:status];
        self.statusLabel = status;

        UIButton* closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        closeBtn.frame = CGRectMake(w - 44.0, 4.0, 36.0, 34.0);
        [closeBtn setTitle:@"✕" forState:UIControlStateNormal];
        [closeBtn setTitleColor:[UIColor colorWithWhite:0.75 alpha:1.0] forState:UIControlStateNormal];
        closeBtn.titleLabel.font = [UIFont boldSystemFontOfSize:16.0];
        closeBtn.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin;
        [closeBtn addTarget:self action:@selector(hidePanel) forControlEvents:UIControlEventTouchUpInside];
        [header addSubview:closeBtn];

        // Code editor
        UITextView* tv = [[UITextView alloc] initWithFrame:CGRectMake(10.0, 50.0, w - 20.0, h - 108.0)];
        tv.backgroundColor = [UIColor colorWithRed:0.05 green:0.05 blue:0.07 alpha:1.0];
        tv.textColor = [UIColor colorWithRed:0.92 green:0.94 blue:0.98 alpha:1.0];
        tv.font = [UIFont fontWithName:@"Menlo" size:13.0] ?: [UIFont monospacedSystemFontOfSize:13.0 weight:UIFontWeightRegular];
        tv.layer.cornerRadius = 8.0;
        tv.layer.borderWidth = 1.0;
        tv.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.08].CGColor;
        tv.autocorrectionType = UITextAutocorrectionTypeNo;
        tv.autocapitalizationType = UITextAutocapitalizationTypeNone;
        tv.spellCheckingType = UITextSpellCheckingTypeNo;
        tv.smartQuotesType = UITextSmartQuotesTypeNo;
        tv.smartDashesType = UITextSmartDashesTypeNo;
        tv.smartInsertDeleteType = UITextSmartInsertDeleteTypeNo;
        tv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        tv.text = @"print(\"[Alterror] hello from iOS!\")\nprintidentity()";
        tv.delegate = self;

        UIToolbar* kbBar = [[UIToolbar alloc] initWithFrame:CGRectMake(0, 0, w, 40.0)];
        kbBar.barStyle = UIBarStyleBlack;
        UIBarButtonItem* kbPaste = [[UIBarButtonItem alloc] initWithTitle:@"Paste"
                                                                    style:UIBarButtonItemStylePlain
                                                                   target:self
                                                                   action:@selector(onPaste)];
        UIBarButtonItem* kbClear = [[UIBarButtonItem alloc] initWithTitle:@"Clear"
                                                                    style:UIBarButtonItemStylePlain
                                                                   target:self
                                                                   action:@selector(onClear)];
        UIBarButtonItem* kbRun = [[UIBarButtonItem alloc] initWithTitle:@"Run"
                                                                  style:UIBarButtonItemStyleDone
                                                                 target:self
                                                                 action:@selector(onExecute)];
        UIBarButtonItem* flex = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace
                                                                              target:nil
                                                                              action:nil];
        UIBarButtonItem* kbDone = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                                                target:self
                                                                                action:@selector(dismissKeyboard)];
        kbBar.items = @[ kbPaste, kbClear, kbRun, flex, kbDone ];
        tv.inputAccessoryView = kbBar;
        [panel addSubview:tv];
        self.editorView = tv;

        // Bottom bar
        CGFloat by = h - 48.0;
        CGFloat bw = (w - 36.0) / 3.0;

        UIButton* execBtn = [self makeActionButton:@"Execute"
                                             frame:CGRectMake(10.0, by, bw, 36.0)
                                             color:[UIColor colorWithRed:0.04 green:0.52 blue:1.0 alpha:1.0]
                                            action:@selector(onExecute)];
        execBtn.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleRightMargin;
        [panel addSubview:execBtn];
        self.execBtn = execBtn;

        UIButton* pasteRunBtn = [self makeActionButton:@"Paste & Run"
                                                 frame:CGRectMake(18.0 + bw, by, bw, 36.0)
                                                 color:[UIColor colorWithRed:0.18 green:0.20 blue:0.26 alpha:1.0]
                                                action:@selector(onPasteAndRun)];
        pasteRunBtn.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin;
        [panel addSubview:pasteRunBtn];

        UIButton* clearBtn = [self makeActionButton:@"Clear"
                                              frame:CGRectMake(26.0 + bw * 2.0, by, bw, 36.0)
                                              color:[UIColor colorWithRed:0.18 green:0.20 blue:0.26 alpha:1.0]
                                             action:@selector(onClear)];
        clearBtn.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleLeftMargin;
        [panel addSubview:clearBtn];

        self.panelView = panel;
    }
}

- (UIButton*)makeActionButton:(NSString*)title frame:(CGRect)frame color:(UIColor*)bg action:(SEL)sel {
    UIButton* b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = frame;
    b.backgroundColor = bg;
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:13.0];
    b.layer.cornerRadius = 8.0;
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)ensureAttached {
    UIWindow* win = [self findActiveWindow];
    if (!win) return;

    [self buildViewsInBounds:win.bounds];

    if (self.hostWindow != win || self.toggleBtn.superview != win) {
        [self.toggleBtn removeFromSuperview];
        [self.panelView removeFromSuperview];
        [win addSubview:self.panelView];
        [win addSubview:self.toggleBtn];
        self.hostWindow = win;
    } else {
        NSArray<UIView*>* subs = win.subviews;
        const NSUInteger cnt = subs.count;
        if (!self.panelView.hidden) {
            if (cnt < 2 || subs[cnt - 1] != self.toggleBtn || subs[cnt - 2] != self.panelView) {
                [win bringSubviewToFront:self.panelView];
                [win bringSubviewToFront:self.toggleBtn];
            }
        } else if (cnt == 0 || subs[cnt - 1] != self.toggleBtn) {
            [win bringSubviewToFront:self.toggleBtn];
        }
    }
}

- (void)onTick {
    [self ensureAttached];
    const int attached = alterror::is_attached() ? 1 : 0;
    if (attached != self.lastAttachedState) {
        self.lastAttachedState = attached;
        if (attached) {
            self.statusDot.backgroundColor = [UIColor colorWithRed:0.19 green:0.82 blue:0.35 alpha:1.0];
            self.statusLabel.text = @"Attached (Lv.8)";
        } else {
            self.statusDot.backgroundColor = [UIColor colorWithRed:1.0 green:0.84 blue:0.04 alpha:1.0];
            self.statusLabel.text = @"Waiting for Game VM";
        }
    }
}

- (void)togglePanel {
    [self ensureAttached];
    self.panelView.hidden = !self.panelView.hidden;
    if (!self.panelView.hidden) {
        CGRect b = self.hostWindow.bounds;
        CGFloat w = MIN(b.size.width - 28.0, 460.0);
        CGFloat h = MIN(b.size.height - 90.0, 310.0);
        self.panelView.frame = CGRectMake((b.size.width - w) * 0.5, (b.size.height - h) * 0.5, w, h);
        self.panelView.layer.shadowPath =
            [UIBezierPath bezierPathWithRoundedRect:self.panelView.bounds cornerRadius:14.0].CGPath;
        [self.hostWindow bringSubviewToFront:self.panelView];
        [self.hostWindow bringSubviewToFront:self.toggleBtn];
    } else {
        [self dismissKeyboard];
    }
}

- (void)hidePanel {
    self.panelView.hidden = YES;
    [self dismissKeyboard];
}

- (void)dismissKeyboard {
    [self.editorView resignFirstResponder];
}

- (void)onClear {
    self.editorView.text = @"";
}

- (void)onPaste {
    NSString* clip = [UIPasteboard generalPasteboard].string;
    if (clip.length > 0) {
        self.editorView.text = clip;
    }
}

- (void)onExecute {
    [self dismissKeyboard];
    NSString* text = self.editorView.text;
    if (text.length == 0) {
        [self.execBtn setTitle:@"Empty!" forState:UIControlStateNormal];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.9 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
                           [self.execBtn setTitle:@"Execute" forState:UIControlStateNormal];
                       });
        return;
    }

    const char* utf8 = [text UTF8String];
    if (!utf8 || utf8[0] == '\0') return;
    std::string src(utf8);
    alterror::enqueue_script(std::move(src), "@alterror_ui");

    NSString* feedback = alterror::is_attached() ? @"Executed!" : @"Queued...";
    [self.execBtn setTitle:feedback forState:UIControlStateNormal];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.9 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
                       [self.execBtn setTitle:@"Execute" forState:UIControlStateNormal];
                   });
}

- (void)onPasteAndRun {
    [self onPaste];
    [self onExecute];
}

- (void)clampView:(UIView*)view inBounds:(CGRect)b {
    CGRect f = view.frame;
    f.origin.x = MAX(8.0, MIN(b.size.width - f.size.width - 8.0, f.origin.x));
    f.origin.y = MAX(32.0, MIN(b.size.height - f.size.height - 8.0, f.origin.y));
    view.frame = f;
}

- (void)onTogglePan:(UIPanGestureRecognizer*)pan {
    UIView* v = pan.view;
    UIView* sup = v.superview;
    if (!sup) return;
    CGPoint t = [pan translationInView:sup];
    CGRect f = v.frame;
    f.origin.x += t.x;
    f.origin.y += t.y;
    v.frame = f;
    [self clampView:v inBounds:sup.bounds];
    [pan setTranslation:CGPointZero inView:sup];
}

- (void)onPanelPan:(UIPanGestureRecognizer*)pan {
    UIView* sup = self.panelView.superview;
    if (!sup) return;
    CGPoint t = [pan translationInView:sup];
    CGRect f = self.panelView.frame;
    f.origin.x += t.x;
    f.origin.y += t.y;
    self.panelView.frame = f;
    [self clampView:self.panelView inBounds:sup.bounds];
    [pan setTranslation:CGPointZero inView:sup];
}

@end

namespace alterror {

void start_ui() {
    static std::once_flag ui_once;
    std::call_once(ui_once, []() {
        [[AlterrorOverlayController shared] start];
    });
}

} // namespace alterror
