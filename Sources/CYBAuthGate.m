#import "CYBAuthGate.h"
#import "CYBKeyClient.h"
#import <Security/Security.h>

static NSString * const CYBKeychainService = @"com.cyber.auth";
static NSString * const CYBKeychainAccount = @"verified-key";
static UIWindow *CYBGateWindow = nil;
static __weak UIWindow *CYBPreviousKeyWindow = nil;
static BOOL CYBGateRetryScheduled = NO;
static dispatch_source_t CYBExpiryTimer = nil;
static NSString * const CYBExpiryDefaultsKey = @"cyber.key.expiry";
static BOOL CYBUnlimitedKey = NO;

static NSTimeInterval CYBNormalizeExpiry(NSTimeInterval value) {
    return value > 10000000000.0 ? value / 1000.0 : value;
}

static void CYBScheduleExpiryGate(NSTimeInterval expiry) {
    if (CYBExpiryTimer) { dispatch_source_cancel(CYBExpiryTimer); CYBExpiryTimer = nil; }
    if (expiry <= 0) return;
    NSTimeInterval delay = MAX(0, expiry - NSDate.date.timeIntervalSince1970);
    CYBExpiryTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(CYBExpiryTimer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)), DISPATCH_TIME_FOREVER, NSEC_PER_SEC / 10);
    dispatch_source_set_event_handler(CYBExpiryTimer, ^{
        if (CYBExpiryTimer) { dispatch_source_cancel(CYBExpiryTimer); CYBExpiryTimer = nil; }
        NSLog(@"[CyberAuth] KEY expiry reached; showing blocking gate");
        [CYBAuthGate presentIfNeeded];
    });
    dispatch_resume(CYBExpiryTimer);
}

static void CYBDeleteKey(void) {
    NSDictionary *query = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
                            (__bridge id)kSecAttrService:CYBKeychainService,
                            (__bridge id)kSecAttrAccount:CYBKeychainAccount};
    SecItemDelete((__bridge CFDictionaryRef)query);
}

@interface CYBAuthScreen : UIViewController
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIButton *verifyButton;
@property (nonatomic, assign) BOOL busy;
@property (nonatomic, assign) BOOL checkingSavedKey;
@property (nonatomic, copy) dispatch_block_t onVerified;
- (void)showKeyEntryWithMessage:(NSString *)message;
@end

static NSString *CYBLoadKey(void) {
    NSDictionary *query = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
                            (__bridge id)kSecAttrService:CYBKeychainService,
                            (__bridge id)kSecAttrAccount:CYBKeychainAccount,
                            (__bridge id)kSecReturnData:@YES,
                            (__bridge id)kSecMatchLimit:(__bridge id)kSecMatchLimitOne};
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess || !result) return @"";
    NSData *data = CFBridgingRelease(result);
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
}

static void CYBSaveKey(NSString *key) {
    NSDictionary *query = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
                            (__bridge id)kSecAttrService:CYBKeychainService,
                            (__bridge id)kSecAttrAccount:CYBKeychainAccount};
    SecItemDelete((__bridge CFDictionaryRef)query);
    NSData *data = [key dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *item = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
                           (__bridge id)kSecAttrService:CYBKeychainService,
                           (__bridge id)kSecAttrAccount:CYBKeychainAccount,
                           (__bridge id)kSecValueData:data,
                           (__bridge id)kSecAttrAccessible:(__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly};
    SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}

@implementation CYBAuthScreen
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.025 green:0.045 blue:0.075 alpha:1.0];
    self.modalPresentationStyle = UIModalPresentationFullScreen;

    UIView *panel = [UIView new];
    panel.translatesAutoresizingMaskIntoConstraints = NO;
    panel.backgroundColor = [UIColor colorWithRed:0.045 green:0.085 blue:0.12 alpha:1.0];
    panel.layer.cornerRadius = 22;
    panel.layer.borderWidth = 1;
    panel.layer.borderColor = [UIColor colorWithRed:0.1 green:0.9 blue:0.75 alpha:0.65].CGColor;
    [self.view addSubview:panel];

    UILabel *brand = [UILabel new];
    brand.translatesAutoresizingMaskIntoConstraints = NO;
    brand.text = @"CYBER";
    brand.textColor = [UIColor colorWithRed:0.2 green:1 blue:0.78 alpha:1];
    brand.font = [UIFont systemFontOfSize:34 weight:UIFontWeightBlack];
    brand.textAlignment = NSTextAlignmentCenter;
    [panel addSubview:brand];

    UILabel *subtitle = [UILabel new];
    subtitle.translatesAutoresizingMaskIntoConstraints = NO;
    subtitle.text = @"XÁC THỰC KEY";
    subtitle.textColor = UIColor.whiteColor;
    subtitle.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBold];
    subtitle.textAlignment = NSTextAlignmentCenter;
    [panel addSubview:subtitle];

    self.keyField = [UITextField new];
    self.keyField.translatesAutoresizingMaskIntoConstraints = NO;
    self.keyField.backgroundColor = [UIColor colorWithWhite:0 alpha:0.28];
    self.keyField.textColor = UIColor.whiteColor;
    self.keyField.tintColor = [UIColor colorWithRed:0.2 green:1 blue:0.78 alpha:1];
    self.keyField.layer.cornerRadius = 12;
    self.keyField.layer.borderWidth = 1;
    self.keyField.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.16].CGColor;
    self.keyField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 14, 1)];
    self.keyField.leftViewMode = UITextFieldViewModeAlways;
    self.keyField.placeholder = @"CYBER-XXXXXX-XXXXXX-XXXXXX";
    self.keyField.attributedPlaceholder = [[NSAttributedString alloc] initWithString:self.keyField.placeholder attributes:@{NSForegroundColorAttributeName:[UIColor colorWithWhite:1 alpha:0.38]}];
    self.keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.keyField.returnKeyType = UIReturnKeyGo;
    self.keyField.delegate = (id<UITextFieldDelegate>)self;
    [panel addSubview:self.keyField];

    self.statusLabel = [UILabel new];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.textColor = [UIColor colorWithWhite:1 alpha:0.65];
    self.statusLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.text = @"Nhập KEY để tiếp tục vào ứng dụng.";
    [panel addSubview:self.statusLabel];

    self.verifyButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.verifyButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.verifyButton.backgroundColor = [UIColor colorWithRed:0.12 green:0.88 blue:0.7 alpha:1];
    self.verifyButton.layer.cornerRadius = 12;
    [self.verifyButton setTitle:@"XÁC THỰC KEY" forState:UIControlStateNormal];
    [self.verifyButton setTitleColor:[UIColor colorWithRed:0.01 green:0.07 blue:0.07 alpha:1] forState:UIControlStateNormal];
    self.verifyButton.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    [self.verifyButton addTarget:self action:@selector(verifyTapped) forControlEvents:UIControlEventTouchUpInside];
    [panel addSubview:self.verifyButton];

    [NSLayoutConstraint activateConstraints:@[
        [panel.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor], [panel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24], [panel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        [brand.topAnchor constraintEqualToAnchor:panel.topAnchor constant:30], [brand.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:16], [brand.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-16],
        [subtitle.topAnchor constraintEqualToAnchor:brand.bottomAnchor constant:8], [subtitle.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:16], [subtitle.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-16],
        [self.keyField.topAnchor constraintEqualToAnchor:subtitle.bottomAnchor constant:28], [self.keyField.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:20], [self.keyField.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-20], [self.keyField.heightAnchor constraintEqualToConstant:52],
        [self.statusLabel.topAnchor constraintEqualToAnchor:self.keyField.bottomAnchor constant:14], [self.statusLabel.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:20], [self.statusLabel.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-20],
        [self.verifyButton.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:20], [self.verifyButton.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:20], [self.verifyButton.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-20], [self.verifyButton.heightAnchor constraintEqualToConstant:50], [self.verifyButton.bottomAnchor constraintEqualToAnchor:panel.bottomAnchor constant:-24]
    ]];
    self.keyField.text = @"";
    if (self.checkingSavedKey) {
        self.keyField.hidden = YES;
        self.verifyButton.hidden = YES;
        self.statusLabel.text = @"Đang kiểm tra KEY đã lưu với Cyber - Sever...";
        self.statusLabel.textColor = [UIColor colorWithWhite:1 alpha:0.75];
    }
}

- (void)showKeyEntryWithMessage:(NSString *)message {
    self.keyField.hidden = NO;
    self.verifyButton.hidden = NO;
    self.keyField.text = @"";
    self.statusLabel.text = message.length ? message : @"KEY không hợp lệ, đã hết hạn hoặc không thể kết nối. Vui lòng nhập KEY mới.";
    self.statusLabel.textColor = [UIColor colorWithRed:1 green:0.35 blue:0.4 alpha:1];
}

- (void)verifyTapped {
    if (self.busy) return;
    NSString *key = [[self.keyField.text ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString];
    if (key.length == 0) { self.statusLabel.text = @"Vui lòng nhập KEY."; return; }
    self.busy = YES;
    self.verifyButton.enabled = NO;
    [self.verifyButton setTitle:@"ĐANG KIỂM TRA..." forState:UIControlStateNormal];
    self.statusLabel.text = @"Đang kết nối Cyber - Sever...";
    [CYBKeyClient verifyKey:key completion:^(BOOL valid, NSString * _Nullable message, NSTimeInterval expiresAt) {
        self.busy = NO;
        self.verifyButton.enabled = YES;
        [self.verifyButton setTitle:@"XÁC THỰC KEY" forState:UIControlStateNormal];
        self.statusLabel.text = message ?: @"Không thể xác thực KEY.";
        if (valid && (expiresAt == 0 || expiresAt > NSDate.date.timeIntervalSince1970)) {
            NSTimeInterval normalizedExpiry = CYBNormalizeExpiry(expiresAt);
            if (normalizedExpiry > 0 && normalizedExpiry <= NSDate.date.timeIntervalSince1970) {
                CYBDeleteKey();
                self.statusLabel.text = @"KEY đã hết hạn.";
                return;
            }
            CYBSaveKey(key);
            CYBUnlimitedKey = (normalizedExpiry <= 0);
            if (CYBUnlimitedKey) {
                [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
            } else {
                [[NSUserDefaults standardUserDefaults] setDouble:normalizedExpiry forKey:CYBExpiryDefaultsKey];
                CYBScheduleExpiryGate(normalizedExpiry);
            }
            self.statusLabel.textColor = [UIColor colorWithRed:0.2 green:1 blue:0.65 alpha:1];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ if (self.onVerified) self.onVerified(); });
        } else {
            CYBDeleteKey();
            [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
            CYBUnlimitedKey = NO;
            self.statusLabel.textColor = [UIColor colorWithRed:1 green:0.35 blue:0.4 alpha:1];
        }
    }];
}
@end

@implementation CYBAuthGate

+ (void)presentIfNeeded {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (CYBGateWindow && !CYBGateWindow.hidden) return;

        UIWindowScene *activeScene = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if ([scene isKindOfClass:UIWindowScene.class] &&
                scene.activationState == UISceneActivationStateForegroundActive) {
                activeScene = (UIWindowScene *)scene;
                break;
            }
        }

        UIWindow *hostWindow = nil;
        if (activeScene) {
            for (UIWindow *candidate in activeScene.windows) {
                if (candidate.isKeyWindow && !candidate.hidden) { hostWindow = candidate; break; }
            }
        } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            for (UIWindow *candidate in UIApplication.sharedApplication.windows) {
                if (candidate.isKeyWindow && !candidate.hidden) { hostWindow = candidate; break; }
            }
#pragma clang diagnostic pop
        }

        if (!activeScene && !hostWindow) {
            NSLog(@"[CyberAuth] Waiting for host app window; retrying");
            if (!CYBGateRetryScheduled) {
                CYBGateRetryScheduled = YES;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    CYBGateRetryScheduled = NO;
                    [self presentIfNeeded];
                });
            }
            return;
        }

        CYBGateRetryScheduled = NO;
        CYBPreviousKeyWindow = hostWindow;
        UIWindow *gateWindow = activeScene ? [[UIWindow alloc] initWithWindowScene:activeScene]
                                           : [[UIWindow alloc] initWithFrame:hostWindow.bounds];
        gateWindow.windowLevel = UIWindowLevelAlert + 1.0;
        gateWindow.backgroundColor = UIColor.blackColor;

        NSString *savedKey = CYBLoadKey();
        NSTimeInterval cachedExpiry = [[NSUserDefaults standardUserDefaults] doubleForKey:CYBExpiryDefaultsKey];
        if (cachedExpiry > 0 && cachedExpiry <= NSDate.date.timeIntervalSince1970) {
            CYBDeleteKey();
            [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
            savedKey = @"";
        } else if (cachedExpiry > 0) {
            CYBScheduleExpiryGate(cachedExpiry);
        }
        CYBAuthScreen *screen = [CYBAuthScreen new];
        screen.checkingSavedKey = (savedKey.length > 0);
        screen.onVerified = ^{
            UIWindow *closingWindow = CYBGateWindow;
            closingWindow.hidden = YES;
            closingWindow.rootViewController = nil;
            CYBGateWindow = nil;
            [CYBPreviousKeyWindow makeKeyWindow];
            CYBPreviousKeyWindow = nil;
        };

        gateWindow.rootViewController = screen;
        CYBGateWindow = gateWindow;
        [gateWindow makeKeyAndVisible];
        NSLog(@"[CyberAuth] Dedicated authentication window presented");

        if (savedKey.length > 0) {
            [CYBKeyClient verifyKey:savedKey completion:^(BOOL valid, NSString * _Nullable message, NSTimeInterval expiresAt) {
                NSTimeInterval normalizedExpiry = CYBNormalizeExpiry(expiresAt);
                BOOL active = valid && (normalizedExpiry == 0 || normalizedExpiry > NSDate.date.timeIntervalSince1970);
                if (active) {
                    CYBUnlimitedKey = (normalizedExpiry == 0);
                    if (CYBUnlimitedKey) {
                        [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
                    } else {
                        [[NSUserDefaults standardUserDefaults] setDouble:normalizedExpiry forKey:CYBExpiryDefaultsKey];
                        CYBScheduleExpiryGate(normalizedExpiry);
                    }
                    if (screen.onVerified) screen.onVerified();
                } else {
                    CYBDeleteKey();
                    [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
                    CYBUnlimitedKey = NO;
                    [screen showKeyEntryWithMessage:(message.length ? message : @"KEY đã hết hạn hoặc bị thu hồi. Vui lòng nhập KEY mới.")];
                }
            }];
        }
    });
}

@end

// Match SASUKE Auth's lifecycle-driven overlay-window startup. The gate is
// retried until the host app has an active scene/window, then stays above it.
__attribute__((constructor)) static void CYBInitializeAuthGate(void) {
    @autoreleasepool {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSLog(@"[CyberAuth] Dylib constructor executed");
            NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
            [center addObserverForName:UIApplicationDidFinishLaunchingNotification
                                object:nil
                                 queue:NSOperationQueue.mainQueue
                            usingBlock:^(__unused NSNotification *note) {
                [CYBAuthGate presentIfNeeded];
            }];
            [center addObserverForName:UIApplicationDidBecomeActiveNotification
                                object:nil
                                 queue:NSOperationQueue.mainQueue
                            usingBlock:^(__unused NSNotification *note) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [CYBAuthGate presentIfNeeded];
                });
            }];
            [center addObserverForName:UISceneWillEnterForegroundNotification
                                object:nil
                                 queue:NSOperationQueue.mainQueue
                            usingBlock:^(__unused NSNotification *note) {
                [CYBAuthGate presentIfNeeded];
            }];
            [center addObserverForName:UISceneDidActivateNotification
                                object:nil
                                 queue:NSOperationQueue.mainQueue
                            usingBlock:^(__unused NSNotification *note) {
                [CYBAuthGate presentIfNeeded];
            }];
            // SASUKE-style delayed bootstrap retries cover injection before
            // the host application's first foreground UIWindowScene is available.
            const int retryDelays[] = {1, 2, 4, 8};
            for (NSUInteger index = 0; index < sizeof(retryDelays) / sizeof(retryDelays[0]); index++) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(retryDelays[index] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [CYBAuthGate presentIfNeeded];
                });
            }
        });
    }
}
