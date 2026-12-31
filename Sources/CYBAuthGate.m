#import "CYBAuthGate.h"
#import "CYBKeyClient.h"
#import <Security/Security.h>

static NSString * const CYBKeychainService = @"com.cyber.auth";
// Only activate the injected gate inside the intended host application.
static NSString * const CYBTargetBundleIdentifier = @"com.Cyber.tinhbatlucdev";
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
    self.view.backgroundColor = [UIColor colorWithRed:5.0/255.0 green:11.0/255.0 blue:24.0/255.0 alpha:1];
    self.modalPresentationStyle = UIModalPresentationFullScreen;

    // Background glow layers matching Cyber - GetKey.
    CAGradientLayer *background = [CAGradientLayer layer];
    background.frame = self.view.bounds;
    background.colors = @[
        (__bridge id)[UIColor colorWithRed:5.0/255.0 green:11.0/255.0 blue:24.0/255.0 alpha:1].CGColor,
        (__bridge id)[UIColor colorWithRed:8.0/255.0 green:22.0/255.0 blue:42.0/255.0 alpha:1].CGColor
    ];
    background.startPoint = CGPointMake(0.5, 0);
    background.endPoint = CGPointMake(0.5, 1);
    [self.view.layer insertSublayer:background atIndex:0];

    UIView *glow = [UIView new];
    glow.translatesAutoresizingMaskIntoConstraints = NO;
    glow.backgroundColor = [UIColor colorWithRed:0.08 green:0.85 blue:0.62 alpha:0.12];
    glow.layer.cornerRadius = 150;
    glow.layer.shadowColor = [UIColor colorWithRed:0.08 green:0.85 blue:0.62 alpha:1].CGColor;
    glow.layer.shadowRadius = 85;
    glow.layer.shadowOpacity = 0.55;
    glow.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:glow];

    UIView *panel = [UIView new];
    panel.translatesAutoresizingMaskIntoConstraints = NO;
    panel.backgroundColor = [UIColor colorWithRed:16.0/255.0 green:28.0/255.0 blue:52.0/255.0 alpha:0.96];
    panel.layer.cornerRadius = 28;
    panel.layer.borderWidth = 1;
    panel.layer.borderColor = [UIColor colorWithRed:110.0/255.0 green:1 blue:200.0/255.0 alpha:0.28].CGColor;
    panel.layer.shadowColor = UIColor.blackColor.CGColor;
    panel.layer.shadowOpacity = 0.42;
    panel.layer.shadowRadius = 28;
    panel.layer.shadowOffset = CGSizeMake(0, 16);
    [self.view addSubview:panel];

    UIView *logo = [UIView new];
    logo.translatesAutoresizingMaskIntoConstraints = NO;
    logo.backgroundColor = [UIColor colorWithRed:61.0/255.0 green:1 blue:176.0/255.0 alpha:1];
    logo.layer.cornerRadius = 25;
    logo.layer.shadowColor = [UIColor colorWithRed:61.0/255.0 green:1 blue:176.0/255.0 alpha:1].CGColor;
    logo.layer.shadowOpacity = 0.45;
    logo.layer.shadowRadius = 20;
    [panel addSubview:logo];

    UIImageView *shield = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"lock.shield"]];
    shield.translatesAutoresizingMaskIntoConstraints = NO;
    shield.tintColor = [UIColor colorWithRed:4.0/255.0 green:19.0/255.0 blue:31.0/255.0 alpha:1];
    shield.contentMode = UIViewContentModeScaleAspectFit;
    [logo addSubview:shield];

    UILabel *brand = [UILabel new];
    brand.translatesAutoresizingMaskIntoConstraints = NO;
    brand.text = @"Cyber App";
    brand.textColor = [UIColor colorWithRed:242.0/255.0 green:248.0/255.0 blue:1 alpha:1];
    brand.font = [UIFont systemFontOfSize:35 weight:UIFontWeightHeavy];
    brand.textAlignment = NSTextAlignmentCenter;
    [panel addSubview:brand];

    UILabel *subtitle = [UILabel new];
    subtitle.translatesAutoresizingMaskIntoConstraints = NO;
    subtitle.text = @"Nhập key để mở khóa ứng dụng";
    subtitle.textColor = [UIColor colorWithRed:168.0/255.0 green:189.0/255.0 blue:219.0/255.0 alpha:1];
    subtitle.font = [UIFont systemFontOfSize:14 weight:UIFontWeightRegular];
    subtitle.textAlignment = NSTextAlignmentCenter;
    [panel addSubview:subtitle];

    UILabel *keyLabel = [UILabel new];
    keyLabel.translatesAutoresizingMaskIntoConstraints = NO;
    keyLabel.text = @"Key kích hoạt";
    keyLabel.textColor = UIColor.whiteColor;
    keyLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    [panel addSubview:keyLabel];

    self.keyField = [UITextField new];
    self.keyField.translatesAutoresizingMaskIntoConstraints = NO;
    self.keyField.backgroundColor = [UIColor colorWithRed:7.0/255.0 green:15.0/255.0 blue:33.0/255.0 alpha:1];
    self.keyField.textColor = [UIColor colorWithRed:242.0/255.0 green:248.0/255.0 blue:1 alpha:1];
    self.keyField.tintColor = [UIColor colorWithRed:61.0/255.0 green:1 blue:176.0/255.0 alpha:1];
    self.keyField.textAlignment = NSTextAlignmentCenter;
    self.keyField.font = [UIFont monospacedSystemFontOfSize:16 weight:UIFontWeightSemibold];
    self.keyField.layer.cornerRadius = 14;
    self.keyField.layer.borderWidth = 1;
    self.keyField.layer.borderColor = [UIColor colorWithRed:79.0/255.0 green:107.0/255.0 blue:153.0/255.0 alpha:1].CGColor;
    self.keyField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 1)];
    self.keyField.leftViewMode = UITextFieldViewModeAlways;
    self.keyField.placeholder = @"CYBER-XXXXXX-XXXXXX-XXXXXX";
    self.keyField.attributedPlaceholder = [[NSAttributedString alloc] initWithString:self.keyField.placeholder attributes:@{NSForegroundColorAttributeName:[UIColor colorWithWhite:1 alpha:0.42], NSFontAttributeName:[UIFont systemFontOfSize:12 weight:UIFontWeightMedium]}];
    self.keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.keyField.spellCheckingType = UITextSpellCheckingTypeNo;
    self.keyField.returnKeyType = UIReturnKeyGo;
    self.keyField.delegate = (id<UITextFieldDelegate>)self;
    [panel addSubview:self.keyField];

    self.statusLabel = [UILabel new];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.textColor = [UIColor colorWithRed:1 green:210.0/255.0 blue:122.0/255.0 alpha:1];
    self.statusLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.text = @"";
    [panel addSubview:self.statusLabel];

    self.verifyButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.verifyButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.verifyButton.backgroundColor = [UIColor colorWithRed:61.0/255.0 green:1 blue:176.0/255.0 alpha:1];
    self.verifyButton.layer.cornerRadius = 14;
    self.verifyButton.layer.shadowColor = [UIColor colorWithRed:34.0/255.0 green:184.0/255.0 blue:1 alpha:1].CGColor;
    self.verifyButton.layer.shadowOpacity = 0.28;
    self.verifyButton.layer.shadowRadius = 14;
    self.verifyButton.layer.shadowOffset = CGSizeMake(0, 6);
    [self.verifyButton setTitle:@"XÁC THỰC KEY" forState:UIControlStateNormal];
    [self.verifyButton setTitleColor:[UIColor colorWithRed:4.0/255.0 green:19.0/255.0 blue:31.0/255.0 alpha:1] forState:UIControlStateNormal];
    self.verifyButton.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBold];
    [self.verifyButton addTarget:self action:@selector(verifyTapped) forControlEvents:UIControlEventTouchUpInside];
    [panel addSubview:self.verifyButton];

    UIButton *contactButton = [UIButton buttonWithType:UIButtonTypeSystem];
    contactButton.translatesAutoresizingMaskIntoConstraints = NO;
    contactButton.layer.cornerRadius = 12;
    contactButton.layer.borderWidth = 1;
    contactButton.layer.borderColor = [UIColor colorWithRed:56.0/255.0 green:83.0/255.0 blue:127.0/255.0 alpha:1].CGColor;
    [contactButton setTitle:@"Liên hệ Admin" forState:UIControlStateNormal];
    [contactButton setTitleColor:[UIColor colorWithRed:201.0/255.0 green:251.0/255.0 blue:230.0/255.0 alpha:1] forState:UIControlStateNormal];
    contactButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    [contactButton addTarget:self action:@selector(openAdminContact) forControlEvents:UIControlEventTouchUpInside];
    [panel addSubview:contactButton];

    UIView *separator = [UIView new];
    separator.translatesAutoresizingMaskIntoConstraints = NO;
    separator.backgroundColor = [UIColor colorWithRed:38.0/255.0 green:58.0/255.0 blue:94.0/255.0 alpha:1];
    [panel addSubview:separator];

    UILabel *footer = [UILabel new];
    footer.translatesAutoresizingMaskIntoConstraints = NO;
    footer.text = @"Phát triển bởi TinhBatLuc Dev";
    footer.textColor = [UIColor colorWithRed:168.0/255.0 green:189.0/255.0 blue:219.0/255.0 alpha:1];
    footer.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    footer.textAlignment = NSTextAlignmentCenter;
    [panel addSubview:footer];

    [NSLayoutConstraint activateConstraints:@[
        [glow.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [glow.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:-80],
        [glow.widthAnchor constraintEqualToConstant:220], [glow.heightAnchor constraintEqualToConstant:220],
        [panel.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [panel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [panel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],
        [logo.topAnchor constraintEqualToAnchor:panel.topAnchor constant:28],
        [logo.centerXAnchor constraintEqualToAnchor:panel.centerXAnchor],
        [logo.widthAnchor constraintEqualToConstant:82], [logo.heightAnchor constraintEqualToConstant:82],
        [shield.centerXAnchor constraintEqualToAnchor:logo.centerXAnchor],
        [shield.centerYAnchor constraintEqualToAnchor:logo.centerYAnchor],
        [shield.widthAnchor constraintEqualToConstant:43], [shield.heightAnchor constraintEqualToConstant:43],
        [brand.topAnchor constraintEqualToAnchor:logo.bottomAnchor constant:12],
        [brand.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:12],
        [brand.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-12],
        [subtitle.topAnchor constraintEqualToAnchor:brand.bottomAnchor constant:5],
        [subtitle.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:12],
        [subtitle.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-12],
        [keyLabel.topAnchor constraintEqualToAnchor:subtitle.bottomAnchor constant:23],
        [keyLabel.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:24],
        [self.keyField.topAnchor constraintEqualToAnchor:keyLabel.bottomAnchor constant:9],
        [self.keyField.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:22],
        [self.keyField.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-22],
        [self.keyField.heightAnchor constraintEqualToConstant:54],
        [self.statusLabel.topAnchor constraintEqualToAnchor:self.keyField.bottomAnchor constant:10],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:20],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-20],
        [self.verifyButton.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:14],
        [self.verifyButton.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:22],
        [self.verifyButton.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-22],
        [self.verifyButton.heightAnchor constraintEqualToConstant:54],
        [contactButton.topAnchor constraintEqualToAnchor:self.verifyButton.bottomAnchor constant:12],
        [contactButton.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:22],
        [contactButton.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-22],
        [contactButton.heightAnchor constraintEqualToConstant:46],
        [separator.topAnchor constraintEqualToAnchor:contactButton.bottomAnchor constant:18],
        [separator.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:22],
        [separator.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-22],
        [separator.heightAnchor constraintEqualToConstant:1],
        [footer.topAnchor constraintEqualToAnchor:separator.bottomAnchor constant:12],
        [footer.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:12],
        [footer.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-12],
        [footer.bottomAnchor constraintEqualToAnchor:panel.bottomAnchor constant:-18]
    ]];

    self.keyField.text = @"";
    if (self.checkingSavedKey) {
        self.keyField.hidden = YES;
        keyLabel.hidden = YES;
        self.verifyButton.hidden = YES;
        contactButton.hidden = YES;
        self.statusLabel.text = @"Đang đồng bộ trạng thái KEY với Cyber - Sever...";
        self.statusLabel.textColor = [UIColor colorWithRed:168.0/255.0 green:189.0/255.0 blue:219.0/255.0 alpha:1];
    }
}

- (void)openAdminContact {
    NSURL *url = [NSURL URLWithString:@"https://zalo.me/84362627341"];
    if (url) [UIApplication.sharedApplication openURL:url options:@{} completionHandler:nil];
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
        NSString *bundleIdentifier = NSBundle.mainBundle.bundleIdentifier ?: @"";
        if (![bundleIdentifier isEqualToString:CYBTargetBundleIdentifier]) {
            NSLog(@"[CyberAuth] Ignoring non-target process: %@", bundleIdentifier);
            return;
        }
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

// Stable C entry point called by the dedicated bootstrap file.
void CyberAuthStart(void) {
    [CYBAuthGate presentIfNeeded];
}
