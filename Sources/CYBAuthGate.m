#import "CYBAuthGate.h"
#import "CYBKeyClient.h"
#import <Security/Security.h>

static NSString * const CYBKeychainService = @"com.cyber.auth";
static NSString * const CYBKeychainAccount = @"verified-key";
static BOOL CYBGateAttempted = NO;

@interface CYBAuthScreen : UIViewController
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIButton *verifyButton;
@property (nonatomic, assign) BOOL busy;
@property (nonatomic, assign) BOOL checkingSavedKey;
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
            CYBSaveKey(key);
            self.statusLabel.textColor = [UIColor colorWithRed:0.2 green:1 blue:0.65 alpha:1];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.65 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ [self dismissViewControllerAnimated:YES completion:nil]; });
        } else {
            CYBSaveKey(@"");
            self.statusLabel.textColor = [UIColor colorWithRed:1 green:0.35 blue:0.4 alpha:1];
        }
    }];
}
@end

@implementation CYBAuthGate
+ (void)presentIfNeeded {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (CYBGateAttempted) return;
        UIWindow *window = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive && [scene isKindOfClass:UIWindowScene.class]) {
                for (UIWindow *candidate in ((UIWindowScene *)scene).windows) if (candidate.isKeyWindow) { window = candidate; break; }
            }
            if (window) break;
        }
        UIViewController *root = window.rootViewController;
        while (root.presentedViewController) root = root.presentedViewController;
        if (!root || [root isKindOfClass:CYBAuthScreen.class]) return;
        CYBGateAttempted = YES;

        NSString *savedKey = CYBLoadKey();
        CYBAuthScreen *screen = [CYBAuthScreen new];
        screen.checkingSavedKey = (savedKey.length > 0);
        // Present the full-screen gate before contacting the server. The host app
        // remains covered until the saved key is confirmed as active.
        [root presentViewController:screen animated:NO completion:^{
            if (savedKey.length == 0) return;
            [CYBKeyClient verifyKey:savedKey completion:^(BOOL valid, NSString * _Nullable message, NSTimeInterval expiresAt) {
                BOOL active = valid && (expiresAt == 0 || expiresAt > NSDate.date.timeIntervalSince1970);
                if (active) {
                    [screen dismissViewControllerAnimated:NO completion:nil];
                } else {
                    CYBSaveKey(@"");
                    [screen showKeyEntryWithMessage:(message.length ? message : @"KEY đã hết hạn hoặc bị thu hồi. Vui lòng nhập KEY mới.")];
                }
            }];
        }];
    });
}
@end


// ESign only loads a dylib; it does not call its exported Objective-C methods.
// Start the auth gate automatically once the host app becomes active.
__attribute__((constructor)) static void CYBInitializeAuthGate(void) {
    @autoreleasepool {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
            [center addObserverForName:UIApplicationDidBecomeActiveNotification
                                object:nil
                                 queue:NSOperationQueue.mainQueue
                            usingBlock:^(__unused NSNotification *note) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [CYBAuthGate presentIfNeeded];
                });
            }];
            if (UIApplication.sharedApplication.applicationState == UIApplicationStateActive) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [CYBAuthGate presentIfNeeded];
                });
            }
        });
    }
}
