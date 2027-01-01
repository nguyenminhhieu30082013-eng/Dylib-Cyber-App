#import "CYBAuthGate.h"
#import "CYBKeyClient.h"
#import <Security/Security.h>
#import <WebKit/WebKit.h>

static NSString * const CYBKeychainService = @"com.cyber.auth";
// Only activate the injected gate inside the intended host application.
static NSString * const CYBTargetBundleIdentifier = @"com.Cyber.tinhbatlucdev";
static NSString * const CYBKeychainAccount = @"verified-key";
static UIWindow *CYBGateWindow = nil;
static __weak UIWindow *CYBPreviousKeyWindow = nil;
static BOOL CYBGateRetryScheduled = NO;
// Prevent repeated bootstrap/lifecycle notifications from reopening the gate after unlock.
static BOOL CYBGateUnlocked = NO;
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
        CYBGateUnlocked = NO;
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

@interface CYBAuthScreen : UIViewController <WKScriptMessageHandler, WKNavigationDelegate>
@property (nonatomic, strong) WKWebView *webView;
@property (nonatomic, assign) BOOL busy;
@property (nonatomic, assign) BOOL verifiedForEntry;
@property (nonatomic, copy) NSString *pendingKey;
@property (nonatomic, copy) dispatch_block_t onVerified;
@property (nonatomic, assign) BOOL htmlLoadStarted;
@property (nonatomic, assign) BOOL htmlLoaded;
@property (nonatomic, assign) BOOL autoVerifyOnLaunch;
@property (nonatomic, strong) UITextField *fallbackField;
@property (nonatomic, strong) UILabel *fallbackMessage;
- (void)showKeyEntryWithMessage:(NSString *)message;
- (void)loadAuthHTML;
- (void)showNativeFallback;
@end

static NSString *CYBLoadKey(void) {
 NSDictionary *q=@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,(__bridge id)kSecAttrService:CYBKeychainService,(__bridge id)kSecAttrAccount:CYBKeychainAccount,(__bridge id)kSecReturnData:@YES,(__bridge id)kSecMatchLimit:(__bridge id)kSecMatchLimitOne};
 CFTypeRef r=NULL; if(SecItemCopyMatching((__bridge CFDictionaryRef)q,&r)!=errSecSuccess||!r)return @"";
 NSData *d=CFBridgingRelease(r); return [[NSString alloc]initWithData:d encoding:NSUTF8StringEncoding]?:@"";
}
static void CYBSaveKey(NSString *key) {
 NSDictionary *q=@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,(__bridge id)kSecAttrService:CYBKeychainService,(__bridge id)kSecAttrAccount:CYBKeychainAccount};
 SecItemDelete((__bridge CFDictionaryRef)q); NSData *d=[key dataUsingEncoding:NSUTF8StringEncoding];
 NSDictionary *item=@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,(__bridge id)kSecAttrService:CYBKeychainService,(__bridge id)kSecAttrAccount:CYBKeychainAccount,(__bridge id)kSecValueData:d,(__bridge id)kSecAttrAccessible:(__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly};
 SecItemAdd((__bridge CFDictionaryRef)item,NULL);
}
@implementation CYBAuthScreen
- (void)viewDidLoad {
 [super viewDidLoad]; self.view.backgroundColor=[UIColor colorWithRed:5.0/255 green:11.0/255 blue:24.0/255 alpha:1];
 WKWebViewConfiguration *cfg=[WKWebViewConfiguration new];
 [cfg.userContentController addScriptMessageHandler:self name:@"cyber"];
 self.webView=[[WKWebView alloc]initWithFrame:CGRectZero configuration:cfg]; self.webView.translatesAutoresizingMaskIntoConstraints=NO;
 self.webView.opaque=NO; self.webView.backgroundColor=self.view.backgroundColor; self.webView.scrollView.backgroundColor=self.view.backgroundColor; self.webView.navigationDelegate=self;
 [self.view addSubview:self.webView];
 [NSLayoutConstraint activateConstraints:@[[self.webView.topAnchor constraintEqualToAnchor:self.view.topAnchor],[self.webView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],[self.webView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],[self.webView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor]]];
}
- (void)viewDidAppear:(BOOL)animated {
 [super viewDidAppear:animated];
 if (!self.htmlLoadStarted) [self loadAuthHTML];
}
- (void)loadAuthHTML {
 if (self.htmlLoadStarted) return;
 self.htmlLoadStarted = YES;
 NSString *html = [[NSString alloc] initWithBytes:Sources_CYBGetKey_html
                                                   length:Sources_CYBGetKey_html_len
                                                 encoding:NSUTF8StringEncoding];
 if (!html.length) { NSLog(@"[CyberAuth] Bundled GetKey interface is empty"); [self showNativeFallback]; return; }
 NSLog(@"[CyberAuth] Loading bundled Cyber - GetKey interface");
 [self.webView loadHTMLString:html baseURL:[NSURL URLWithString:@"https://cyber-getkey.local/"]];
}
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
 self.htmlLoaded = YES;
 if (self.autoVerifyOnLaunch) [self.webView evaluateJavaScript:@"nativeAutoVerify('checking');" completionHandler:nil];
 NSLog(@"[CyberAuth] GetKey HTML loaded successfully");
}
- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
 NSLog(@"[CyberAuth] GetKey HTML provisional load failed: %@", error);
 NSLog(@"[CyberAuth] Remote page load failed: %@", error);
}
- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
 NSLog(@"[CyberAuth] GetKey HTML load failed: %@", error);
 NSLog(@"[CyberAuth] Remote page navigation failed: %@", error);
}
- (void)showNativeFallback {
 if (self.fallbackField || !self.isViewLoaded || !self.view.window) return;
 self.webView.hidden = YES;
 self.view.backgroundColor = [UIColor colorWithRed:5.0/255 green:11.0/255 blue:24.0/255 alpha:1];
 UILabel *title = [UILabel new];
 title.text = @"Cyber App";
 title.textColor = UIColor.whiteColor;
 title.font = [UIFont boldSystemFontOfSize:32];
 title.textAlignment = NSTextAlignmentCenter;
 UILabel *subtitle = [UILabel new];
 subtitle.text = @"Nhập key để mở khóa ứng dụng";
 subtitle.textColor = [UIColor colorWithWhite:0.75 alpha:1];
 subtitle.textAlignment = NSTextAlignmentCenter;
 self.fallbackField = [UITextField new];
 self.fallbackField.placeholder = @"CYBER-XXXXXX-XXXXXX-XXXXXX";
 self.fallbackField.textColor = UIColor.whiteColor;
 self.fallbackField.textAlignment = NSTextAlignmentCenter;
 self.fallbackField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
 self.fallbackField.autocorrectionType = UITextAutocorrectionTypeNo;
 self.fallbackField.backgroundColor = [UIColor colorWithWhite:0.12 alpha:1];
 self.fallbackField.layer.cornerRadius = 12;
 self.fallbackField.borderStyle = UITextBorderStyleRoundedRect;
 self.fallbackMessage = [UILabel new];
 self.fallbackMessage.textColor = [UIColor colorWithRed:1 green:0.65 blue:0.65 alpha:1];
 self.fallbackMessage.textAlignment = NSTextAlignmentCenter;
 self.fallbackMessage.numberOfLines = 0;
 UIButton *verify = [UIButton buttonWithType:UIButtonTypeSystem];
 [verify setTitle:@"Xác thực key" forState:UIControlStateNormal];
 [verify setTitleColor:[UIColor colorWithRed:0.02 green:0.08 blue:0.12 alpha:1] forState:UIControlStateNormal];
 verify.titleLabel.font = [UIFont boldSystemFontOfSize:18];
 verify.backgroundColor = [UIColor colorWithRed:0.24 green:1 blue:0.69 alpha:1];
 verify.layer.cornerRadius = 12;
 [verify addTarget:self action:@selector(verifyFallbackKey) forControlEvents:UIControlEventTouchUpInside];
 UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[title, subtitle, self.fallbackField, self.fallbackMessage, verify]];
 stack.axis = UILayoutConstraintAxisVertical;
 stack.spacing = 18;
 stack.translatesAutoresizingMaskIntoConstraints = NO;
 [self.view addSubview:stack];
 [NSLayoutConstraint activateConstraints:@[
  [stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
  [stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
  [stack.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
  [self.fallbackField.heightAnchor constraintEqualToConstant:54],
  [verify.heightAnchor constraintEqualToConstant:54]
 ]];
 NSLog(@"[CyberAuth] Native fallback key screen displayed");
}
- (void)verifyFallbackKey {
 NSString *key = [[self.fallbackField.text ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString];
 if (!key.length) { self.fallbackMessage.text = @"Vui lòng nhập KEY."; return; }
 self.fallbackMessage.text = @"Đang kiểm tra KEY...";
 [CYBKeyClient verifyKey:key completion:^(BOOL valid, NSString *message, NSTimeInterval expiry) {
  NSTimeInterval e = CYBNormalizeExpiry(expiry);
  BOOL ok = valid && (e == 0 || e > NSDate.date.timeIntervalSince1970);
  self.fallbackMessage.text = message ?: (ok ? @"Xác thực KEY thành công." : @"KEY không hợp lệ hoặc đã hết hạn.");
  if (ok) {
   CYBSaveKey(key);
   CYBUnlimitedKey = (e == 0);
   if (e == 0) [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
   else { [[NSUserDefaults standardUserDefaults] setDouble:e forKey:CYBExpiryDefaultsKey]; CYBScheduleExpiryGate(e); }
   dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
    if (self.onVerified) self.onVerified();
   });
  } else {
   CYBDeleteKey();
   [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
  }
 }];
}
- (void)dealloc { [self.webView.configuration.userContentController removeScriptMessageHandlerForName:@"cyber"]; }
- (void)userContentController:(WKUserContentController *)u didReceiveScriptMessage:(WKScriptMessage *)m {
 if(![m.name isEqualToString:@"cyber"]||![m.body isKindOfClass:NSDictionary.class])return;
 NSDictionary *body=m.body;
 if([body[@"action"] isEqualToString:@"enterApp"]) {
  if (!self.verifiedForEntry) return;
  self.verifiedForEntry = NO;
  NSLog(@"[CyberAuth] User tapped Enter App after successful verification");
  if (self.onVerified) self.onVerified();
  return;
 }
 if([body[@"action"] isEqualToString:@"remoteVerified"]) {
  // Accept only a success notification from the official GetKey page's main frame.
  WKFrameInfo *frame = m.frameInfo;
  WKSecurityOrigin *origin = frame.securityOrigin;
  if (!frame.isMainFrame || ![origin.protocol isEqualToString:@"https"] ||
      ![origin.host isEqualToString:@"cyber---getkey.hk5ypn8wvy-437.workers.dev"]) {
   NSLog(@"[CyberAuth] Rejected verification message from an untrusted frame/origin");
   return;
  }
  if(self.busy)return;
  NSString *remoteKey=[[[body[@"key"] description] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString];
  id expiryValue = body[@"expires_at"];
  if(!remoteKey.length || ![expiryValue respondsToSelector:@selector(doubleValue)])return;
  NSTimeInterval e=CYBNormalizeExpiry([expiryValue doubleValue]);
  BOOL ok=(e==0 || e>NSDate.date.timeIntervalSince1970);
  if(!ok)return;
  CYBSaveKey(remoteKey);
  CYBUnlimitedKey=(e==0);
  if(e==0)[[NSUserDefaults standardUserDefaults]removeObjectForKey:CYBExpiryDefaultsKey];
  else {[[NSUserDefaults standardUserDefaults]setDouble:e forKey:CYBExpiryDefaultsKey];CYBScheduleExpiryGate(e);}
  self.verifiedForEntry = YES;
  NSLog(@"[CyberAuth] KEY verified; waiting for user to tap Enter App");
  return;
 }
 if(self.busy||![body[@"action"] isEqualToString:@"verify"])return;
 NSString *key=[[[body[@"key"] description]stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]uppercaseString]; if(!key.length)return;
 self.pendingKey=key; self.busy=YES;
 [CYBKeyClient verifyKey:key completion:^(BOOL valid,NSString *message,NSTimeInterval expiry){
  self.busy=NO; NSTimeInterval e=CYBNormalizeExpiry(expiry); BOOL ok=valid&&(e==0||e>NSDate.date.timeIntervalSince1970);
  NSString *safe=[(message?:@"KEY không hợp lệ hoặc đã hết hạn.") stringByReplacingOccurrencesOfString:@"'" withString:@"\\'"];
  if(ok){
   CYBSaveKey(self.pendingKey); CYBUnlimitedKey=(e==0);
   if(e==0)[[NSUserDefaults standardUserDefaults]removeObjectForKey:CYBExpiryDefaultsKey];
   else {[[NSUserDefaults standardUserDefaults]setDouble:e forKey:CYBExpiryDefaultsKey];CYBScheduleExpiryGate(e);}
   NSString *js=[NSString stringWithFormat:@"nativeResult({ok:true,message:'%@',expires_at:%@});",safe,e==0?@"0":[NSString stringWithFormat:@"%.0f",e*1000.0]];
   self.verifiedForEntry = YES;
   [self.webView evaluateJavaScript:js completionHandler:nil];
   NSLog(@"[CyberAuth] KEY verified; waiting for user to tap Enter App");
  } else {
   CYBDeleteKey(); [[NSUserDefaults standardUserDefaults]removeObjectForKey:CYBExpiryDefaultsKey]; CYBUnlimitedKey=NO;
   [self.webView evaluateJavaScript:[NSString stringWithFormat:@"nativeResult({ok:false,message:'%@'});",safe] completionHandler:nil];
  }
 }];
}
- (void)showKeyEntryWithMessage:(NSString *)message {
 NSString *safe=[(message?:@"KEY hết hạn hoặc bị thu hồi. Vui lòng nhập KEY mới.") stringByReplacingOccurrencesOfString:@"'" withString:@"\\'"];
 [self.webView evaluateJavaScript:[NSString stringWithFormat:@"nativeResult({ok:false,message:'%@'});",safe] completionHandler:nil];
}
- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action decisionHandler:(void (^)(WKNavigationActionPolicy))handler {
 NSURL *url=action.request.URL;
 if ([url.scheme.lowercaseString isEqualToString:@"cyberauth"]) {
  NSString *command = url.host.lowercaseString ?: @"";
  if ([command isEqualToString:@"verified"]) {
   NSURLComponents *parts = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
   NSString *key = @"";
   for (NSURLQueryItem *item in parts.queryItems) if ([item.name isEqualToString:@"key"]) key = item.value ?: @"";
   key = [key stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].uppercaseString;
   if (key.length && !self.busy) {
    self.busy = YES;
    [CYBKeyClient verifyKey:key completion:^(BOOL valid, NSString *message, NSTimeInterval expiry) {
     self.busy = NO;
     NSTimeInterval e = CYBNormalizeExpiry(expiry);
     BOOL ok = valid && (e == 0 || e > NSDate.date.timeIntervalSince1970);
     if (ok) {
      CYBSaveKey(key); CYBUnlimitedKey = (e == 0); self.verifiedForEntry = YES;
      if (e == 0) [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
      else { [[NSUserDefaults standardUserDefaults] setDouble:e forKey:CYBExpiryDefaultsKey]; CYBScheduleExpiryGate(e); }
      NSLog(@"[CyberAuth] KEY verified through navigation fallback; waiting for Enter App");
     } else {
      self.verifiedForEntry = NO; CYBDeleteKey();
      [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
      NSLog(@"[CyberAuth] Navigation fallback rejected KEY: %@", message ?: @"invalid");
     }
    }];
   }
  } else if ([command isEqualToString:@"enter-app"]) {
   NSURLComponents *parts = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
   NSString *key = @"";
   for (NSURLQueryItem *item in parts.queryItems) if ([item.name isEqualToString:@"key"]) key = item.value ?: @"";
   key = [key stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].uppercaseString;
   if (self.verifiedForEntry) {
    self.verifiedForEntry = NO;
    NSLog(@"[CyberAuth] Enter App received after native verification");
    if (self.onVerified) self.onVerified();
   } else if (key.length && !self.busy) {
    self.busy = YES;
    [CYBKeyClient verifyKey:key completion:^(BOOL valid, NSString *message, NSTimeInterval expiry) {
     self.busy = NO;
     NSTimeInterval e = CYBNormalizeExpiry(expiry);
     BOOL ok = valid && (e == 0 || e > NSDate.date.timeIntervalSince1970);
     if (ok) {
      CYBSaveKey(key); CYBUnlimitedKey = (e == 0);
      if (e == 0) [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
      else { [[NSUserDefaults standardUserDefaults] setDouble:e forKey:CYBExpiryDefaultsKey]; CYBScheduleExpiryGate(e); }
      NSLog(@"[CyberAuth] Enter App key independently verified; unlocking host app");
      if (self.onVerified) self.onVerified();
     } else {
      self.verifiedForEntry = NO; CYBDeleteKey();
      [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
      [self showKeyEntryWithMessage:(message ?: @"KEY không hợp lệ hoặc đã hết hạn.")];
     }
    }];
   }
  }
  handler(WKNavigationActionPolicyCancel);
  return;
 }
 if(action.navigationType==WKNavigationTypeLinkActivated&&url&&![url.host isEqualToString:@"cyber-getkey.local"]){[UIApplication.sharedApplication openURL:url options:@{} completionHandler:nil];handler(WKNavigationActionPolicyCancel);}
 else handler(WKNavigationActionPolicyAllow);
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
        if (CYBGateUnlocked) return;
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
        screen.autoVerifyOnLaunch = (savedKey.length > 0);
        
        screen.onVerified = ^{
            CYBGateUnlocked = YES;
            if (!CYBGateWindow) return;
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
                    CYBGateUnlocked = YES;
                    CYBUnlimitedKey = (normalizedExpiry == 0);
                    if (CYBUnlimitedKey) {
                        [[NSUserDefaults standardUserDefaults] removeObjectForKey:CYBExpiryDefaultsKey];
                    } else {
                        [[NSUserDefaults standardUserDefaults] setDouble:normalizedExpiry forKey:CYBExpiryDefaultsKey];
                        CYBScheduleExpiryGate(normalizedExpiry);
                    }
                    NSString *successJS = [NSString stringWithFormat:@"nativeResult({ok:true,message:'Xác thực KEY thành công',expires_at:%@});", normalizedExpiry == 0 ? @"0" : [NSString stringWithFormat:@"%.0f", normalizedExpiry * 1000.0]];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        [screen.webView evaluateJavaScript:successJS completionHandler:nil];
                        // Keep the success state visible briefly, then enter the host app automatically.
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.9 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                            if (screen.onVerified) screen.onVerified();
                        });
                    });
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
