#import "CYBKeyClient.h"

static NSString * const CYBVerifyURL = @"https://cyber---sever.hk5ypn8wvy-437.workers.dev/api/verify";

@implementation CYBKeyClient

+ (void)verifyKey:(NSString *)key completion:(CYBKeyVerificationCompletion)completion {
    NSString *trimmed = [[key ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
    if (trimmed.length == 0) {
        completion(NO, @"Vui lòng nhập KEY.", 0);
        return;
    }

    NSURL *url = [NSURL URLWithString:CYBVerifyURL];
    if (!url) {
        completion(NO, @"Địa chỉ máy chủ không hợp lệ.", 0);
        return;
    }

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:20.0];
    request.HTTPMethod = @"POST";
    [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    request.HTTPBody = [NSJSONSerialization dataWithJSONObject:@{ @"key": trimmed }
                                                       options:0
                                                         error:nil];

    [[[NSURLSession sharedSession] dataTaskWithRequest:request
                                     completionHandler:^(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error) {
        if (error || !data) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(NO, @"Không kết nối được Cyber - Sever.", 0);
            });
            return;
        }

        NSError *jsonError = nil;
        id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonError];
        if (jsonError || ![object isKindOfClass:[NSDictionary class]]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(NO, @"Phản hồi máy chủ không hợp lệ.", 0);
            });
            return;
        }

        NSHTTPURLResponse *httpResponse = (NSHTTPURLResponse *)response;
        if (![httpResponse isKindOfClass:NSHTTPURLResponse.class] || httpResponse.statusCode != 200) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(NO, @"Cyber - Sever từ chối xác thực KEY.", 0);
            });
            return;
        }

        NSDictionary *payload = (NSDictionary *)object;
        BOOL valid = [payload[@"ok"] respondsToSelector:@selector(boolValue)] && [payload[@"ok"] boolValue];
        NSString *message = [payload[@"message"] isKindOfClass:[NSString class]] ? payload[@"message"] : (valid ? @"Xác thực KEY thành công." : @"KEY không hợp lệ hoặc đã hết hạn.");
        id expiryValue = payload[@"expires_at"];
        BOOL hasExpiry = [expiryValue respondsToSelector:@selector(doubleValue)];
        NSTimeInterval expiresAt = hasExpiry ? [expiryValue doubleValue] : -1;

        // Missing expiry must never be interpreted as a permanent KEY.
        if (valid && (!hasExpiry || expiresAt < 0)) {
            valid = NO;
            message = @"Cyber - Sever không trả về thời hạn KEY hợp lệ.";
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            completion(valid, message, expiresAt);
        });
    }] resume];
}

@end
