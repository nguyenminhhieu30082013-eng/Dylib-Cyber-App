#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^CYBKeyVerificationCompletion)(BOOL valid, NSString * _Nullable message, NSTimeInterval expiresAt);

@interface CYBKeyClient : NSObject
+ (void)verifyKey:(NSString *)key completion:(CYBKeyVerificationCompletion)completion;
@end

NS_ASSUME_NONNULL_END
