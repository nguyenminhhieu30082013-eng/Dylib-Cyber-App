#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface CYBAuthGate : NSObject
/// Call from the host app after its first screen is ready. The gate rechecks the saved key with Cyber - Sever on every presentation.
+ (void)presentIfNeeded;
@end

NS_ASSUME_NONNULL_END
