#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#ifdef __cplusplus
extern "C" {
#endif
void CyberAuthStart(void);
#ifdef __cplusplus
}
#endif

static void CYBRequestAuthStart(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        CyberAuthStart();
    });
}

// Keep bootstrap separate from the UI implementation, following SASUKE's
// proven constructor + lifecycle + delayed scene-readiness retry pattern.
__attribute__((constructor))
static void CYBAuthBootstrap(void) {
    @autoreleasepool {
        NSNotificationCenter *center = [NSNotificationCenter defaultCenter];
        [center addObserverForName:UIApplicationDidBecomeActiveNotification
                            object:nil
                             queue:NSOperationQueue.mainQueue
                        usingBlock:^(__unused NSNotification *note) {
            CYBRequestAuthStart();
        }];
        [center addObserverForName:UISceneDidActivateNotification
                            object:nil
                             queue:NSOperationQueue.mainQueue
                        usingBlock:^(__unused NSNotification *note) {
            CYBRequestAuthStart();
        }];
        const int delays[] = {1, 2, 4, 8};
        for (NSUInteger i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                         (int64_t)(delays[i] * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                CYBRequestAuthStart();
            });
        }
    }
}
