#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(AdminProbe, NSObject)

RCT_EXTERN_METHOD(snapshot
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

@end
