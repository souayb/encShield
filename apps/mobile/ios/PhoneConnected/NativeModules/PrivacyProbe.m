#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(PrivacyProbe, NSObject)

RCT_EXTERN_METHOD(collect
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

@end
