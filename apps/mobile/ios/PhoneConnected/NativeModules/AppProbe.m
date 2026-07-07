#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(AppProbe, NSObject)

RCT_EXTERN_METHOD(collect
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

@end
