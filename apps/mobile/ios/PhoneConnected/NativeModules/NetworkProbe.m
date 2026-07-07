#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(NetworkProbe, NSObject)

RCT_EXTERN_METHOD(collect
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

@end
