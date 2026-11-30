#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(DeviceProbe, NSObject)

RCT_EXTERN_METHOD(collect
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(info
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

@end
