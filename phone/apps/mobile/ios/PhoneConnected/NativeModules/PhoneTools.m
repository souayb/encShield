#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(PhoneTools, NSObject)

RCT_EXTERN_METHOD(storage
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(clearOwnCache
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

@end
