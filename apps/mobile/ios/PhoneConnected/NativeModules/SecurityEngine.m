#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(SecurityEngine, NSObject)

RCT_EXTERN_METHOD(evaluateScan
                  : (NSArray *)findings ruleset
                  : (NSDictionary *)ruleset resolver
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(defaultRuleset
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

@end
