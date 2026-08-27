import Foundation
import React

/// Bridges the JS-side `evaluateScan`/`defaultRuleset` calls (see
/// apps/mobile/src/native/SecurityEngine.ts) to the Rust security-engine
/// crate's UniFFI-generated Swift bindings.
///
/// NOT YET WIRED: this file assumes a generated Swift module (`evaluateScan`,
/// `defaultRuleset`, and the `CheckFinding`/`Ruleset`/`ScanResult` types
/// UniFFI produces) that does not exist in this repo yet — producing it means
/// cross-compiling packages/security-engine to iOS targets (aarch64-apple-ios,
/// aarch64-apple-ios-sim, x86_64-apple-ios) into an XCFramework and running
/// `cargo run --bin uniffi-bindgen generate --library <compiled lib>
/// --language swift`, both of which require Xcode/the iOS SDK — unavailable
/// in this (Linux) sandbox, same as the Android NDK cross-compile. The
/// marshalling logic below (JS bridge types <-> plain Swift values) is real;
/// only the generated-binding calls are placeholders.
@objc(SecurityEngine)
class SecurityEngine: NSObject {

  private struct EngineFinding {
    let id: String
    let category: String
    let severity: String
    let passed: Bool
    let title: String
    let detail: String
    let recommendation: String
  }

  private struct EngineScoreBand {
    let band: String
    let minScore: Int
  }

  private struct EngineRuleset {
    let version: String
    let categoryWeights: [String: Double]
    let scoreBands: [EngineScoreBand]
  }

  @objc
  func evaluateScan(
    _ findings: [[String: Any]], ruleset: [String: Any],
    resolver resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    _ = findings.map(Self.dictToEngineFinding)
    _ = Self.dictToEngineRuleset(ruleset)

    // let result = uniffi_security_engine.evaluateScan(findings: engineFindings, ruleset: engineRuleset)
    // resolve(Self.engineScanResultToDict(result))
    reject(
      "NOT_IMPLEMENTED",
      "UniFFI bindings for security-engine are not generated in this build; cross-compile the " +
        "crate to an iOS XCFramework and run uniffi-bindgen first.",
      nil
    )
  }

  @objc
  func defaultRuleset(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    // let ruleset = uniffi_security_engine.defaultRuleset()
    // resolve(Self.engineRulesetToDict(ruleset))
    reject(
      "NOT_IMPLEMENTED",
      "UniFFI bindings for security-engine are not generated in this build; cross-compile the " +
        "crate to an iOS XCFramework and run uniffi-bindgen first.",
      nil
    )
  }

  // --- JS bridge ([String: Any]) <-> plain Swift value conversion ---
  // Shapes match CheckFinding/Ruleset in packages/security-engine/src/checks.rs
  // and scoring.rs; only the final call into the generated bindings' types
  // (structs with the same fields) is left as a placeholder above.

  private static func dictToEngineFinding(_ dict: [String: Any]) -> EngineFinding {
    EngineFinding(
      id: dict["id"] as? String ?? "",
      category: dict["category"] as? String ?? "",
      severity: dict["severity"] as? String ?? "",
      passed: dict["passed"] as? Bool ?? false,
      title: dict["title"] as? String ?? "",
      detail: dict["detail"] as? String ?? "",
      recommendation: dict["recommendation"] as? String ?? ""
    )
  }

  private static func dictToEngineRuleset(_ dict: [String: Any]) -> EngineRuleset {
    let weights = (dict["categoryWeights"] as? [String: Any])?.compactMapValues { $0 as? Double } ?? [:]
    let bands = (dict["scoreBands"] as? [[String: Any]] ?? []).map { bandDict in
      EngineScoreBand(
        band: bandDict["band"] as? String ?? "",
        minScore: bandDict["minScore"] as? Int ?? 0
      )
    }
    return EngineRuleset(
      version: dict["version"] as? String ?? "",
      categoryWeights: weights,
      scoreBands: bands
    )
  }

  @objc
  static func requiresMainQueueSetup() -> Bool { false }
}
