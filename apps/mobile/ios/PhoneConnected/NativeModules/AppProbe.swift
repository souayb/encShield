import Foundation
import React
import UIKit

/// Application-risk checks. Unlike Android's PackageManager, iOS gives a
/// sandboxed app no API to enumerate other installed apps, their permissions,
/// device-admin status, overlay permission, or notification-listener access —
/// there is no equivalent concept on iOS at all (see docs/technical-design.md
/// section 3.1, iOS bullet: "within App Store policy constraints"). This
/// module reports the handful of signals that *are* observable from within
/// the app sandbox, and is explicit about the rest being unavailable by
/// platform design rather than silently omitting them.
@objc(AppProbe)
class AppProbe: NSObject {

  @objc
  func collect(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    let findings: [[String: Any]] = [
      screenCaptureFinding(),
      managedConfigurationFinding(),
      crossAppInventoryLimitationFinding(),
    ]
    resolve(findings)
  }

  /// Detects if the screen is currently being mirrored/recorded (AirPlay,
  /// screen recording, or an external display) — a meaningful signal that
  /// isn't available on Android in the same form.
  private func screenCaptureFinding() -> [String: Any] {
    // UIScreen is a main-thread-affine UIKit API; RN invokes bridge methods off
    // the main thread by default, so this read must be dispatched explicitly.
    let captured = DispatchQueue.main.sync { UIScreen.main.isCaptured }
    return finding(
      id: "apps.screen_capture",
      category: "apps",
      severity: captured ? "medium" : "info",
      passed: !captured,
      title: "Screen recording / mirroring",
      detail: captured ? "The screen is currently being recorded or mirrored" : "No active screen recording or mirroring detected",
      recommendation: captured ? "Confirm you intend for the screen to be recorded or mirrored before entering sensitive information." : ""
    )
  }

  /// Presence of an MDM-supplied per-app managed configuration indicates the
  /// device is enterprise-managed — the closest iOS analogue to Android's
  /// "device admin apps" signal, though it reflects this app's own
  /// configuration, not a device-wide inventory.
  private func managedConfigurationFinding() -> [String: Any] {
    let managedConfig = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")
    let managed = managedConfig != nil

    return finding(
      id: "apps.managed_configuration",
      category: "apps",
      severity: "info",
      passed: true,
      title: "MDM-managed configuration",
      detail: managed ? "This app has an MDM-supplied managed configuration" : "No MDM-managed configuration detected for this app",
      recommendation: ""
    )
  }

  private func crossAppInventoryLimitationFinding() -> [String: Any] {
    finding(
      id: "apps.cross_app_inventory_unavailable",
      category: "apps",
      severity: "info",
      passed: true,
      title: "Cross-app risk assessment",
      detail: "iOS does not provide a public API for a sandboxed app to enumerate other installed " +
        "apps, their permissions, or accessibility/overlay/notification-listener access. This check " +
        "is Android-only by platform design, not a gap in this app.",
      recommendation: ""
    )
  }

  private func finding(
    id: String, category: String, severity: String, passed: Bool,
    title: String, detail: String, recommendation: String
  ) -> [String: Any] {
    [
      "id": id, "category": category, "severity": severity, "passed": passed,
      "title": title, "detail": detail, "recommendation": recommendation,
    ]
  }

  @objc
  static func requiresMainQueueSetup() -> Bool { false }
}
