import Foundation
import LocalAuthentication
import React
import UIKit

/// OS version, jailbreak indicators, passcode, biometric, and data-protection
/// checks — see docs/technical-design.md section 3.1 (Native Modules, iOS).
/// Compared to Android, iOS's sandboxing means several checks (security patch
/// date, bootloader/Secure Boot state, cross-app inventory) simply have no
/// public API; this module only implements what's actually observable from a
/// regular (non-MDM, non-jailbroken) app.
@objc(DeviceProbe)
class DeviceProbe: NSObject {

  @objc
  func collect(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    let findings: [[String: Any]] = [
      osVersionFinding(),
      jailbreakIndicatorFinding(),
      passcodeFinding(),
      biometricFinding(),
      dataProtectionFinding(),
    ]
    resolve(findings)
  }

  private func osVersionFinding() -> [String: Any] {
    let version = UIDevice.current.systemVersion
    return finding(
      id: "device.os_version",
      category: "device",
      severity: "info",
      passed: true,
      title: "iOS version",
      detail: "Running iOS \(version)",
      recommendation: "Keep iOS updated to the latest version in Settings > General > Software Update."
    )
  }

  private func jailbreakIndicatorFinding() -> [String: Any] {
    let suspiciousPaths = [
      "/Applications/Cydia.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
      "/bin/bash", "/usr/sbin/sshd", "/etc/apt", "/private/var/lib/apt",
      "/Applications/Sileo.app", "/Applications/Zebra.app",
    ]
    let hasSuspiciousFile = suspiciousPaths.contains { FileManager.default.fileExists(atPath: $0) }

    // A jailbroken device typically permits writes outside the app sandbox.
    let canWriteOutsideSandbox: Bool = {
      let testPath = "/private/jailbreak_test_\(UUID().uuidString).txt"
      do {
        try "test".write(toFile: testPath, atomically: true, encoding: .utf8)
        try FileManager.default.removeItem(atPath: testPath)
        return true
      } catch {
        return false
      }
    }()

    let jailbroken = hasSuspiciousFile || canWriteOutsideSandbox
    return finding(
      id: "device.jailbreak_indicators",
      category: "device",
      severity: jailbroken ? "critical" : "info",
      passed: !jailbroken,
      title: "Jailbreak indicators",
      detail: jailbroken
        ? "Found indicators consistent with a jailbroken device"
        : "No jailbreak indicators detected",
      recommendation: jailbroken
        ? "A jailbroken device removes iOS's sandboxing and code-signing protections. Restore to a non-jailbroken state for sensitive use."
        : ""
    )
  }

  private func passcodeFinding() -> [String: Any] {
    let context = LAContext()
    var error: NSError?
    let hasPasscode = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)

    return finding(
      id: "device.passcode",
      category: "device",
      severity: hasPasscode ? "info" : "high",
      passed: hasPasscode,
      title: "Device passcode",
      detail: hasPasscode ? "A device passcode is set" : "No device passcode is set",
      recommendation: hasPasscode ? "" : "Set a passcode in Settings > Face ID & Passcode."
    )
  }

  private func biometricFinding() -> [String: Any] {
    let context = LAContext()
    var error: NSError?
    let available = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)

    return finding(
      id: "device.biometric",
      category: "device",
      severity: "info",
      passed: available,
      title: "Biometric authentication",
      detail: available
        ? "Face ID / Touch ID is available and enrolled"
        : "Biometric authentication is not available or not enrolled",
      recommendation: available ? "" : "Consider enrolling Face ID or Touch ID for stronger authentication."
    )
  }

  private func dataProtectionFinding() -> [String: Any] {
    // iOS applies Data Protection (encryption at rest) automatically once a
    // passcode is set. `isProtectedDataAvailable` reflects whether the device
    // is currently unlocked, not whether encryption is enabled — a proxy
    // signal, not a direct encryption-status read.
    let available = UIApplication.shared.isProtectedDataAvailable
    return finding(
      id: "device.data_protection",
      category: "device",
      severity: "info",
      passed: available,
      title: "Data protection",
      detail: available
        ? "Data protection (encryption at rest) is active for the current session"
        : "Data protection is not currently active (device may be locked)",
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
