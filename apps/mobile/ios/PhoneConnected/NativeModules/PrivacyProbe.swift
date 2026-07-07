import AVFoundation
import Contacts
import CoreLocation
import EventKit
import Foundation
import React

/// Reports this app's own authorization status for security-sensitive
/// permissions. Unlike Android's PrivacyProbe (which aggregates grants across
/// *all* installed apps via PackageManager), iOS has no API for a sandboxed
/// app to inspect another app's permission grants — so this can only report
/// on itself. See docs/technical-design.md section "Privacy Check".
@objc(PrivacyProbe)
class PrivacyProbe: NSObject {

  @objc
  func collect(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    let findings: [[String: Any]] = [
      cameraFinding(),
      microphoneFinding(),
      locationFinding(),
      contactsFinding(),
      calendarFinding(),
    ]
    resolve(findings)
  }

  private func cameraFinding() -> [String: Any] {
    let status = AVCaptureDevice.authorizationStatus(for: .video)
    return permissionFinding(id: "privacy.camera", label: "Camera", authorized: status == .authorized, status: describe(status))
  }

  private func microphoneFinding() -> [String: Any] {
    let status = AVCaptureDevice.authorizationStatus(for: .audio)
    return permissionFinding(id: "privacy.microphone", label: "Microphone", authorized: status == .authorized, status: describe(status))
  }

  private func locationFinding() -> [String: Any] {
    let status = CLLocationManager().authorizationStatus
    let authorized = status == .authorizedAlways || status == .authorizedWhenInUse
    return permissionFinding(id: "privacy.location", label: "Location", authorized: authorized, status: describe(status))
  }

  private func contactsFinding() -> [String: Any] {
    let status = CNContactStore.authorizationStatus(for: .contacts)
    return permissionFinding(id: "privacy.contacts", label: "Contacts", authorized: status == .authorized, status: describe(status))
  }

  private func calendarFinding() -> [String: Any] {
    let status = EKEventStore.authorizationStatus(for: .event)
    let authorized: Bool
    if #available(iOS 17.0, *) {
      authorized = status == .fullAccess
    } else {
      authorized = status == .authorized
    }
    return permissionFinding(id: "privacy.calendar", label: "Calendar", authorized: authorized, status: describe(status))
  }

  private func permissionFinding(id: String, label: String, authorized: Bool, status: String) -> [String: Any] {
    // Informational only — holding a permission isn't itself a finding, it's
    // context the user reviews (matches the Android PrivacyProbe's stance).
    finding(
      id: id,
      category: "privacy",
      severity: "info",
      passed: true,
      title: "\(label) access",
      detail: "\(label) authorization status: \(status)",
      recommendation: ""
    )
  }

  private func describe(_ status: AVAuthorizationStatus) -> String {
    switch status {
    case .authorized: return "authorized"
    case .denied: return "denied"
    case .restricted: return "restricted"
    case .notDetermined: return "not determined"
    @unknown default: return "unknown"
    }
  }

  private func describe(_ status: CLAuthorizationStatus) -> String {
    switch status {
    case .authorizedAlways: return "authorized always"
    case .authorizedWhenInUse: return "authorized when in use"
    case .denied: return "denied"
    case .restricted: return "restricted"
    case .notDetermined: return "not determined"
    @unknown default: return "unknown"
    }
  }

  private func describe(_ status: CNAuthorizationStatus) -> String {
    switch status {
    case .authorized: return "authorized"
    case .denied: return "denied"
    case .restricted: return "restricted"
    case .notDetermined: return "not determined"
    @unknown default: return "unknown"
    }
  }

  private func describe(_ status: EKAuthorizationStatus) -> String {
    // .fullAccess/.writeOnly only exist on iOS 17+; matching them in a plain
    // switch would fail to compile against an earlier deployment target.
    if #available(iOS 17.0, *) {
      if status == .fullAccess { return "full access" }
      if status == .writeOnly { return "write only" }
    }
    switch status {
    case .authorized: return "authorized"
    case .denied: return "denied"
    case .restricted: return "restricted"
    case .notDetermined: return "not determined"
    @unknown default: return "unknown"
    }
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
