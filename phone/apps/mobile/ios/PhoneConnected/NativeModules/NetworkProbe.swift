import Foundation
import Network
import React

/// VPN and network-interface checks. iOS has no public API for a sandboxed app
/// to read the current Wi-Fi network's cipher/auth type (unlike Android's
/// WifiManager) — reading even the SSID requires the special "Access WiFi
/// Information" entitlement, which is out of scope for a non-MDM app. This
/// module implements what's actually reachable: VPN interface detection and
/// coarse connection-type via NWPathMonitor.
@objc(NetworkProbe)
class NetworkProbe: NSObject {

  @objc
  func collect(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    let findings: [[String: Any]] = [
      vpnFinding(),
      connectionTypeFinding(),
    ]
    resolve(findings)
  }

  /// VPN tunnels register a `utun`/`ppp`/`ipsec` network interface; enumerating
  /// interfaces via getifaddrs is the standard sandboxed-app technique since
  /// NEVPNManager only reports VPN configurations *this app* created.
  private func vpnFinding() -> [String: Any] {
    var vpnActive = false
    var interfaceAddresses: UnsafeMutablePointer<ifaddrs>?

    if getifaddrs(&interfaceAddresses) == 0 {
      var pointer = interfaceAddresses
      while let current = pointer {
        let name = String(cString: current.pointee.ifa_name)
        if name.hasPrefix("utun") || name.hasPrefix("ppp") || name.hasPrefix("ipsec") || name.hasPrefix("tap") {
          vpnActive = true
          break
        }
        pointer = current.pointee.ifa_next
      }
      freeifaddrs(interfaceAddresses)
    }

    return finding(
      id: "network.vpn_active",
      category: "network",
      severity: "info",
      passed: vpnActive,
      title: "VPN connection",
      detail: vpnActive ? "A VPN network interface was detected" : "No VPN network interface detected",
      recommendation: vpnActive ? "" : "Consider using a VPN on untrusted networks."
    )
  }

  private func connectionTypeFinding() -> [String: Any] {
    let monitor = NWPathMonitor()
    let path = monitor.currentPath
    let type: String
    if path.usesInterfaceType(.wifi) {
      type = "wifi"
    } else if path.usesInterfaceType(.cellular) {
      type = "cellular"
    } else if path.usesInterfaceType(.wiredEthernet) {
      type = "ethernet"
    } else {
      type = "unknown"
    }

    return finding(
      id: "network.connection_type",
      category: "network",
      severity: "info",
      passed: true,
      title: "Connection type",
      detail: "Current connection type: \(type)",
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
