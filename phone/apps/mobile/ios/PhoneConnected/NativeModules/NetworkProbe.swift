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
    let type = Self.currentPath().map(Self.typeName) ?? "unknown"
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

  /// The current connection in detail, for the Network page (no scoring).
  @objc
  func details(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    DispatchQueue.global(qos: .userInitiated).async {
      let path = Self.currentPath()
      let interfaces = Self.interfaceAddresses()
      let vpn = interfaces.keys.contains { $0.hasPrefix("utun") || $0.hasPrefix("ppp") || $0.hasPrefix("ipsec") || $0.hasPrefix("tap") }
      // The interface carrying traffic: Wi-Fi en0, cellular pdp_ip0, wired en1+.
      let primary = path?.availableInterfaces.first?.name
      var result: [String: Any] = [
        "connected": path?.status == .satisfied,
        "type": path.map(Self.typeName) ?? "none",
        "vpn": vpn,
        "internet": path?.status == .satisfied,
        "metered": path?.isExpensive ?? false,
        "lowDataMode": path?.isConstrained ?? false,
        "addresses": primary.flatMap { interfaces[$0] } ?? [],
        "dnsServers": [String](),
      ]
      if let primary { result["interface"] = primary }
      resolve(result)
    }
  }

  /// NWPathMonitor has no path until it is started: wait briefly for its first update.
  private static func currentPath() -> NWPath? {
    let monitor = NWPathMonitor()
    let done = DispatchSemaphore(value: 0)
    var path: NWPath?
    monitor.pathUpdateHandler = { p in
      if path == nil {
        path = p
        done.signal()
      }
    }
    monitor.start(queue: DispatchQueue(label: "phoneconnected.network.path"))
    _ = done.wait(timeout: .now() + 2)
    monitor.cancel()
    return path
  }

  private static func typeName(_ path: NWPath) -> String {
    if path.status != .satisfied { return "none" }
    if path.usesInterfaceType(.wifi) { return "wifi" }
    if path.usesInterfaceType(.cellular) { return "cellular" }
    if path.usesInterfaceType(.wiredEthernet) { return "ethernet" }
    if path.usesInterfaceType(.other) { return "other" }
    return "unknown"
  }

  /// IPv4/IPv6 addresses per interface name (link-local IPv6 left out).
  private static func interfaceAddresses() -> [String: [String]] {
    var out: [String: [String]] = [:]
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0 else { return out }
    defer { freeifaddrs(head) }
    var p = head
    while let cur = p {
      defer { p = cur.pointee.ifa_next }
      guard let sa = cur.pointee.ifa_addr else { continue }
      let family = sa.pointee.sa_family
      guard family == UInt8(AF_INET) || family == UInt8(AF_INET6) else { continue }
      var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      let len = socklen_t(family == UInt8(AF_INET) ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
      guard getnameinfo(sa, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
      let addr = String(cString: host).components(separatedBy: "%")[0]
      if addr.hasPrefix("fe80") { continue }
      out[String(cString: cur.pointee.ifa_name), default: []].append(addr)
    }
    return out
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
