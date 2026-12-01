import Foundation
import LocalAuthentication
import MachO
import React

/// Administrator-level access on iOS, as far as a sandboxed app can see it (the shape matches
/// apps/mobile/src/native/AdminProbe.ts). iOS has no equivalent of Android's device-admin,
/// accessibility or notification-listener inventory for third-party apps, so this reports the
/// privileged states that *are* observable: jailbreak, injected code, an attached debugger, MDM
/// management of this app, a system proxy (often installed by a configuration profile), and
/// whether a passcode is set. The JS side compares snapshots to date the changes.
@objc(AdminProbe)
class AdminProbe: NSObject {

  @objc
  func snapshot(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    var holders: [[String: Any]] = []
    if let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed"), !managed.isEmpty {
      holders.append([
        "kind": "mdm",
        "id": "managed-app-configuration",
        "package": Bundle.main.bundleIdentifier ?? "",
        "label": "Managing organisation",
        "system": false,
      ])
    }

    let jailbreak = JailbreakCheck.indicators()
    let injected = Self.injectedLibraries()
    let debugger = Self.debuggerAttached()
    let proxy = Self.proxyDescription()
    let passcode = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)

    let flags: [[String: Any]] = [
      flag("jailbreak", "Jailbreak", on: !jailbreak.isEmpty, riskyWhenOn: true,
           detail: jailbreak.isEmpty
             ? (JailbreakCheck.isSimulator ? "Not checked on the simulator." : "No signs of a jailbreak.")
             : "Signs of a jailbreak: \(jailbreak.joined(separator: ", ")). Apps can then run with root rights outside the sandbox."),
      flag("code_injection", "Injected code", on: !injected.isEmpty, riskyWhenOn: true,
           detail: injected.isEmpty
             ? "No code is being injected into apps."
             : "Libraries injected into this app: \(injected.joined(separator: ", ")). Tweak and hooking tools can read and change app data."),
      flag("debugger_attached", "Debugger attached", on: debugger, riskyWhenOn: true,
           detail: debugger
             ? "A debugger is attached to this app and can read its memory."
             : "No debugger is attached."),
      flag("proxy", "System proxy", on: proxy != nil, riskyWhenOn: true,
           detail: proxy.map { "Web traffic goes through \($0). Configuration profiles use this to inspect traffic; remove it if you didn't set it up." }
             ?? "Web traffic goes directly to the internet."),
      flag("passcode_set", "Passcode", on: passcode, riskyWhenOn: false,
           detail: passcode
             ? "A passcode protects this phone and its encrypted data."
             : "No passcode: anyone holding the phone has full access, and data isn't protected at rest."),
    ]

    resolve([
      "platform": "ios",
      "takenAt": Date().timeIntervalSince1970 * 1000,
      "holders": holders,
      "flags": flags,
    ])
  }

  private func flag(_ key: String, _ label: String, on: Bool, riskyWhenOn: Bool, detail: String) -> [String: Any] {
    ["key": key, "label": label, "on": on, "riskyWhenOn": riskyWhenOn, "detail": detail]
  }

  /// Hooking frameworks (Substrate, Substitute, libhooker, Frida, Cycript) load into every app.
  private static func injectedLibraries() -> [String] {
    var found = Set<String>()
    if let env = getenv("DYLD_INSERT_LIBRARIES") {
      found.insert(String(cString: env))
    }
    let markers = ["MobileSubstrate", "substrate", "substitute", "libhooker", "frida", "cycript", "SSLKillSwitch", "TweakInject"]
    for i in 0..<_dyld_image_count() {
      guard let name = _dyld_get_image_name(i) else { continue }
      let path = String(cString: name)
      if markers.contains(where: { path.localizedCaseInsensitiveContains($0) }) {
        found.insert((path as NSString).lastPathComponent)
      }
    }
    return found.sorted()
  }

  private static func debuggerAttached() -> Bool {
    var info = kinfo_proc()
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    var size = MemoryLayout<kinfo_proc>.stride
    guard sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0 else { return false }
    return (info.kp_proc.p_flag & P_TRACED) != 0
  }

  /// "proxy.example.com:8080" or "an automatic proxy configuration", nil when there's none.
  private static func proxyDescription() -> String? {
    guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else { return nil }
    if (settings["HTTPEnable"] as? Int) == 1, let host = settings["HTTPProxy"] as? String {
      return settings["HTTPPort"].map { "\(host):\($0)" } ?? host
    }
    if (settings["HTTPSEnable"] as? Int) == 1, let host = settings["HTTPSProxy"] as? String {
      return settings["HTTPSPort"].map { "\(host):\($0)" } ?? host
    }
    if (settings["ProxyAutoDiscoveryEnable"] as? Int) == 1 || (settings["ProxyAutoConfigURLString"] as? String)?.contains("://wpad/") == true {
      return "a proxy the network picks by automatic discovery (WPAD)"
    }
    if (settings["ProxyAutoConfigEnable"] as? Int) == 1 {
      return (settings["ProxyAutoConfigURLString"] as? String) ?? "an automatic proxy configuration"
    }
    return nil
  }

  @objc
  static func requiresMainQueueSetup() -> Bool { false }
}

/// Shared by DeviceProbe's score check and AdminProbe's timeline, so both agree.
enum JailbreakCheck {
  static var isSimulator: Bool {
    #if targetEnvironment(simulator)
      return true
    #else
      return false
    #endif
  }

  /// What was found, empty when nothing was. The simulator runs on the Mac's file system (which
  /// has /bin/bash and friends), so it isn't checked there.
  static func indicators() -> [String] {
    if isSimulator { return [] }
    var found: [String] = []
    let paths = [
      "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
      "/Library/MobileSubstrate/MobileSubstrate.dylib", "/bin/bash", "/usr/sbin/sshd",
      "/etc/apt", "/private/var/lib/apt", "/var/jb",
    ]
    for path in paths where FileManager.default.fileExists(atPath: path) {
      found.append(path)
    }
    let testPath = "/private/jailbreak_test_\(UUID().uuidString).txt"
    if (try? "test".write(toFile: testPath, atomically: true, encoding: .utf8)) != nil {
      try? FileManager.default.removeItem(atPath: testPath)
      found.append("writable system storage")
    }
    return found
  }
}
