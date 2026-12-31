import Foundation
import React

/// Storage and cleanup for the Storage page. iOS keeps every app in its own sandbox, so an app can
/// read the volume's capacity and clean only its own cache: it can't list, size, clean or uninstall
/// other apps, and Settings > General > iPhone Storage has no public link. The JS side shows that
/// guidance instead of the Android-only tools.
@objc(PhoneTools)
class PhoneTools: NSObject {

  @objc
  func storage(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    DispatchQueue.global(qos: .userInitiated).async {
      let home = URL(fileURLWithPath: NSHomeDirectory())
      let keys: Set<URLResourceKey> = [
        .volumeTotalCapacityKey,
        .volumeAvailableCapacityKey,
        .volumeAvailableCapacityForImportantUsageKey,
        .volumeAvailableCapacityForOpportunisticUsageKey,
      ]
      guard let v = try? home.resourceValues(forKeys: keys) else {
        reject("STORAGE_FAILED", "Couldn't read the storage volume", nil)
        return
      }
      resolve([
        "total": Double(v.volumeTotalCapacity ?? 0),
        // What iOS would make available for something the user asked for (it purges caches for it).
        "free": Double(v.volumeAvailableCapacityForImportantUsage ?? 0),
        "freeNow": Double(v.volumeAvailableCapacity ?? 0),
        "freeOpportunistic": Double(v.volumeAvailableCapacityForOpportunisticUsage ?? 0),
        "ownCache": Double(Self.cacheDirs().reduce(0) { $0 + Self.size(of: $1) }),
        "usageAccess": false,
        "canListApps": false,
        "canUninstall": false,
        "canOpenFreeUpSpace": false,
      ])
    }
  }

  /// Deletes this app's own Caches and tmp contents. Resolves the bytes freed.
  @objc
  func clearOwnCache(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
    DispatchQueue.global(qos: .userInitiated).async {
      let fm = FileManager.default
      var freed: Int64 = 0
      for dir in Self.cacheDirs() {
        for child in (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [] {
          let size = Self.size(of: child)
          if (try? fm.removeItem(at: child)) != nil { freed += size }
        }
      }
      resolve(Double(freed))
    }
  }

  private static func cacheDirs() -> [URL] {
    var dirs = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)
    dirs.append(URL(fileURLWithPath: NSTemporaryDirectory()))
    return dirs
  }

  private static func size(of url: URL) -> Int64 {
    let fm = FileManager.default
    var isDir: ObjCBool = false
    guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return 0 }
    if !isDir.boolValue {
      return Int64((try? url.resourceValues(forKeys: [.totalFileAllocatedSizeKey]))?.totalFileAllocatedSize ?? 0)
    }
    var total: Int64 = 0
    if let e = fm.enumerator(at: url, includingPropertiesForKeys: [.totalFileAllocatedSizeKey, .isRegularFileKey]) {
      for case let f as URL in e {
        let v = try? f.resourceValues(forKeys: [.totalFileAllocatedSizeKey, .isRegularFileKey])
        if v?.isRegularFile == true { total += Int64(v?.totalFileAllocatedSize ?? 0) }
      }
    }
    return total
  }

  @objc
  static func requiresMainQueueSetup() -> Bool { false }
}
