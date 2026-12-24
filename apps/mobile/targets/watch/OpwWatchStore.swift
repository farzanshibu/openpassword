// What the watch keeps: the last box the iPhone sent, exactly as it arrived (OpwWatchBox, encrypted to this watch's
// key), and the key in the watch's keychain. Decrypted items are only ever in memory while the app is on screen.
import CryptoKit
import Foundation
import Security

struct WatchField: Codable, Hashable, Identifiable {
  let id: String
  let label: String
  let value: String
  /// text | concealed | otp
  let type: String
}
struct WatchPlace: Codable, Hashable { let name: String; let lat: Double; let lng: Double }
struct WatchItem: Codable, Hashable, Identifiable {
  let id: String
  let title: String
  let subtitle: String
  let category: String
  let fields: [WatchField]
  let places: [WatchPlace]
}
struct WatchContents: Codable { let v: Int; let at: Double; let items: [WatchItem] }

/// Where the private key is: the keychain in the app, memory in tests/native/watch-store.swift.
protocol OpwKeyHolder {
  func load() -> Curve25519.KeyAgreement.PrivateKey?
  /// Throws when the watch has no passcode: the key can't exist without one.
  func create() throws -> Curve25519.KeyAgreement.PrivateKey
  func delete()
}

/// "When passcode set, this device only": readable only while the watch is unlocked, never in a backup, and deleted by
/// watchOS when the passcode is turned off.
struct OpwKeychainKey: OpwKeyHolder {
  struct NoPasscode: Error {}
  private let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "com.openpassword.watch",
    kSecAttrAccount as String: "box",
    kSecUseDataProtectionKeychain as String: true,
  ]

  func load() -> Curve25519.KeyAgreement.PrivateKey? {
    var q = query
    q[kSecReturnData as String] = true
    var out: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
    return try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d)
  }

  func create() throws -> Curve25519.KeyAgreement.PrivateKey {
    let key = Curve25519.KeyAgreement.PrivateKey()
    delete()
    var q = query
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
    q[kSecValueData as String] = key.rawRepresentation
    guard SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw NoPasscode() }
    return key
  }

  func delete() { SecItemDelete(query as CFDictionary) }
}

struct OpwWatchStore {
  let keys: OpwKeyHolder
  let file: URL

  /// The public key for the phone, made on first use.
  func publicKey() throws -> Data { try (keys.load() ?? keys.create()).publicKey.rawRepresentation }

  var isEmpty: Bool { !FileManager.default.fileExists(atPath: file.path) }

  /// Keeps a box from the phone. One this key can't open (made for an earlier key) is refused.
  func save(_ box: Data) throws {
    if (try? Data(contentsOf: file)) == box { return }
    _ = try contents(of: box)
    #if os(watchOS)
      try box.write(to: file, options: [.atomic, .completeFileProtection])
    #else
      try box.write(to: file, options: .atomic)
    #endif
  }

  func contents() throws -> WatchContents { try contents(of: Data(contentsOf: file)) }

  private func contents(of box: Data) throws -> WatchContents {
    guard let key = keys.load() else { throw OpwWatchBox.Failure.noKey }
    return try JSONDecoder().decode(WatchContents.self, from: OpwWatchBox.open(box, with: key))
  }

  /// Items and key: whatever is still on its way for the old key can't be opened any more.
  func wipe() {
    try? FileManager.default.removeItem(at: file)
    keys.delete()
  }
}
