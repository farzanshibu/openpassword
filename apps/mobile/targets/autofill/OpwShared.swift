// Shared by the OpenPassword app (modules/opw-autofill, via a symlink) and the AutoFill credential provider
// extension (targets/autofill). Keep it dependency-free (Foundation, Security, CryptoKit, LocalAuthentication).
//
// Storage (see modules/opw-autofill/INDEX_FORMAT.md):
//   App Group container  <group>/opw-autofill/
//     unlock.pub                  public half of the "unlock" P-256 key (X9.63)
//     inbound.pub                 public half of the app's "inbound" P-256 key (X9.63)
//     index-<accountId>.bin       ECIES(unlock.pub, {"meta":…, "secrets":…})        written by the app
//     pending/<uuid>.bin          ECIES(unlock.pub, passkey created in the extension) so it can sign in right away
//     pending-pw/<token>.bin      ECIES(unlock.pub, password saved by the extension) so it can be filled right away
//     inbound/<time>-<token>.bin  ECIES(inbound.pub, passkey / save request)          read + deleted by the app
//   Keychain
//     com.openpassword.autofill.unlock   private key, shared access group, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
//                                       access control .userPresence (Face ID / Touch ID / passcode for every use)
//     com.openpassword.autofill.inbound  private key, the app's own access group (the extension can't read it),
//                                       kSecAttrAccessibleWhenUnlockedThisDeviceOnly
//     com.openpassword.autofill.recent-fills  salted SHA-256s of what the extension filled in the last 15 minutes
//                                       (shared group, WhenUnlockedThisDeviceOnly), so a save request for a password
//                                       that came from OpenPassword unchanged doesn't ask to save it again
// ECIES = kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM (ephemeral ECDH + X9.63 KDF + AES-GCM).
import CryptoKit
import Foundation
import LocalAuthentication
import Security

// MARK: - configuration

public enum OpwConfig {
  /// the app's bundle id (the extension's id is "<app>.autofill")
  public static var appBundleId: String {
    let id = Bundle.main.bundleIdentifier ?? "com.openpassword.mobile"
    return id.hasSuffix(".autofill") ? String(id.dropLast(".autofill".count)) : id
  }
  public static var appGroup: String { "group.\(appBundleId)" }

  /// "<TEAMID>." as the system reports it for this signed binary (found by reading back a probe item)
  public static let keychainPrefix: String? = {
    let base: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "com.openpassword.prefix-probe",
      kSecAttrAccount as String: "probe",
    ]
    var q = base
    q[kSecReturnAttributes as String] = true
    var out: CFTypeRef?
    var status = SecItemCopyMatching(q as CFDictionary, &out)
    if status == errSecItemNotFound {
      var add = base
      add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      add[kSecReturnAttributes as String] = true
      status = SecItemAdd(add as CFDictionary, &out)
    }
    guard status == errSecSuccess, let attrs = out as? [String: Any], let group = attrs[kSecAttrAccessGroup as String] as? String,
          let dot = group.firstIndex(of: ".") else { return nil }
    return String(group[...dot])
  }()

  public static var sharedKeychainGroup: String? { keychainPrefix.map { "\($0)\(appBundleId).shared" } }
  public static var appKeychainGroup: String? { keychainPrefix.map { "\($0)\(appBundleId)" } }

  public static var containerURL: URL? {
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)?.appendingPathComponent("opw-autofill", isDirectory: true)
  }
}

public enum OpwL10n {
  /// the language chosen in the app's settings, in the App Group's defaults (nil: the system's)
  public static let key = "opwLanguage"
  static var bundle: Bundle {
    guard let tag = UserDefaults(suiteName: OpwConfig.appGroup)?.string(forKey: key),
      let path = Bundle.main.path(forResource: tag == "zh-CN" ? "zh-Hans" : tag, ofType: "lproj"), let b = Bundle(path: path)
    else { return .main }
    return b
  }
}

/// Text from Localizable.strings (keys are the English text) in the app's chosen language, else the system's.
public func L(_ key: String, _ args: CVarArg...) -> String {
  let format = OpwL10n.bundle.localizedString(forKey: key, value: key, table: nil)
  return args.isEmpty ? format : String(format: format, arguments: args)
}

public enum OpwError: LocalizedError {
  case noContainer, noKey, crypto(String), locked, notFound
  public var errorDescription: String? {
    switch self {
    case .noContainer: return L("The App Group container isn't available (check the App Groups entitlement).")
    case .noKey: return L("The autofill key is missing. Open OpenPassword to set up autofill again.")
    case .crypto(let s): return s
    case .locked: return L("Authentication was cancelled.")
    case .notFound: return L("Not found.")
    }
  }
}

// MARK: - keys

public enum OpwKeys {
  static let unlockTag = "com.openpassword.autofill.unlock".data(using: .utf8)!
  static let inboundTag = "com.openpassword.autofill.inbound".data(using: .utf8)!
  static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

  static func fileURL(_ name: String) throws -> URL {
    guard let dir = OpwConfig.containerURL else { throw OpwError.noContainer }
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir.appendingPathComponent(name)
  }

  private static func keyQuery(tag: Data, group: String?) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    ]
    if let group { q[kSecAttrAccessGroup as String] = group }
    return q
  }

  static func keyExists(tag: Data, group: String?) -> Bool {
    var q = keyQuery(tag: tag, group: group)
    q[kSecReturnAttributes as String] = true
    q[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
    var out: CFTypeRef?
    let s = SecItemCopyMatching(q as CFDictionary, &out)
    return s == errSecSuccess || s == errSecInteractionNotAllowed
  }

  @discardableResult
  static func createKey(tag: Data, group: String?, userPresence: Bool, pubFile: String) throws -> Data {
    SecItemDelete(keyQuery(tag: tag, group: group) as CFDictionary)
    var error: Unmanaged<CFError>?
    var priv: [String: Any] = [
      kSecAttrIsPermanent as String: true,
      kSecAttrApplicationTag as String: tag,
    ]
    if let group { priv[kSecAttrAccessGroup as String] = group }
    if userPresence {
      guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &error) else {
        throw OpwError.crypto("access control: \(error!.takeRetainedValue())")
      }
      priv[kSecAttrAccessControl as String] = ac
    } else {
      priv[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }
    let attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecPrivateKeyAttrs as String: priv,
    ]
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error), let pub = SecKeyCopyPublicKey(key),
          let pubData = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
      throw OpwError.crypto(L("Couldn't create the autofill key: %@", error.map { String(describing: $0.takeRetainedValue()) } ?? "?"))
    }
    try pubData.write(to: fileURL(pubFile), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    return pubData
  }

  /// App only: makes sure both keypairs exist (recreating them invalidates every index, so the app rewrites it).
  public static func ensureKeys() throws -> Bool {
    var recreated = false
    let unlockPub = (try? fileURL("unlock.pub")).flatMap { try? Data(contentsOf: $0) }
    if unlockPub == nil || !keyExists(tag: unlockTag, group: OpwConfig.sharedKeychainGroup) {
      try createKey(tag: unlockTag, group: OpwConfig.sharedKeychainGroup, userPresence: true, pubFile: "unlock.pub")
      recreated = true
    }
    let inboundPub = (try? fileURL("inbound.pub")).flatMap { try? Data(contentsOf: $0) }
    if inboundPub == nil || !keyExists(tag: inboundTag, group: OpwConfig.appKeychainGroup) {
      try createKey(tag: inboundTag, group: OpwConfig.appKeychainGroup, userPresence: false, pubFile: "inbound.pub")
    }
    return recreated
  }

  public static func deleteAll() {
    SecItemDelete(keyQuery(tag: unlockTag, group: OpwConfig.sharedKeychainGroup) as CFDictionary)
    SecItemDelete(keyQuery(tag: inboundTag, group: OpwConfig.appKeychainGroup) as CFDictionary)
  }

  static func publicKey(_ file: String) throws -> SecKey {
    guard let data = try? Data(contentsOf: fileURL(file)) else { throw OpwError.noKey }
    let attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
      kSecAttrKeySizeInBits as String: 256,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(data as CFData, attrs as CFDictionary, &error) else { throw OpwError.noKey }
    return key
  }

  static func privateKey(tag: Data, group: String?, context: LAContext?) throws -> SecKey {
    var q = keyQuery(tag: tag, group: group)
    q[kSecReturnRef as String] = true
    if let context { q[kSecUseAuthenticationContext as String] = context }
    var out: CFTypeRef?
    let s = SecItemCopyMatching(q as CFDictionary, &out)
    guard s == errSecSuccess, let ref = out else { throw OpwError.noKey }
    return ref as! SecKey // swiftlint:disable:this force_cast
  }

  public static func seal(_ plain: Data, to pubFile: String) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let ct = SecKeyCreateEncryptedData(try publicKey(pubFile), algorithm, plain as CFData, &error) as Data? else {
      throw OpwError.crypto("encrypt: \(error.map { String(describing: $0.takeRetainedValue()) } ?? "?")")
    }
    return ct
  }

  public static func open(_ ct: Data, tag: Data, group: String?, context: LAContext?) throws -> Data {
    let key = try privateKey(tag: tag, group: group, context: context)
    var error: Unmanaged<CFError>?
    guard let pt = SecKeyCreateDecryptedData(key, algorithm, ct as CFData, &error) as Data? else {
      let e = error?.takeRetainedValue()
      if let e, CFErrorGetCode(e) == Int(errSecUserCanceled) || CFErrorGetCode(e) == LAError.userCancel.rawValue { throw OpwError.locked }
      throw OpwError.crypto("decrypt: \(e.map { String(describing: $0) } ?? "?")")
    }
    return pt
  }
}

// MARK: - index model

public struct IndexUrl: Codable { public let url: String; public let match: String }
public struct IndexPasskeyRef: Codable {
  public let credentialId: String; public let rpId: String; public let userName: String; public let userHandle: String
  /// post-quantum ones only ("ML-DSA-65"…); absent: ES256
  public let alg: String?
}
public struct IndexSignIn: Codable { public let provider: String; public let name: String; public let account: String }
public struct IndexEntry: Codable {
  public let id: String
  public let vaultId: String
  public let type: String // login | card | identity
  public let title: String
  public let subtitle: String
  public let username: String
  public let urls: [IndexUrl]
  public let apps: [String]
  /// iOS App IDs ("<TEAMID>.<bundle id>") from "iosapp://…" websites: logins saved from apps without a website
  public let iosApps: [String]?
  public let hasPassword: Bool
  public let hasOtp: Bool
  public let passkeys: [IndexPasskeyRef]
  public let signIn: [IndexSignIn]?
}
public struct IndexMeta: Codable {
  public let v: Int
  public let accountId: String
  public let accountName: String
  public let email: String
  /// iOS: register usernames + domains with the system (QuickType); off keeps them only in the encrypted index
  public let quickType: Bool?
  public let entries: [IndexEntry]
}
public struct CardSecret: Codable { public let holder: String; public let number: String; public let cvv: String; public let expMonth: String; public let expYear: String; public let type: String }
public struct IdentitySecret: Codable {
  public let firstName: String; public let lastName: String; public let fullName: String; public let email: String; public let phone: String
  public let street: String; public let city: String; public let state: String; public let zip: String; public let country: String
  public let company: String; public let username: String
}
public struct PasskeySecret: Codable {
  public let credentialId: String; public let rpId: String; public let userHandle: String; public let userName: String
  /// P-256 (ES256) JWK parts
  public var d: String?; public var x: String?; public var y: String?
  /// ML-DSA: "ML-DSA-65"… and its 32-byte seed
  public var alg: String?; public var seed: String?
  public let signCount: Int
  /// WebAuthn PRF secrets, only on passkeys whose site asked for the extension when they were created
  public var hmac: PasskeyHmac?
}
/// 32 random bytes each, base64url: for requests with user verification (always the case here) and without
public struct PasskeyHmac: Codable, Equatable { public let uv: String; public let noUv: String }
public struct EntrySecret: Codable {
  public var password: String?
  public var otp: String?
  public var card: CardSecret?
  public var identity: IdentitySecret?
  public var passkeys: [PasskeySecret]?
}
public struct IndexSecrets: Codable { public let v: Int; public let entries: [String: EntrySecret] }

public struct AccountIndex {
  public let meta: IndexMeta
  public let secrets: IndexSecrets
}

/// A passkey created in the extension, kept for sign-in until the app has saved it to the vault.
public struct PendingPasskey: Codable {
  public let accountId: String
  public let rpId: String
  public let rpName: String
  public let origin: String
  public let secret: PasskeySecret
  public let userDisplayName: String
  public let publicKeyCose: String
  public let createdAt: Double
}

/// A password saved through an iOS 26.2 save request, kept for filling until the app has added it to the vault.
public struct PendingPassword: Codable {
  /// also names the inbound file ("<time>-<id>.bin") and the QuickType record ("pending|pw|<id>")
  public let id: String
  public let accountId: String
  /// website host, or "" for an app
  public let host: String
  /// iOS App ID when it was saved in an app without a website
  public let app: String?
  public let title: String
  public let user: String
  public let password: String
  /// a generated password filled into a form that hasn't been submitted (yet)
  public let generated: Bool
  public let createdAt: Double

  public init(id: String, accountId: String, host: String, app: String?, title: String, user: String, password: String, generated: Bool, createdAt: Double) {
    self.id = id; self.accountId = accountId; self.host = host; self.app = app; self.title = title; self.user = user
    self.password = password; self.generated = generated; self.createdAt = createdAt
  }

  /// "the form session" token: later save events for the same form replace earlier ones
  public static func token(session: String) -> String {
    guard !session.isEmpty else { return UUID().uuidString }
    return "s" + SHA256.hash(data: Data(session.utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
  }
}

public struct IndexContents {
  public let accounts: [AccountIndex]
  public let pending: [PendingPasskey]
  public let passwords: [PendingPassword]
}

// MARK: - index store

public enum OpwIndex {
  static func dir(_ name: String) throws -> URL {
    let d = try OpwKeys.fileURL(name)
    try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
    return d
  }

  static func safe(_ s: String) -> String { s.replacingOccurrences(of: "[^A-Za-z0-9_-]", with: "_", options: .regularExpression) }

  /// App: encrypts {"meta","secrets"} to the unlock key.
  public static func write(accountId: String, meta: String, secrets: String) throws {
    let recreated = try OpwKeys.ensureKeys()
    if recreated { clear(accountId: nil, keepKeys: true) }
    let payload = "{\"meta\":\(meta),\"secrets\":\(secrets)}".data(using: .utf8)!
    let ct = try OpwKeys.seal(payload, to: "unlock.pub")
    try ct.write(to: OpwKeys.fileURL("index-\(safe(accountId)).bin"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    prunePending(savedIn: meta)
  }

  /// Pending passkeys are dropped once the vault (and so the index) has them. The file names carry the credential id.
  static func prunePending(savedIn meta: String) {
    guard let d = try? dir("pending"), let files = try? FileManager.default.contentsOfDirectory(atPath: d.path) else { return }
    for f in files {
      let cid = f.replacingOccurrences(of: ".bin", with: "")
      if meta.contains("\"credentialId\":\"\(cid)\"") { try? FileManager.default.removeItem(at: d.appendingPathComponent(f)) }
    }
  }

  public static func clear(accountId: String?, keepKeys: Bool = false) {
    guard let base = OpwConfig.containerURL, let files = try? FileManager.default.contentsOfDirectory(atPath: base.path) else { return }
    for f in files where f.hasPrefix("index-") && (accountId == nil || f == "index-\(safe(accountId!)).bin") {
      try? FileManager.default.removeItem(at: base.appendingPathComponent(f))
    }
    if accountId == nil && !keepKeys {
      try? FileManager.default.removeItem(at: base.appendingPathComponent("pending"))
      try? FileManager.default.removeItem(at: base.appendingPathComponent("pending-pw"))
      OpwKeys.deleteAll()
      try? FileManager.default.removeItem(at: base.appendingPathComponent("unlock.pub"))
    }
  }

  public static var hasAny: Bool { accountCount > 0 }

  /// signed-in accounts with an index (from the file names: nothing is decrypted)
  public static var accountCount: Int {
    guard let base = OpwConfig.containerURL, let files = try? FileManager.default.contentsOfDirectory(atPath: base.path) else { return 0 }
    return files.filter { $0.hasPrefix("index-") && $0.hasSuffix(".bin") }.count
  }

  /// the app's "Suggestions in QuickType bar" setting (App Group defaults, written with the index): the extension
  /// registers a saved password with the system only when it's on
  public static let quickTypeKey = "opwQuickType"
  public static var quickTypeOn: Bool {
    UserDefaults(suiteName: OpwConfig.appGroup)?.object(forKey: quickTypeKey) as? Bool ?? false
  }
  public static func setQuickType(_ on: Bool) {
    UserDefaults(suiteName: OpwConfig.appGroup)?.set(on, forKey: quickTypeKey)
  }

  /// Extension: decrypts every account's index (needs an LAContext that passed user presence).
  public static func readAll(context: LAContext) throws -> IndexContents {
    guard let base = OpwConfig.containerURL else { throw OpwError.noContainer }
    let files = (try? FileManager.default.contentsOfDirectory(atPath: base.path)) ?? []
    var out: [AccountIndex] = []
    let dec = JSONDecoder()
    struct Payload: Codable { let meta: IndexMeta; let secrets: IndexSecrets }
    for f in files.sorted() where f.hasPrefix("index-") && f.hasSuffix(".bin") {
      guard let ct = try? Data(contentsOf: base.appendingPathComponent(f)) else { continue }
      let pt = try OpwKeys.open(ct, tag: OpwKeys.unlockTag, group: OpwConfig.sharedKeychainGroup, context: context)
      if let p = try? dec.decode(Payload.self, from: pt) { out.append(AccountIndex(meta: p.meta, secrets: p.secrets)) }
    }
    var pending: [PendingPasskey] = []
    let pdir = base.appendingPathComponent("pending")
    for f in (try? FileManager.default.contentsOfDirectory(atPath: pdir.path)) ?? [] {
      guard let ct = try? Data(contentsOf: pdir.appendingPathComponent(f)),
            let pt = try? OpwKeys.open(ct, tag: OpwKeys.unlockTag, group: OpwConfig.sharedKeychainGroup, context: context),
            let p = try? dec.decode(PendingPasskey.self, from: pt) else { continue }
      pending.append(p)
    }
    var passwords: [PendingPassword] = []
    let wdir = base.appendingPathComponent("pending-pw")
    for f in ((try? FileManager.default.contentsOfDirectory(atPath: wdir.path)) ?? []).sorted() where f.hasSuffix(".bin") {
      guard let ct = try? Data(contentsOf: wdir.appendingPathComponent(f)),
            let pt = try? OpwKeys.open(ct, tag: OpwKeys.unlockTag, group: OpwConfig.sharedKeychainGroup, context: context),
            let p = try? dec.decode(PendingPassword.self, from: pt) else { continue }
      passwords.append(p)
    }
    return IndexContents(accounts: out, pending: pending, passwords: passwords)
  }

  /// Extension: queue something for the app (encrypted to the app-only inbound key). With a `token`, whatever was
  /// queued earlier under the same token (an earlier event of the same form) is replaced.
  public static func queueInbound(_ json: [String: Any], token: String? = nil) throws {
    let data = try JSONSerialization.data(withJSONObject: json)
    let ct = try OpwKeys.seal(data, to: "inbound.pub")
    let d = try dir("inbound")
    let name = safe(token ?? UUID().uuidString)
    if token != nil {
      for f in (try? FileManager.default.contentsOfDirectory(atPath: d.path)) ?? [] where f.hasSuffix("-\(name).bin") {
        try? FileManager.default.removeItem(at: d.appendingPathComponent(f))
      }
    }
    try ct.write(to: d.appendingPathComponent("\(Int(Date().timeIntervalSince1970 * 1000))-\(name).bin"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
  }

  public static func addPending(_ p: PendingPassword) throws {
    let ct = try OpwKeys.seal(try JSONEncoder().encode(p), to: "unlock.pub")
    try ct.write(to: dir("pending-pw").appendingPathComponent(safe(p.id) + ".bin"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
  }

  /// Extension: a password OpenPassword generated was filled into this form (generatedPasswordFilled). Kept as
  /// salt ‖ SHA-256(salt ‖ password) — of a random generated password, so it reveals nothing — so that the form's
  /// submit can be saved without asking again.
  public static func noteGenerated(token: String, password: String) {
    var salt = Data(count: 16)
    _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
    guard let url = try? dir("pending-pw").appendingPathComponent(safe(token) + ".gen") else { return }
    try? (salt + Data(SHA256.hash(data: salt + Data(password.utf8)))).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
  }

  public static func wasGenerated(token: String, password: String) -> Bool {
    guard let url = try? dir("pending-pw").appendingPathComponent(safe(token) + ".gen"), let d = try? Data(contentsOf: url), d.count == 48 else { return false }
    let salt = d.prefix(16)
    return Data(SHA256.hash(data: salt + Data(password.utf8))) == d.suffix(32)
  }

  public static func addPending(_ p: PendingPasskey) throws {
    let ct = try OpwKeys.seal(try JSONEncoder().encode(p), to: "unlock.pub")
    try ct.write(to: dir("pending").appendingPathComponent(p.secret.credentialId + ".bin"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
  }

  /// App: everything the extension queued, decrypted with the app-only key, each with "_id". Files stay until
  /// ackInbound, so a save the app hasn't finished is never lost.
  public static func takeInbound() -> [[String: Any]] {
    guard let d = try? dir("inbound"), let files = try? FileManager.default.contentsOfDirectory(atPath: d.path) else { return [] }
    var out: [[String: Any]] = []
    for f in files.sorted() {
      let url = d.appendingPathComponent(f)
      guard let ct = try? Data(contentsOf: url),
            let pt = try? OpwKeys.open(ct, tag: OpwKeys.inboundTag, group: OpwConfig.appKeychainGroup, context: nil),
            var obj = try? JSONSerialization.jsonObject(with: pt) as? [String: Any] else {
        try? FileManager.default.removeItem(at: url)
        continue
      }
      obj["_id"] = f
      out.append(obj)
    }
    return out
  }

  /// Deletes handled inbound files. A saved password's fill copy (pending-pw/<token>.bin) goes with its file; the
  /// tokens of those are returned (their QuickType identities are "pending|pw|<token>"). An id whose file is already
  /// gone (replaced by a later event of the same form) leaves the newer copy alone.
  @discardableResult
  public static func ackInbound(_ ids: [String]) -> [String] {
    guard let d = try? dir("inbound") else { return [] }
    var tokens: [String] = []
    for id in ids where !id.contains("/") && !id.isEmpty {
      let url = d.appendingPathComponent(id)
      guard FileManager.default.fileExists(atPath: url.path) else { continue }
      try? FileManager.default.removeItem(at: url)
      guard let dash = id.firstIndex(of: "-") else { continue }
      let token = String(id[id.index(after: dash)...]).replacingOccurrences(of: ".bin", with: "")
      guard let pdir = try? dir("pending-pw") else { continue }
      try? FileManager.default.removeItem(at: pdir.appendingPathComponent(token + ".gen"))
      let p = pdir.appendingPathComponent(token + ".bin")
      if FileManager.default.fileExists(atPath: p.path) {
        try? FileManager.default.removeItem(at: p)
        tokens.append(token)
      }
    }
    return tokens
  }

  /// App: pending passkeys are in the vault (and the index) once the app saved them.
  public static func clearPending() {
    if let base = OpwConfig.containerURL { try? FileManager.default.removeItem(at: base.appendingPathComponent("pending")) }
  }
}

// MARK: - encoding helpers

public extension Data {
  init?(base64url s: String) {
    var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while b.count % 4 != 0 { b += "=" }
    self.init(base64Encoded: b)
  }
  var base64url: String {
    base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
  }
}

// MARK: - WebAuthn (ES256, ML-DSA), same layout as packages/core/src/passkey.ts

public enum OpwWebAuthn {
  /// AAGUID d62b2362-3db1-4b38-808e-359440af1f5e (core PASSKEY_AAGUID)
  static let aaguid = Data([0xd6, 0x2b, 0x23, 0x62, 0x3d, 0xb1, 0x4b, 0x38, 0x80, 0x8e, 0x35, 0x94, 0x40, 0xaf, 0x1f, 0x5e])
  static let UP: UInt8 = 0x01, UV: UInt8 = 0x04, BE: UInt8 = 0x08, BS: UInt8 = 0x10, AT: UInt8 = 0x40

  static func authenticatorData(rpId: String, flags: UInt8, signCount: UInt32, attested: Data? = nil) -> Data {
    var d = Data(SHA256.hash(data: Data(rpId.utf8)))
    d.append(flags)
    d.append(contentsOf: withUnsafeBytes(of: signCount.bigEndian, Array.init))
    if let attested { d.append(attested) }
    return d
  }

  // minimal canonical CBOR for the structures WebAuthn needs
  static func head(_ major: UInt8, _ n: Int) -> Data {
    let m = major << 5
    if n < 24 { return Data([m | UInt8(n)]) }
    if n < 0x100 { return Data([m | 24, UInt8(n)]) }
    if n < 0x10000 { return Data([m | 25, UInt8(n >> 8), UInt8(n & 0xff)]) }
    return Data([m | 26, UInt8((n >> 24) & 0xff), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)])
  }
  static func int(_ v: Int) -> Data { v >= 0 ? head(0, v) : head(1, -1 - v) }
  static func bytes(_ b: Data) -> Data { head(2, b.count) + b }
  static func text(_ s: String) -> Data { head(3, s.utf8.count) + Data(s.utf8) }

  static func coseKey(x: Data, y: Data) -> Data {
    // {1: 2, 3: -7, -1: 1, -2: x, -3: y} in canonical order
    var d = head(5, 5)
    for part: Data in [int(1), int(2), int(3), int(-7), int(-1), int(1), int(-2), bytes(x), int(-3), bytes(y)] { d.append(part) }
    return d
  }

  /// {1: 7, 3: alg, -1: pub} (kty AKP)
  static func coseKey(mlDsa alg: Int, pub: Data) -> Data {
    var d = head(5, 3)
    for part: Data in [int(1), int(7), int(3), int(alg), int(-1), bytes(pub)] { d.append(part) }
    return d
  }

  public static let ES256 = -7

  /// The ML-DSA sets CryptoKit has, by COSE id. ML-DSA-44 isn't one of them: such a passkey stays usable in the
  /// browser extension, but this device neither creates nor offers it.
  static func mlDsaName(cose: Int) -> String? {
    guard #available(iOS 26.0, macOS 26.0, *) else { return nil }
    return [-49: "ML-DSA-65", -50: "ML-DSA-87"][cose]
  }

  /// Whether this device can sign with a stored passkey (nil: ES256).
  public static func canUse(alg: String?) -> Bool {
    guard let alg else { return true }
    return [-49, -50].contains { mlDsaName(cose: $0) == alg }
  }

  /// The site's first algorithm this device can make a passkey with; nil for none. No list means ES256.
  public static func pickAlgorithm(_ wanted: [Int]) -> Int? {
    wanted.isEmpty ? ES256 : wanted.first { $0 == ES256 || mlDsaName(cose: $0) != nil }
  }

  @available(iOS 26.0, macOS 26.0, *)
  static func mlDsaPublicKey(_ alg: String, seed: Data) throws -> Data {
    alg == "ML-DSA-87"
      ? try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
      : try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
  }

  @available(iOS 26.0, macOS 26.0, *)
  static func mlDsaSign(_ alg: String, seed: Data, _ message: Data) throws -> Data {
    switch alg {
    case "ML-DSA-65": return try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).signature(for: message)
    case "ML-DSA-87": return try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).signature(for: message)
    default: throw OpwError.crypto(L("This device can't use this kind of passkey."))
    }
  }

  static func randomBytes(_ n: Int) -> Data {
    var d = Data(count: n)
    _ = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
    return d
  }

  // MARK: PRF extension (WebAuthn L3 §10.1.4), the same as passkeyPrf in packages/core/src/passkey.ts

  public struct PrfInputs { public let first: Data; public let second: Data?; public init(first: Data, second: Data? = nil) { self.first = first; self.second = second } }
  public struct PrfOutputs { public let first: Data; public let second: Data? }

  /// HMAC-SHA-256(secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input)); nil for a passkey made without PRF.
  public static func prf(_ p: PasskeySecret, _ inputs: PrfInputs, userVerified: Bool = true) -> PrfOutputs? {
    guard let h = p.hmac, let secret = Data(base64url: userVerified ? h.uv : h.noUv), secret.count == 32 else { return nil }
    let key = SymmetricKey(data: secret)
    func one(_ input: Data) -> Data {
      let salt = Data(SHA256.hash(data: Data("WebAuthn PRF".utf8) + Data([0]) + input))
      return Data(HMAC<SHA256>.authenticationCode(for: salt, using: key))
    }
    return PrfOutputs(first: one(inputs.first), second: inputs.second.map(one))
  }

  public struct Created {
    public let credentialId: Data
    public let attestationObject: Data
    public let secret: PasskeySecret
    public let privateKeyJwk: [String: String]
    public let publicKeyCose: Data
  }

  /// authenticatorMakeCredential with "none" attestation; backup-eligible + backed-up like other synced providers.
  /// `alg`: from pickAlgorithm. `prf`: the site asked for the PRF extension, so the passkey gets its secrets.
  public static func create(rpId: String, userName: String, userHandle: Data, alg: Int = ES256, prf: Bool = false) throws -> Created {
    let credId = randomBytes(16)
    var secret = PasskeySecret(credentialId: credId.base64url, rpId: rpId, userHandle: userHandle.base64url, userName: userName, signCount: 0)
    if prf { secret.hmac = PasskeyHmac(uv: randomBytes(32).base64url, noUv: randomBytes(32).base64url) }
    let cose: Data
    // what the vault stores (packages/core PasskeyData.privateKeyJwk)
    let jwk: [String: String]
    if alg != ES256, let name = mlDsaName(cose: alg), #available(iOS 26.0, macOS 26.0, *) {
      let seed = randomBytes(32)
      let pub = try mlDsaPublicKey(name, seed: seed)
      cose = coseKey(mlDsa: alg, pub: pub)
      secret.alg = name
      secret.seed = seed.base64url
      jwk = ["kty": "AKP", "alg": name, "pub": pub.base64url, "priv": seed.base64url]
    } else {
      guard alg == ES256 else { throw OpwError.crypto(L("This device can't use this kind of passkey.")) }
      let key = P256.Signing.PrivateKey()
      let raw = key.publicKey.rawRepresentation // x ‖ y
      let x = Data(raw.prefix(32)), y = Data(raw.suffix(32))
      cose = coseKey(x: x, y: y)
      let d = key.rawRepresentation.base64url
      secret.d = d
      secret.x = x.base64url
      secret.y = y.base64url
      jwk = ["kty": "EC", "crv": "P-256", "x": x.base64url, "y": y.base64url, "d": d]
    }
    var attested = aaguid
    attested.append(contentsOf: [UInt8(credId.count >> 8), UInt8(credId.count & 0xff)])
    attested.append(credId)
    attested.append(cose)
    let authData = authenticatorData(rpId: rpId, flags: UP | UV | BE | BS | AT, signCount: 0, attested: attested)
    // {"fmt": "none", "attStmt": {}, "authData": …}
    var att = head(5, 3)
    for part: Data in [text("fmt"), text("none"), text("attStmt"), head(5, 0), text("authData"), bytes(authData)] { att.append(part) }
    return Created(credentialId: credId, attestationObject: att, secret: secret, privateKeyJwk: jwk, publicKeyCose: cose)
  }

  public struct Assertion { public let authenticatorData: Data; public let signature: Data }

  public static func assert(_ p: PasskeySecret, clientDataHash: Data) throws -> Assertion {
    let authData = authenticatorData(rpId: p.rpId, flags: UP | UV | BE | BS, signCount: UInt32(max(0, p.signCount)))
    if let alg = p.alg {
      guard canUse(alg: alg), #available(iOS 26.0, macOS 26.0, *) else { throw OpwError.crypto(L("This device can't use this kind of passkey.")) }
      guard let seed = Data(base64url: p.seed ?? ""), seed.count == 32 else { throw OpwError.crypto("bad passkey key") }
      return Assertion(authenticatorData: authData, signature: try mlDsaSign(alg, seed: seed, authData + clientDataHash))
    }
    guard let d = Data(base64url: p.d ?? "") else { throw OpwError.crypto("bad passkey key") }
    let sig = try P256.Signing.PrivateKey(rawRepresentation: d).signature(for: authData + clientDataHash)
    return Assertion(authenticatorData: authData, signature: sig.derRepresentation)
  }
}

// MARK: - matching (same rules as apps/extension/src/shared/match.ts)

public enum OpwMatch {
  static func host(_ s: String) -> String? {
    let withScheme = s.contains("://") ? s : "https://\(s)"
    return URLComponents(string: withScheme)?.host?.lowercased()
  }
  static func stripWww(_ h: String) -> String { h.hasPrefix("www.") ? String(h.dropFirst(4)) : h }

  /// 2 = same host, 1 = subdomain, 0 = no match. `service` is a domain or URL from the system.
  public static func quality(_ e: IndexEntry, service: String) -> Int {
    guard let page = host(service) else { return 0 }
    let pageScheme = service.hasPrefix("http://") ? "http" : "https"
    var best = 0
    for u in e.urls {
      guard let siteURL = URLComponents(string: u.url), let site = siteURL.host?.lowercased() else { continue }
      if siteURL.scheme == "https" && pageScheme == "http" && page != "localhost" && page != "127.0.0.1" { continue }
      if u.match == "exact" {
        if site == page { best = 2 }
        continue
      }
      let s = stripWww(site), p = stripWww(page)
      // subdomains match, but never across a public suffix (a login for github.io never fills alice.github.io)
      if p == s { best = 2 } else if OpwPsl.isOwnSubdomain(p, of: s) { best = max(best, 1) }
    }
    return best
  }

  /// 2 when the login was saved for this iOS App ID ("iosapp://<app id>" website), else 0
  public static func quality(_ e: IndexEntry, app: String) -> Int {
    (e.iosApps ?? []).contains(app) ? 2 : 0
  }
}

// MARK: - Public Suffix List (full list incl. private domains; same algorithm as src/lib/psl.ts and OpwPsl.kt)

public enum OpwPsl {
  /// rules from public_suffix_list.txt (scripts/gen-psl.mjs), bundled with the extension
  public static var rules: Set<String> = {
    let bundles = [Bundle.main, Bundle(for: PslBundleToken.self)]
    for b in bundles {
      if let url = b.url(forResource: "public_suffix_list", withExtension: "txt"), let text = try? String(contentsOf: url, encoding: .utf8) {
        return Set(text.split(separator: "\n").map(String.init).filter { !$0.isEmpty && !$0.hasPrefix("//") })
      }
    }
    return []
  }()

  /// false if the list is missing from the bundle: then only same-host matches are allowed (fail closed)
  public static var loaded: Bool { !rules.isEmpty }

  static func isIp(_ h: String) -> Bool { h.contains(":") || h.range(of: #"^\d{1,3}(\.\d{1,3}){3}$"#, options: .regularExpression) != nil }
  static func clean(_ h: String) -> String { var x = h.lowercased().trimmingCharacters(in: .whitespaces); if x.hasSuffix(".") { x.removeLast() }; return x }

  static func suffixLabels(_ labels: [String]) -> Int {
    let n = labels.count
    for i in 0..<n where rules.contains("!" + labels[i...].joined(separator: ".")) { return n - i - 1 }
    var best = 1
    for i in 0..<n {
      let rest = labels[i...].joined(separator: ".")
      let wild = i + 1 < n ? "*." + labels[(i + 1)...].joined(separator: ".") : nil
      if rules.contains(rest) || (wild.map { rules.contains($0) } ?? false) { best = max(best, n - i) }
    }
    return best
  }

  public static func isPublicSuffix(_ host: String) -> Bool {
    let h = clean(host)
    if h.isEmpty || isIp(h) || h == "localhost" || h.hasSuffix(".localhost") { return false }
    let labels = h.split(separator: ".").map(String.init)
    return suffixLabels(labels) >= labels.count
  }

  /// a public suffix, or a host shared by unrelated customers such as auth0.com ("+" lines in the list)
  public static func isSharedHost(_ host: String) -> Bool {
    let h = clean(host)
    let parent = h.firstIndex(of: ".").map { String(h[h.index(after: $0)...]) } ?? h
    return isPublicSuffix(h) || rules.contains("+" + h) || rules.contains("+*." + parent)
  }

  /// Is `host` under `parent` with nothing shared by unrelated sites in between? No, when the list is missing.
  public static func isOwnSubdomain(_ host: String, of parent: String) -> Bool {
    guard loaded, !parent.isEmpty, host.hasSuffix("." + parent) else { return false }
    var d = Substring(host)
    while d != parent, let dot = d.firstIndex(of: ".") {
      d = d[d.index(after: dot)...]
      if isSharedHost(String(d)) { return false }
    }
    return true
  }

  public static func registrableDomain(_ host: String) -> String? {
    let h = clean(host)
    if h.isEmpty { return nil }
    if isIp(h) || h == "localhost" { return h }
    if h.hasSuffix(".localhost") { return "localhost" }
    let labels = h.split(separator: ".").map(String.init)
    var n = suffixLabels(labels)
    for i in 0..<max(0, labels.count - n) where isSharedHost(labels[i...].joined(separator: ".")) { n = labels.count - i; break }
    if labels.count <= n { return nil }
    return labels[(labels.count - n - 1)...].joined(separator: ".")
  }
}

final class PslBundleToken {}

// MARK: - recently filled passwords (so a save request for one of them doesn't ask again)

/// What the extension filled in the last 15 minutes, as salted SHA-256s of site, user name and password, in the
/// shared Keychain group (readable without user presence; older entries are ignored and dropped on the next write).
/// iOS may send a save request when a form that OpenPassword filled is submitted; the extension then knows the
/// password is already saved without opening the encrypted index.
public enum OpwRecentFills {
  static let service = "com.openpassword.autofill.recent-fills"
  static let ttl: Double = 15 * 60
  struct Entry: Codable { let s: String; let h: String; let t: Double }

  /// "login.example.co.uk", "https://example.co.uk/x" → "example.co.uk"; "app:<App ID>" stays as it is
  public static func site(_ service: String) -> String {
    guard !service.hasPrefix("app:"), let host = OpwMatch.host(service) else { return service }
    return OpwPsl.registrableDomain(host) ?? host
  }

  static func digest(salt: Data, service: String, user: String, password: String) -> String {
    var d = salt
    d.append(Data("\(site(service))\u{0}\(user)\u{0}\(password)".utf8))
    return Data(SHA256.hash(data: d)).base64EncodedString()
  }

  static func query() -> [String: Any] {
    var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: "v1"]
    if let g = OpwConfig.sharedKeychainGroup { q[kSecAttrAccessGroup as String] = g }
    return q
  }

  static func load() -> [Entry] {
    var q = query()
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var out: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data,
          let list = try? JSONDecoder().decode([Entry].self, from: data) else { return [] }
    let now = Date().timeIntervalSince1970
    return list.filter { now - $0.t < ttl }
  }

  static func store(_ list: [Entry]) {
    SecItemDelete(query() as CFDictionary)
    guard !list.isEmpty, let data = try? JSONEncoder().encode(list) else { return }
    var q = query()
    q[kSecValueData as String] = data
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    SecItemAdd(q as CFDictionary, nil)
  }

  public static func note(service: String, user: String, password: String) {
    guard !password.isEmpty else { return }
    var salt = Data(count: 16)
    _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
    let e = Entry(s: salt.base64EncodedString(), h: digest(salt: salt, service: service, user: user, password: password), t: Date().timeIntervalSince1970)
    store(Array((load() + [e]).suffix(20)))
  }

  public static func contains(service: String, user: String, password: String) -> Bool {
    load().contains { e in Data(base64Encoded: e.s).map { digest(salt: $0, service: service, user: user, password: password) == e.h } ?? false }
  }
}

// MARK: - password rules ("passwordrules" / UITextInputPasswordRules language)

/// The password rules a website or app states (`passwordrules="required: upper; required: digit; maxlength: 16"`), or
/// that Apple's password-manager-resources quirks list has for it. Semantics as Apple documents them in "Customizing
/// Password AutoFill rules": classes in one property are a union; every `required` property needs one of its
/// characters; with no `allowed`, the required characters are allowed; with neither, all ASCII printable characters.
public struct OpwPasswordRules: Equatable {
  public var required: [Set<Character>] = []
  public var allowed: Set<Character> = []
  public var maxConsecutive: Int?
  public var minLength: Int?
  public var maxLength: Int?

  public init() {}

  static let upper = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
  static let lower = Set("abcdefghijklmnopqrstuvwxyz")
  static let digit = Set("0123456789")
  static let special = Set("-~!@#$%^&*_+=`|(){}[:;\"'<>,.? ]")
  static let asciiPrintable = Set((0x20...0x7e).compactMap { UnicodeScalar($0).map(Character.init) })

  /// every character a password may contain
  public var allowedSet: Set<Character> {
    if allowed.isEmpty && required.isEmpty { return Self.asciiPrintable }
    return required.reduce(allowed) { $0.union($1) }
  }

  /// nil when there's no rule this parser understands (then the defaults apply)
  public static func parse(_ text: String?) -> OpwPasswordRules? {
    guard let text else { return nil }
    var r = OpwPasswordRules()
    var understood = false
    for rule in split(text, on: ";") {
      guard let colon = rule.firstIndex(of: ":") else { continue }
      let name = rule[..<colon].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      let value = rule[rule.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
      switch name {
      case "required":
        let s = classes(value)
        if !s.isEmpty && !r.required.contains(s) { r.required.append(s); understood = true }
      case "allowed":
        let s = classes(value)
        if !s.isEmpty { r.allowed.formUnion(s); understood = true }
      case "max-consecutive":
        if let n = Int(value), n > 0 { r.maxConsecutive = min(r.maxConsecutive ?? n, n); understood = true }
      case "minlength":
        if let n = Int(value), n >= 0 { r.minLength = max(r.minLength ?? n, n); understood = true }
      case "maxlength":
        if let n = Int(value), n > 0 { r.maxLength = min(r.maxLength ?? n, n); understood = true }
      default:
        continue
      }
    }
    return understood ? r : nil
  }

  /// Splits on `sep` outside custom classes ("[…]"; a "]" right after the "[" belongs to the class).
  static func split(_ s: String, on sep: Character) -> [String] {
    var out: [String] = [], cur = "", inClass = false, atClassStart = false
    for ch in s {
      if inClass {
        cur.append(ch)
        if ch == "]" && !atClassStart { inClass = false }
        atClassStart = false
      } else if ch == "[" {
        inClass = true
        atClassStart = true
        cur.append(ch)
      } else if ch == sep {
        out.append(cur)
        cur = ""
      } else {
        cur.append(ch)
      }
    }
    if !cur.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { out.append(cur) }
    return out
  }

  /// "upper, digit, [-_.]" → the union of those characters (unknown names are ignored)
  static func classes(_ value: String) -> Set<Character> {
    var out = Set<Character>()
    for part in split(value, on: ",") {
      let p = part.trimmingCharacters(in: .whitespacesAndNewlines)
      if p.count >= 2 && p.hasPrefix("[") && p.hasSuffix("]") {
        out.formUnion(p.dropFirst().dropLast().filter { asciiPrintable.contains($0) })
        continue
      }
      switch p.lowercased() {
      case "upper": out.formUnion(upper)
      case "lower": out.formUnion(lower)
      case "digit", "digits": out.formUnion(digit)
      case "special": out.formUnion(special)
      case "ascii-printable", "unicode": out.formUnion(asciiPrintable)
      default: continue
      }
    }
    return out
  }

  public func accepts(_ password: String) -> Bool {
    let chars = Array(password)
    if let m = minLength, chars.count < m { return false }
    if let m = maxLength, chars.count > m { return false }
    let ok = allowedSet
    guard chars.allSatisfy({ ok.contains($0) }) else { return false }
    for r in required where !chars.contains(where: { r.contains($0) }) { return false }
    if let m = maxConsecutive, OpwGenerator.longestRun(chars) > m { return false }
    return true
  }
}

// MARK: - password generator (iOS 26.2 generate-password requests; same character sets as packages/core generator.ts)

public enum OpwGenerator {
  static let lower = Array("abcdefghijkmnopqrstuvwxyz"), upper = Array("ABCDEFGHJKLMNPQRSTUVWXYZ"), digits = Array("0123456789"), symbols = Array("!@#$%^&*.-_=+?")

  /// strong: letters, digits and symbols; alphanumeric: letters and digits; passphrase: words (bundled list)
  public enum Kind: String, CaseIterable { case strong, alphanumeric, passphrase }

  /// SystemRandomNumberGenerator is the kernel CSPRNG on Apple platforms
  static func pick<T>(_ a: [T]) -> T { a[Int.random(in: 0..<a.count)] }

  static func longestRun(_ chars: [Character]) -> Int {
    var best = 0, run = 0
    var prev: Character?
    for ch in chars {
      run = ch == prev ? run + 1 : 1
      best = max(best, run)
      prev = ch
    }
    return best
  }

  public static func strong(length: Int = 20) -> String {
    generate(.strong, rules: nil, length: length) ?? ""
  }

  /// lengths a person may pick for strong / alphanumeric passwords: at least 12 (or the site's minimum) unless the
  /// site's maximum is lower, at most the site's maximum (64 without one)
  public static func lengthRange(_ rules: OpwPasswordRules?) -> ClosedRange<Int> {
    let hi = max(1, rules?.maxLength ?? 64)
    let lo = min(hi, max(rules?.minLength ?? 0, 12))
    return lo...hi
  }

  public static func defaultLength(_ rules: OpwPasswordRules?) -> Int {
    let r = lengthRange(rules)
    return min(max(20, r.lowerBound), r.upperBound)
  }

  /// A password of this kind that the rules accept, or nil if the kind can't meet them (e.g. alphanumeric where a
  /// symbol is required, a passphrase where the maximum length is too short).
  public static func generate(_ kind: Kind, rules: OpwPasswordRules?, length: Int? = nil, words: Int = 4) -> String? {
    if kind == .passphrase { return passphrase(rules: rules, words: words) }
    let allowed = rules?.allowedSet ?? OpwPasswordRules.asciiPrintable
    let alnum: (Character) -> Bool = { $0.isASCII && ($0.isLetter || $0.isNumber) }
    var pool = allowed.intersection(lower + upper + digits + (kind == .strong ? symbols : [])).sorted()
    if pool.count < 2 {
      // unusual rules (say digits and "*" only): whatever they allow, except a space
      pool = allowed.subtracting([" "]).filter { kind == .strong || alnum($0) }.sorted()
    }
    guard pool.count >= 2 else { return nil }
    var required: [[Character]] = []
    if let rules, !rules.required.isEmpty {
      for r in rules.required {
        var c = r.intersection(pool)
        if c.isEmpty { c = r.intersection(allowed).subtracting([" "]) }
        if c.isEmpty { c = r.intersection(allowed) }
        if kind == .alphanumeric { c = c.filter(alnum) }
        guard !c.isEmpty else { return nil }
        required.append(c.sorted())
      }
    } else {
      // no stated requirements: one of every kind of character the pool has, like the app's generator
      for cls in [lower, upper, digits] + (kind == .strong ? [symbols] : []) {
        let c = Set(cls).intersection(pool)
        if !c.isEmpty { required.append(c.sorted()) }
      }
    }
    let range = lengthRange(rules)
    let n = max(min(max(length ?? defaultLength(rules), range.lowerBound), range.upperBound), min(required.count, range.upperBound))
    for _ in 0..<500 {
      var chars = Array(required.map { pick($0) }.prefix(n))
      while chars.count < n { chars.append(pick(pool)) }
      chars.shuffle()
      // start with a letter where possible: friendlier to type and to forms
      if let i = chars.firstIndex(where: { $0.isLetter }), i > 0 { chars.swapAt(0, i) }
      let pw = String(chars)
      if rules?.accepts(pw) ?? true { return pw }
    }
    return nil
  }

  /// Four words from the bundled list (packages/core wordlist.ts), one capitalised, a digit, "-" between them —
  /// adjusted to the rules where it can be (another separator, fewer / more words).
  public static func passphrase(rules: OpwPasswordRules?, words count: Int = 4) -> String? {
    let list = OpwWords.list
    guard list.count >= 1024 else { return nil }
    let allowed = rules?.allowedSet ?? OpwPasswordRules.asciiPrintable
    guard OpwPasswordRules.lower.isSubset(of: allowed) else { return nil }
    let symbolOnly = (rules?.required ?? []).filter { r in !r.contains { $0.isLetter || $0.isNumber } }
    let seps = Array("-._~+=!*#").filter { s in allowed.contains(s) && symbolOnly.allSatisfy { $0.contains(s) } }
    guard let sep = seps.first else { return nil }
    let caps = OpwPasswordRules.upper.isSubset(of: allowed)
    let digit = OpwPasswordRules.digit.isSubset(of: allowed)
    var n = max(3, min(count, 10))
    for _ in 0..<100 {
      var ws = (0..<n).map { _ in pick(list) }
      if caps {
        let i = Int.random(in: 0..<n)
        ws[i] = ws[i].prefix(1).uppercased() + ws[i].dropFirst()
      }
      if digit {
        let i = Int.random(in: 0..<n)
        ws[i] += String(pick(digits))
      }
      let pw = ws.joined(separator: String(sep))
      if let max = rules?.maxLength, pw.count > max {
        if n > 3 { n -= 1; continue }
        return nil
      }
      if let min = rules?.minLength, pw.count < min, n < 10 { n += 1; continue }
      if rules?.accepts(pw) ?? true { return pw }
    }
    return nil
  }
}

/// The word list for passphrases (targets/autofill/wordlist.txt, written by scripts/gen-wordlist.mjs from
/// packages/core wordlist.ts). Empty when it isn't bundled: no passphrases then.
public enum OpwWords {
  public static var list: [String] = {
    for b in [Bundle.main, Bundle(for: PslBundleToken.self)] {
      if let url = b.url(forResource: "wordlist", withExtension: "txt"), let text = try? String(contentsOf: url, encoding: .utf8) {
        return text.split(separator: "\n").map(String.init).filter { !$0.isEmpty && !$0.hasPrefix("//") }
      }
    }
    return []
  }()
}
