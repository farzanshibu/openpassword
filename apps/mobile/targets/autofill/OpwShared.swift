// Shared by the OpenPassword app (modules/opw-autofill, via a symlink) and the AutoFill credential provider
// extension (targets/autofill). Keep it dependency-free (Foundation, Security, CryptoKit, LocalAuthentication).
//
// Storage (see modules/opw-autofill/INDEX_FORMAT.md):
//   App Group container  <group>/opw-autofill/
//     unlock.pub                  public half of the "unlock" P-256 key (X9.63)
//     inbound.pub                 public half of the app's "inbound" P-256 key (X9.63)
//     index-<accountId>.bin       ECIES(unlock.pub, {"meta":…, "secrets":…})        written by the app
//     pending/<uuid>.bin          ECIES(unlock.pub, passkey created in the extension) so it can sign in right away
//     inbound/<uuid>.bin          ECIES(inbound.pub, passkey / save request)          read + deleted by the app
//   Keychain
//     com.openpassword.autofill.unlock   private key, shared access group, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
//                                       access control .userPresence (Face ID / Touch ID / passcode for every use)
//     com.openpassword.autofill.inbound  private key, the app's own access group (the extension can't read it),
//                                       kSecAttrAccessibleWhenUnlockedThisDeviceOnly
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
public struct IndexPasskeyRef: Codable { public let credentialId: String; public let rpId: String; public let userName: String; public let userHandle: String }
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
  public let d: String; public let x: String; public let y: String; public let signCount: Int
}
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
      OpwKeys.deleteAll()
      try? FileManager.default.removeItem(at: base.appendingPathComponent("unlock.pub"))
    }
  }

  public static var hasAny: Bool {
    guard let base = OpwConfig.containerURL, let files = try? FileManager.default.contentsOfDirectory(atPath: base.path) else { return false }
    return files.contains { $0.hasPrefix("index-") }
  }

  /// Extension: decrypts every account's index (needs an LAContext that passed user presence).
  public static func readAll(context: LAContext) throws -> (accounts: [AccountIndex], pending: [PendingPasskey]) {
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
    return (out, pending)
  }

  /// Extension: queue something for the app (encrypted to the app-only inbound key).
  public static func queueInbound(_ json: [String: Any]) throws {
    let data = try JSONSerialization.data(withJSONObject: json)
    let ct = try OpwKeys.seal(data, to: "inbound.pub")
    try ct.write(to: dir("inbound").appendingPathComponent("\(Int(Date().timeIntervalSince1970 * 1000))-\(UUID().uuidString).bin"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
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

  public static func ackInbound(_ ids: [String]) {
    guard let d = try? dir("inbound") else { return }
    for id in ids where !id.contains("/") { try? FileManager.default.removeItem(at: d.appendingPathComponent(id)) }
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

// MARK: - WebAuthn (ES256), same layout as packages/core/src/passkey.ts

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

  public struct Created {
    public let credentialId: Data
    public let attestationObject: Data
    public let secret: PasskeySecret
    public let publicKeyCose: Data
  }

  /// authenticatorMakeCredential with "none" attestation; backup-eligible + backed-up like other synced providers.
  public static func create(rpId: String, userName: String, userHandle: Data) -> Created {
    let key = P256.Signing.PrivateKey()
    let raw = key.publicKey.rawRepresentation // x ‖ y
    let x = raw.prefix(32), y = raw.suffix(32)
    var credId = Data(count: 16)
    _ = credId.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
    let cose = coseKey(x: Data(x), y: Data(y))
    var attested = aaguid
    attested.append(contentsOf: [UInt8(credId.count >> 8), UInt8(credId.count & 0xff)])
    attested.append(credId)
    attested.append(cose)
    let authData = authenticatorData(rpId: rpId, flags: UP | UV | BE | BS | AT, signCount: 0, attested: attested)
    // {"fmt": "none", "attStmt": {}, "authData": …}
    var att = head(5, 3)
    for part: Data in [text("fmt"), text("none"), text("attStmt"), head(5, 0), text("authData"), bytes(authData)] { att.append(part) }
    let secret = PasskeySecret(credentialId: credId.base64url, rpId: rpId, userHandle: userHandle.base64url, userName: userName,
                               d: key.rawRepresentation.base64url, x: Data(x).base64url, y: Data(y).base64url, signCount: 0)
    return Created(credentialId: credId, attestationObject: att, secret: secret, publicKeyCose: cose)
  }

  public struct Assertion { public let authenticatorData: Data; public let signature: Data }

  public static func assert(_ p: PasskeySecret, clientDataHash: Data) throws -> Assertion {
    guard let d = Data(base64url: p.d) else { throw OpwError.crypto("bad passkey key") }
    let key = try P256.Signing.PrivateKey(rawRepresentation: d)
    let authData = authenticatorData(rpId: p.rpId, flags: UP | UV | BE | BS, signCount: UInt32(max(0, p.signCount)))
    let sig = try key.signature(for: authData + clientDataHash)
    return Assertion(authenticatorData: authData, signature: sig.derRepresentation)
  }
}

// MARK: - TOTP (RFC 6238), same rules as packages/core/src/totp.ts

public enum OpwTotp {
  static func base32(_ s: String) -> Data? {
    let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    var bits = 0, value = 0
    var out = Data()
    for ch in s.uppercased() where !" =-".contains(ch) {
      guard let idx = alphabet.firstIndex(of: ch) else { return nil }
      value = (value << 5) | idx
      bits += 5
      if bits >= 8 {
        out.append(UInt8((value >> (bits - 8)) & 0xff))
        bits -= 8
      }
    }
    return out
  }

  public static func code(_ input: String, at date: Date = Date()) -> (code: String, remaining: Int)? {
    var secret = input.trimmingCharacters(in: .whitespaces)
    var digits = 6, period = 30, alg = "SHA1"
    if secret.lowercased().hasPrefix("otpauth://"), let comps = URLComponents(string: secret) {
      let items = comps.queryItems ?? []
      func q(_ n: String) -> String? { items.first { $0.name.lowercased() == n }?.value }
      secret = q("secret") ?? ""
      digits = Int(q("digits") ?? "") ?? 6
      period = Int(q("period") ?? "") ?? 30
      alg = (q("algorithm") ?? "SHA1").uppercased().replacingOccurrences(of: "-", with: "")
    }
    guard let key = base32(secret), key.count >= 5, period > 0 else { return nil }
    let t = Int(date.timeIntervalSince1970)
    var counter = UInt64(t / period).bigEndian
    let msg = Data(bytes: &counter, count: 8)
    let sk = SymmetricKey(data: key)
    let mac: Data
    switch alg {
    case "SHA256": mac = Data(HMAC<SHA256>.authenticationCode(for: msg, using: sk))
    case "SHA512": mac = Data(HMAC<SHA512>.authenticationCode(for: msg, using: sk))
    default: mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: sk))
    }
    let off = Int(mac[mac.count - 1] & 0x0f)
    let bin = (UInt32(mac[off] & 0x7f) << 24) | (UInt32(mac[off + 1]) << 16) | (UInt32(mac[off + 2]) << 8) | UInt32(mac[off + 3])
    var mod: UInt32 = 1
    for _ in 0..<digits { mod *= 10 }
    let code = String(bin % mod)
    return (String(repeating: "0", count: max(0, digits - code.count)) + code, period - (t % period))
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
      if p == s { best = 2 } else if p.hasSuffix("." + s) && OpwPsl.loaded && !OpwPsl.isPublicSuffix(s) { best = max(best, 1) }
    }
    return best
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

  public static func registrableDomain(_ host: String) -> String? {
    let h = clean(host)
    if h.isEmpty { return nil }
    if isIp(h) || h == "localhost" { return h }
    if h.hasSuffix(".localhost") { return "localhost" }
    let labels = h.split(separator: ".").map(String.init)
    let n = suffixLabels(labels)
    if labels.count <= n { return nil }
    return labels[(labels.count - n - 1)...].joined(separator: ".")
  }
}

final class PslBundleToken {}

// MARK: - password generator (for iOS 26.2 generate-password requests)

public enum OpwGenerator {
  public static func strong(length: Int = 20) -> String {
    let lower = Array("abcdefghijkmnopqrstuvwxyz"), upper = Array("ABCDEFGHJKLMNPQRSTUVWXYZ"), digits = Array("0123456789"), symbols = Array("!@#$%^&*.-_=+?")
    let all = lower + upper + digits + symbols
    func pick(_ a: [Character]) -> Character { a[Int(UInt32.random(in: 0..<UInt32(a.count)))] }
    var chars = [pick(lower), pick(upper), pick(digits), pick(symbols)]
    while chars.count < length { chars.append(pick(all)) }
    chars.shuffle()
    if let i = chars.firstIndex(where: { $0.isLetter }), i > 0 { chars.swapAt(0, i) }
    return String(chars)
  }
}
