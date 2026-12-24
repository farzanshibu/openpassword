// The data the OpenPassword app shares with this extension (apps/desktop/src/shared/autofill.ts), and the
// extension's own Touch ID unlock key. Nothing here is readable without the account password or Touch ID.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct AutofillHeader: Codable {
    struct Kdf: Codable {
        var salt: String
        var iterations: Int
    }

    var version: Int
    var server: String
    var userId: String
    var email: String
    var secretKey: String
    var kdf: Kdf
    var encSymKey: EncBlob
    var wrappedKey: EncBlob
}

struct AutofillFile: Codable {
    var version: Int
    var server: String
    var userId: String
    var email: String
    var secretKey: String
    var kdf: AutofillHeader.Kdf
    var encSymKey: EncBlob
    var wrappedKey: EncBlob
    var index: EncBlob
    var updatedAt: Double
}

struct AutofillIndex: Codable {
    struct Login: Codable {
        var id: String
        /** for usage reports (missing in files from older app versions) */
        var vaultId: String?
        var title: String
        var username: String
        var password: String
        var urls: [String]
        var otp: String
        /** the vault doesn't allow "View and copy passwords": fill it, never show it (this extension never shows values) */
        var fillOnly: Bool?
    }

    struct Passkey: Codable {
        var itemId: String
        var vaultId: String?
        var title: String
        var rpId: String
        var credentialId: String
        var userHandle: String
        var userName: String
        var userDisplayName: String
        var privateKeyJwk: PasskeyData.Jwk
        var signCount: Int
    }

    var v: Int
    var logins: [Login]
    var passkeys: [Passkey]
    /** ML-DSA passkeys, apart so that an extension from before them can still read the rest */
    var pqPasskeys: [Passkey]?
}

/** What the extension queues for the app (encrypted with the autofill key, aad OPW-AUTOFILL-PENDING). */
struct PendingFile: Codable {
    var version: Int
    var id: String
    var createdAt: Double
    var blob: EncBlob
}

/** "I filled this": reported by the app as item usage (ids and the kind of field only). */
struct PendingUsage: Codable {
    var type: String // "usage"
    var itemId: String
    var vaultId: String
    var action: String // "fill"
    var field: String?
    var at: Double
}

struct PendingPasskey: Codable {
    var type: String // "passkey"
    var passkey: PasskeyData
    var origin: String?
}

enum AAD {
    static let index = "OPW-AUTOFILL-INDEX"
    static let key = "OPW-AUTOFILL-KEY"
    static let pending = "OPW-AUTOFILL-PENDING"
    static let symKey = "OPW-SYM-KEY"
}

struct Unlocked {
    var file: AutofillFile
    var key: SymmetricKey
    var keyData: Data
    var index: AutofillIndex
}

final class AutofillStore {
    static let fileName = "autofill-v1.json"
    let directory: URL?

    /** The App Group container named by Info.plist (OpenPasswordAppGroup), or an explicit folder (tests). */
    init(directory: URL? = nil) {
        if let directory {
            self.directory = directory
        } else if let group = Bundle.main.object(forInfoDictionaryKey: "OpenPasswordAppGroup") as? String {
            self.directory = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        } else {
            self.directory = nil
        }
    }

    func loadFile() throws -> AutofillFile? {
        guard let dir = directory else { return nil }
        let url = dir.appendingPathComponent(Self.fileName)
        guard let data = try? Data(contentsOf: url) else { return nil }
        let f = try JSONDecoder().decode(AutofillFile.self, from: data)
        guard f.version == 1 else { throw OpwError.badData("version") }
        return f
    }

    /** Account password → unlock key → account symmetric key → autofill key → index. */
    func unlock(_ f: AutofillFile, password: String) throws -> Unlocked {
        let encKey = try OpwCrypto.deriveEncKey(password: password, secretKey: f.secretKey, email: f.email, saltB64: f.kdf.salt, iterations: f.kdf.iterations)
        let sym: Data
        do {
            sym = try OpwCrypto.open(f.encSymKey, key: encKey, aad: AAD.symKey)
        } catch {
            throw OpwError.wrongPassword
        }
        let k = try OpwCrypto.open(f.wrappedKey, key: SymmetricKey(data: sym), aad: AAD.key)
        return try unlock(f, autofillKey: k)
    }

    func unlock(_ f: AutofillFile, autofillKey k: Data) throws -> Unlocked {
        let key = SymmetricKey(data: k)
        var index = try JSONDecoder().decode(AutofillIndex.self, from: OpwCrypto.open(f.index, key: key, aad: AAD.index))
        index.passkeys += (index.pqPasskeys ?? []).filter { Passkeys.canSign($0.privateKeyJwk) }
        // passkeys created here that the app hasn't saved yet are usable right away
        let known = Set(index.passkeys.map(\.credentialId))
        for p in pendingPasskeys(key: key) where !known.contains(p.credentialId) {
            index.passkeys.append(.init(itemId: "", vaultId: nil, title: p.rpName, rpId: p.rpId, credentialId: p.credentialId, userHandle: p.userHandle, userName: p.userName, userDisplayName: p.userDisplayName, privateKeyJwk: p.privateKeyJwk, signCount: p.signCount))
        }
        return Unlocked(file: f, key: key, keyData: k, index: index)
    }

    private var pendingDir: URL? { directory?.appendingPathComponent("pending", isDirectory: true) }

    func pendingPasskeys(key: SymmetricKey) -> [PasskeyData] {
        guard let dir = pendingDir, let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return [] }
        return names.filter { $0.hasSuffix(".json") }.compactMap { name in
            guard let data = try? Data(contentsOf: dir.appendingPathComponent(name)),
                  let f = try? JSONDecoder().decode(PendingFile.self, from: data),
                  let plain = try? OpwCrypto.open(f.blob, key: key, aad: AAD.pending),
                  let p = try? JSONDecoder().decode(PendingPasskey.self, from: plain), p.type == "passkey" else { return nil }
            // (usage entries decode as PendingPasskey only if they had a passkey: they don't)
            return p.passkey
        }
    }

    /** Queues a new passkey for the app to encrypt with the vault key and upload. */
    func queue(passkey: PasskeyData, origin: String?, key: SymmetricKey) throws {
        try queuePending(JSONEncoder().encode(PendingPasskey(type: "passkey", passkey: passkey, origin: origin)), key: key)
    }

    /** Queues a usage report ("filled"), when the item came from a vault the app told us about. */
    func queueUsage(itemId: String, vaultId: String?, field: String, key: SymmetricKey) {
        guard let vaultId, !itemId.isEmpty else { return }
        try? queuePending(JSONEncoder().encode(PendingUsage(type: "usage", itemId: itemId, vaultId: vaultId, action: "fill", field: field, at: Date().timeIntervalSince1970 * 1000)), key: key)
    }

    private func queuePending(_ plain: Data, key: SymmetricKey) throws {
        guard let dir = pendingDir else { throw OpwError.badData("no shared container") }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let id = UUID().uuidString.lowercased()
        let blob = try OpwCrypto.seal(plain, key: key, aad: AAD.pending)
        let data = try JSONEncoder().encode(PendingFile(version: 1, id: id, createdAt: Date().timeIntervalSince1970 * 1000, blob: blob))
        let tmp = dir.appendingPathComponent("\(id).tmp"), target = dir.appendingPathComponent("\(id).json")
        try data.write(to: tmp, options: .atomic)
        try FileManager.default.moveItem(at: tmp, to: target)
    }
}

/**
 * Touch ID for the extension: after a password unlock, the autofill key is kept in this extension's Keychain
 * item and only read after Touch ID. With a Keychain access group (signed builds) the item itself requires
 * biometry (kSecAccessControlBiometryCurrentSet); otherwise it's an item only this extension can read, released
 * after LocalAuthentication succeeds.
 */
enum UnlockKeychain {
    static let service = "org.openpassword.autofill.key"

    static var biometryAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    private static func account(_ f: AutofillFile) -> String { "\(f.server)|\(f.userId)" }

    static func save(_ key: Data, for f: AutofillFile) {
        delete(for: f)
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account(f), kSecValueData as String: key]
        if let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil) {
            var dp = q
            dp[kSecUseDataProtectionKeychain as String] = true
            dp[kSecAttrAccessControl as String] = ac
            if SecItemAdd(dp as CFDictionary, nil) == errSecSuccess { return }
        }
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }

    static func has(for f: AutofillFile) -> Bool {
        for dp in [true, false] {
            let ctx = LAContext()
            ctx.interactionNotAllowed = true
            var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account(f), kSecUseAuthenticationContext as String: ctx]
            if dp { q[kSecUseDataProtectionKeychain as String] = true }
            let s = SecItemCopyMatching(q as CFDictionary, nil)
            if s == errSecSuccess || s == errSecInteractionNotAllowed { return true }
        }
        return false
    }

    /** Asks for Touch ID, then returns the stored autofill key (nil: cancelled or nothing stored). */
    static func load(for f: AutofillFile, reason: String) async -> Data? {
        let ctx = LAContext()
        ctx.localizedReason = reason
        guard (try? await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)) == true else { return nil }
        for dp in [true, false] {
            var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account(f), kSecReturnData as String: true, kSecUseAuthenticationContext as String: ctx]
            if dp { q[kSecUseDataProtectionKeychain as String] = true }
            var out: CFTypeRef?
            if SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data { return d }
        }
        return nil
    }

    static func delete(for f: AutofillFile) {
        for dp in [true, false] {
            var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account(f)]
            if dp { q[kSecUseDataProtectionKeychain as String] = true }
            SecItemDelete(q as CFDictionary)
        }
    }
}

/** Which saved logins belong to the site or app asking (domains match exactly or as parent/subdomain). */
enum Matching {
    static func host(_ s: String) -> String {
        let withScheme = s.contains("://") ? s : "https://\(s)"
        var h = URL(string: withScheme)?.host?.lowercased() ?? s.lowercased()
        if h.hasPrefix("www.") { h.removeFirst(4) }
        return h
    }

    static func related(_ a: String, _ b: String) -> Bool {
        !a.isEmpty && !b.isEmpty && (a == b || a.hasSuffix("." + b) || b.hasSuffix("." + a))
    }

    static func logins(_ index: AutofillIndex, for identifiers: [String]) -> [AutofillIndex.Login] {
        let hosts = identifiers.map(host)
        return index.logins.filter { l in l.urls.contains { u in hosts.contains { related(host(u), $0) } } }
    }
}
