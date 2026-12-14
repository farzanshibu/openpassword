// Mirrors packages/core/src/crypto.ts: the account key derivation (2SKD) and AES-256-GCM "EncBlob"s.
// Kept byte-compatible with the web client; native/macos/tests checks it against @openpassword/core.
import CommonCrypto
import CryptoKit
import Foundation

enum OpwError: Error, LocalizedError {
    case badData(String)
    case wrongPassword
    case locked

    var errorDescription: String? {
        switch self {
        case .badData(let what): return "OpenPassword AutoFill data is damaged (\(what))."
        case .wrongPassword: return "Incorrect password."
        case .locked: return "OpenPassword AutoFill is locked."
        }
    }
}

/** { iv: base64 12-byte nonce, ct: base64 ciphertext ‖ 16-byte tag } */
struct EncBlob: Codable, Equatable {
    var iv: String
    var ct: String
}

enum B64 {
    static func decode(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    static func encode(_ d: Data) -> String { d.base64EncodedString() }

    static func url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

enum OpwCrypto {
    static func hkdf(_ ikm: Data, salt: Data, info: String, count: Int = 32) -> Data {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: Data(info.utf8), outputByteCount: count)
        return key.withUnsafeBytes { Data($0) }
    }

    static func pbkdf2(_ password: String, salt: Data, iterations: Int) throws -> Data {
        let pw = Data(password.utf8)
        var out = Data(count: 32)
        let status = out.withUnsafeMutableBytes { outPtr in
            salt.withUnsafeBytes { saltPtr in
                pw.withUnsafeBytes { pwPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwPtr.baseAddress?.assumingMemoryBound(to: Int8.self), pw.count,
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                        outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self), 32)
                }
            }
        }
        guard status == kCCSuccess else { throw OpwError.badData("pbkdf2") }
        return out
    }

    /** JS: pw.normalize("NFKD").trim() */
    static func normalizePassword(_ pw: String) -> String {
        pw.decomposedStringWithCompatibilityMapping.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /** JS: sk.toUpperCase().replace(/[^0-9A-Z]/g, "") */
    static func normalizeSecretKey(_ sk: String) -> String {
        String(sk.uppercased().unicodeScalars.filter { ("0"..."9").contains($0) || ("A"..."Z").contains($0) }.map(Character.init))
    }

    /** The account unlock key that wraps the account's symmetric key (deriveKeys().encKey in @openpassword/core). */
    static func deriveEncKey(password: String, secretKey: String, email: String, saltB64: String, iterations: Int) throws -> SymmetricKey {
        let em = Data(email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().utf8)
        guard let saltRaw = B64.decode(saltB64) else { throw OpwError.badData("salt") }
        let salt = hkdf(saltRaw, salt: em, info: "OPW-PBKDF2-SALT")
        let pw = try pbkdf2(normalizePassword(password), salt: salt, iterations: iterations)
        let sk = hkdf(Data(normalizeSecretKey(secretKey).utf8), salt: em, info: "OPW-SECRET-KEY")
        let muk = Data(zip(pw, sk).map { $0 ^ $1 })
        return SymmetricKey(data: hkdf(muk, salt: Data(), info: "OPW-ENC"))
    }

    static func open(_ blob: EncBlob, key: SymmetricKey, aad: String) throws -> Data {
        guard let iv = B64.decode(blob.iv), let ct = B64.decode(blob.ct), iv.count == 12, ct.count >= 16 else { throw OpwError.badData("blob") }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ct.dropLast(16), tag: ct.suffix(16))
        return try AES.GCM.open(box, using: key, authenticating: Data(aad.utf8))
    }

    static func seal(_ data: Data, key: SymmetricKey, aad: String) throws -> EncBlob {
        let box = try AES.GCM.seal(data, using: key, nonce: AES.GCM.Nonce(), authenticating: Data(aad.utf8))
        return EncBlob(iv: B64.encode(Data(box.nonce)), ct: B64.encode(box.ciphertext + box.tag))
    }
}
