// The encryption of what the iPhone sends to the Apple Watch app. Compiled into both (modules/opw-system/ios links it)
// and into tests/native/watch-store.swift: keep it dependency-free.
import CryptoKit
import Foundation

/// HPKE (RFC 9180): DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305. A sealed box is encapsulated key (32) ‖ ciphertext.
public enum OpwWatchBox {
  public enum Failure: Error { case noKey, damaged, tooLarge }

  private static let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
  private static let info = Data("openpassword-watch-v1".utf8)

  public static func isKey(_ publicKey: Data) -> Bool { (try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey)) != nil }

  /// Encrypts to the watch's public key; only the private half in the watch's keychain opens it.
  public static func seal(_ plain: Data, to publicKey: Data) throws -> Data {
    let key = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey)
    var sender = try HPKE.Sender(recipientKey: key, ciphersuite: suite, info: info)
    let ct = try sender.seal(plain)
    return sender.encapsulatedKey + ct
  }

  public static func open(_ box: Data, with key: Curve25519.KeyAgreement.PrivateKey) throws -> Data {
    guard box.count > 48 else { throw Failure.damaged }
    var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: Data(box.prefix(32)))
    return try recipient.open(Data(box.dropFirst(32)))
  }
}
