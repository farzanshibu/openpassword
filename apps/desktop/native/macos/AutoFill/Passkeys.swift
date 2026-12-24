// Mirrors packages/core/src/passkey.ts: ES256 (P-256) WebAuthn credentials with "none" attestation, stored in
// the vault as a `passkey` field (PasskeyData). Synced credentials set BE + BS and keep signCount at 0.
// Post-quantum (ML-DSA) passkeys made elsewhere can sign here where CryptoKit has the algorithm: ML-DSA-65 and -87 on
// macOS 26 and later. New passkeys are always ES256.
import CryptoKit
import Foundation

/**
 * The two secrets of a passkey with the WebAuthn PRF extension (CTAP hmac-secret), 32 random bytes each, base64url.
 * Sites derive encryption keys from what they give, so they're made with the passkey, never added later or changed.
 */
struct PasskeyHmac: Codable {
    /** for requests with user verification: every one here, since OpenPassword is unlocked first */
    var uv: String
    var noUv: String
}

/** The vault's PasskeyData (packages/core/src/types.ts). */
struct PasskeyData: Codable {
    struct Jwk: Codable {
        var kty: String
        /** kty "EC" (P-256) */
        var crv: String?
        var x: String?
        var y: String?
        var d: String?
        /** kty "AKP": ML-DSA with its 32-byte seed as `priv` (packages/core/src/mldsa.ts) */
        var alg: String?
        var pub: String?
        var priv: String?
    }

    var credentialId: String // base64url
    var rpId: String
    var rpName: String
    var userHandle: String // base64url
    var userName: String
    var userDisplayName: String
    var privateKeyJwk: Jwk
    var publicKeyCose: String // base64url
    var signCount: Int
    var createdAt: Int64
    /** only when the site asked for PRF as the passkey was made */
    var hmac: PasskeyHmac?
}

enum Passkeys {
    /** AAGUID of the OpenPassword authenticator (core PASSKEY_AAGUID). */
    static let aaguid = Data([0xd6, 0x2b, 0x23, 0x62, 0x3d, 0xb1, 0x4b, 0x38, 0x80, 0x8e, 0x35, 0x94, 0x40, 0xaf, 0x1f, 0x5e])
    static let UP: UInt8 = 0x01, UV: UInt8 = 0x04, BE: UInt8 = 0x08, BS: UInt8 = 0x10, AT: UInt8 = 0x40

    // ── minimal CBOR (the shapes WebAuthn needs) ──

    static func cborHead(_ major: UInt8, _ n: Int) -> Data {
        let m = major << 5
        switch n {
        case 0..<24: return Data([m | UInt8(n)])
        case 24..<256: return Data([m | 24, UInt8(n)])
        case 256..<65536: return Data([m | 25, UInt8(n >> 8), UInt8(n & 0xff)])
        default: return Data([m | 26, UInt8((n >> 24) & 0xff), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)])
        }
    }

    static func cborInt(_ v: Int) -> Data { v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v) }
    static func cborBytes(_ d: Data) -> Data { cborHead(2, d.count) + d }
    static func cborText(_ s: String) -> Data { cborHead(3, Data(s.utf8).count) + Data(s.utf8) }

    /** COSE_Key EC2 / ES256 / P-256, keys in canonical order 1, 3, -1, -2, -3. */
    static func coseKey(x: Data, y: Data) -> Data {
        var d = cborHead(5, 5)
        d.append(cborInt(1)); d.append(cborInt(2)) // kty: EC2
        d.append(cborInt(3)); d.append(cborInt(-7)) // alg: ES256
        d.append(cborInt(-1)); d.append(cborInt(1)) // crv: P-256
        d.append(cborInt(-2)); d.append(cborBytes(x))
        d.append(cborInt(-3)); d.append(cborBytes(y))
        return d
    }

    static func rpIdHash(_ rpId: String) -> Data { Data(SHA256.hash(data: Data(rpId.utf8))) }

    static func authenticatorData(rpId: String, flags: UInt8, signCount: Int, attested: Data? = nil) -> Data {
        var d = rpIdHash(rpId)
        d.append(flags)
        let c = UInt32(truncatingIfNeeded: signCount)
        d.append(contentsOf: [UInt8(c >> 24), UInt8((c >> 16) & 0xff), UInt8((c >> 8) & 0xff), UInt8(c & 0xff)])
        if let a = attested { d.append(a) }
        return d
    }

    struct Registration {
        var passkey: PasskeyData
        var credentialId: Data
        var attestationObject: Data
        var authenticatorData: Data
    }

    static func randomBytes(_ count: Int) -> Data {
        var d = Data(count: count)
        guard d.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }) == errSecSuccess else { fatalError("no random bytes") }
        return d
    }

    /**
     * WebAuthn PRF: HMAC-SHA-256(secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input)), as core's passkeyPrf(). The system
     * hands over the site's inputs as they are, so the hashing is done here (as Chromium's provider does it).
     */
    static func prf(_ hmac: PasskeyHmac, _ input: Data) -> SymmetricKey? {
        guard let secret = B64.decode(hmac.uv), secret.count == 32 else { return nil }
        let salt = Data(SHA256.hash(data: Data("WebAuthn PRF".utf8) + Data([0]) + input))
        return SymmetricKey(data: Data(HMAC<SHA256>.authenticationCode(for: salt, using: SymmetricKey(data: secret))))
    }

    /** authenticatorMakeCredential: a new key pair and a "none" attestation object (the system adds clientDataJSON). */
    static func register(rpId: String, rpName: String?, userHandle: Data, userName: String, userDisplayName: String, prf: Bool = false, now: Date = Date()) -> Registration {
        let key = P256.Signing.PrivateKey()
        let raw = key.publicKey.rawRepresentation // x ‖ y
        let x = raw.prefix(32), y = raw.suffix(32)
        let credId = randomBytes(16)
        let cose = coseKey(x: x, y: y)
        var attested = aaguid
        attested.append(contentsOf: [UInt8(credId.count >> 8), UInt8(credId.count & 0xff)])
        attested.append(credId)
        attested.append(cose)
        let authData = authenticatorData(rpId: rpId, flags: UP | UV | BE | BS | AT, signCount: 0, attested: attested)
        var attestation = cborHead(5, 3)
        attestation.append(cborText("fmt")); attestation.append(cborText("none"))
        attestation.append(cborText("attStmt")); attestation.append(cborHead(5, 0))
        attestation.append(cborText("authData")); attestation.append(cborBytes(authData))
        let passkey = PasskeyData(
            credentialId: B64.url(credId), rpId: rpId, rpName: rpName ?? rpId, userHandle: B64.url(userHandle), userName: userName, userDisplayName: userDisplayName,
            privateKeyJwk: .init(kty: "EC", crv: "P-256", x: B64.url(x), y: B64.url(y), d: B64.url(key.rawRepresentation)),
            publicKeyCose: B64.url(cose), signCount: 0, createdAt: Int64(now.timeIntervalSince1970 * 1000),
            hmac: prf ? PasskeyHmac(uv: B64.url(randomBytes(32)), noUv: B64.url(randomBytes(32))) : nil)
        return Registration(passkey: passkey, credentialId: credId, attestationObject: attestation, authenticatorData: authData)
    }

    struct Assertion {
        var authenticatorData: Data
        /** DER-encoded ECDSA signature, or the ML-DSA signature, over authenticatorData ‖ clientDataHash */
        var signature: Data
    }

    /** Whether this Mac can sign with the key: passkeys it can't use aren't offered. */
    static func canSign(_ jwk: PasskeyData.Jwk) -> Bool {
        if jwk.kty == "EC" { return jwk.d != nil }
        if #available(macOS 26.0, *) { return jwk.kty == "AKP" && (jwk.alg == "ML-DSA-65" || jwk.alg == "ML-DSA-87") && jwk.priv != nil }
        return false
    }

    /** authenticatorGetAssertion with a stored passkey; the system supplies clientDataHash. */
    static func assert(rpId: String, jwk: PasskeyData.Jwk, signCount: Int, clientDataHash: Data) throws -> Assertion {
        let authData = authenticatorData(rpId: rpId, flags: UP | UV | BE | BS, signCount: signCount)
        return Assertion(authenticatorData: authData, signature: try sign(jwk, authData + clientDataHash))
    }

    private static func sign(_ jwk: PasskeyData.Jwk, _ message: Data) throws -> Data {
        if jwk.kty == "AKP" {
            guard #available(macOS 26.0, *), let seed = jwk.priv.flatMap(B64.decode), let pub = jwk.pub.flatMap(B64.decode) else { throw OpwError.badData("passkey") }
            // giving the public key makes CryptoKit refuse a seed that doesn't belong to it
            switch jwk.alg {
            case "ML-DSA-65": return try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: MLDSA65.PublicKey(rawRepresentation: pub)).signature(for: message)
            case "ML-DSA-87": return try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: MLDSA87.PublicKey(rawRepresentation: pub)).signature(for: message)
            default: throw OpwError.badData("passkey")
            }
        }
        guard let d = jwk.d.flatMap(B64.decode) else { throw OpwError.badData("passkey") }
        return try P256.Signing.PrivateKey(rawRepresentation: d).signature(for: message).derRepresentation
    }
}
