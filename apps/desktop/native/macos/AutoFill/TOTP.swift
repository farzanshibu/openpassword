// Mirrors packages/core/src/totp.ts (RFC 6238): otpauth:// URIs or bare base32 secrets.
import CryptoKit
import Foundation

struct OtpParams {
    var secret: Data
    var algorithm: String // SHA1 | SHA256 | SHA512
    var digits: Int
    var period: Int
}

enum TOTP {
    static func base32(_ s: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var bits = 0, value = 0
        var out = Data()
        for ch in s.uppercased() where ch != "=" && !ch.isWhitespace {
            guard let i = alphabet.firstIndex(of: ch) else { return nil }
            value = (value << 5) | i
            bits += 5
            if bits >= 8 {
                out.append(UInt8((value >> (bits - 8)) & 0xff))
                bits -= 8
            }
        }
        return out.isEmpty ? nil : out
    }

    static func parse(_ input: String) -> OtpParams? {
        let raw = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.lowercased().hasPrefix("otpauth://") {
            guard let u = URLComponents(string: raw), u.host?.lowercased() == "totp" else { return nil }
            let q = Dictionary((u.queryItems ?? []).map { ($0.name.lowercased(), $0.value ?? "") }, uniquingKeysWith: { a, _ in a })
            guard let secret = q["secret"].flatMap({ base32($0.replacingOccurrences(of: " ", with: "")) }) else { return nil }
            let alg = (q["algorithm"] ?? "SHA1").uppercased().replacingOccurrences(of: "-", with: "")
            return OtpParams(secret: secret, algorithm: alg == "SHA256" || alg == "SHA512" ? alg : "SHA1", digits: Int(q["digits"] ?? "") ?? 6, period: Int(q["period"] ?? "") ?? 30)
        }
        guard let secret = base32(raw.replacingOccurrences(of: " ", with: "")) else { return nil }
        return OtpParams(secret: secret, algorithm: "SHA1", digits: 6, period: 30)
    }

    static func code(_ p: OtpParams, at date: Date = Date()) -> String {
        var counter = UInt64(floor(date.timeIntervalSince1970 / Double(p.period))).bigEndian
        let msg = Data(bytes: &counter, count: 8)
        let key = SymmetricKey(data: p.secret)
        let mac: Data
        switch p.algorithm {
        case "SHA256": mac = Data(HMAC<SHA256>.authenticationCode(for: msg, using: key))
        case "SHA512": mac = Data(HMAC<SHA512>.authenticationCode(for: msg, using: key))
        default: mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: key))
        }
        let off = Int(mac[mac.count - 1] & 0x0f)
        let bin = (UInt32(mac[off] & 0x7f) << 24) | (UInt32(mac[off + 1]) << 16) | (UInt32(mac[off + 2]) << 8) | UInt32(mac[off + 3])
        var mod: UInt32 = 1
        for _ in 0..<p.digits { mod *= 10 }
        let s = String(bin % mod)
        return String(repeating: "0", count: max(0, p.digits - s.count)) + s
    }
}
