// One-time codes, shared by the AutoFill extension, the app module and the Apple Watch app (each links this file).
import CryptoKit
import Foundation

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
    var digits = 6, period = 30, alg = "SHA1", steam = false
    if secret.lowercased().hasPrefix("steam://") {
      secret = String(secret.dropFirst("steam://".count))
      if secret.hasSuffix("/") { secret.removeLast() }
      steam = true
    } else if secret.lowercased().hasPrefix("otpauth://"), let comps = URLComponents(string: secret) {
      let items = comps.queryItems ?? []
      func q(_ n: String) -> String? { items.first { $0.name.lowercased() == n }?.value }
      secret = q("secret") ?? ""
      digits = Int(q("digits") ?? "") ?? 6
      period = Int(q("period") ?? "") ?? 30
      // Steam's own setup links say nothing but the issuer; other apps add encoder=steam
      let label = comps.path.hasPrefix("/") ? String(comps.path.dropFirst()) : comps.path
      var issuer = q("issuer") ?? ""
      if issuer.isEmpty, let colon = label.firstIndex(of: ":") { issuer = String(label[..<colon]) }
      steam = q("encoder")?.lowercased() == "steam" || issuer.lowercased() == "steam"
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
    if steam {
      let alphabet = Array("23456789BCDFGHJKMNPQRTVWXY")
      var left = Int(bin), out = ""
      for _ in 0..<5 {
        out.append(alphabet[left % alphabet.count])
        left /= alphabet.count
      }
      return (out, period - (t % period))
    }
    var mod: UInt32 = 1
    for _ in 0..<digits { mod *= 10 }
    let code = String(bin % mod)
    return (String(repeating: "0", count: max(0, digits - code.count)) + code, period - (t % period))
  }
}
