import CryptoKit
import Foundation
// macOS harness: the PRF extension of the AutoFill extension (OpwShared.swift) against the known answers core and the
// Android provider are checked with too (tests/prf-vectors.json). Argument: the vectors.
struct Pair: Decodable { let first: String; let second: String? }
struct Vector: Decodable { let uv: String, noUv: String, first: String, second: String?, withUv: Pair, withoutUv: Pair }
var fails = 0
func check(_ ok: Bool, _ what: String) { if !ok { fails += 1; print("FAIL \(what)") } }
let vectors = try! JSONDecoder().decode([Vector].self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
check(vectors.count >= 4, "vectors")
for (i, v) in vectors.enumerated() {
  let json = #"{"credentialId":"AQID","rpId":"example.com","userHandle":"AQ","userName":"alice","d":"AQ","signCount":0,"hmac":{"uv":"\#(v.uv)","noUv":"\#(v.noUv)"}}"#
  let secret = try! JSONDecoder().decode(PasskeySecret.self, from: Data(json.utf8))
  let inputs = OpwWebAuthn.PrfInputs(first: Data(base64url: v.first)!, second: v.second.map { Data(base64url: $0)! })
  for (uv, want) in [(true, v.withUv), (false, v.withoutUv)] {
    let out = OpwWebAuthn.prf(secret, inputs, userVerified: uv)
    check(out?.first.base64url == want.first && out?.second?.base64url == want.second, "vector \(i), user verified: \(uv)")
  }
}
let plain = try! OpwWebAuthn.create(rpId: "example.com", userName: "bob", userHandle: Data([1]))
check(plain.secret.hmac == nil && OpwWebAuthn.prf(plain.secret, .init(first: Data([1]))) == nil, "no secrets unless the site asked")
let asked = try! OpwWebAuthn.create(rpId: "example.com", userName: "bob", userHandle: Data([1]), prf: true)
check(Data(base64url: asked.secret.hmac!.uv)?.count == 32 && asked.secret.hmac!.uv != asked.secret.hmac!.noUv, "two secrets of 32 bytes")
let stored = try! JSONDecoder().decode(PasskeySecret.self, from: JSONEncoder().encode(asked.secret))
check(stored.hmac == asked.secret.hmac, "kept in the pending passkey")
print(fails == 0 ? "PRF extension: ok" : "\(fails) failed")
exit(fails == 0 ? 0 : 1)
