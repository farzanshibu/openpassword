import CryptoKit
import Foundation
// macOS harness: post-quantum passkeys of the AutoFill extension (OpwShared.swift) against vectors made by
// @openpassword/core (tests/mldsa-vectors.json). Arguments: the vectors, and where to write signatures for
// tests/native/verify-mldsa.ts to check with core.
struct Vector: Decodable {
  let alg: String, cose: Int, seed: String, pub: String, publicKeyCose: String, credentialId: String, userHandle: String
  let clientDataHash: String, authenticatorData: String, signature: String
}
var fails = 0
func check(_ ok: Bool, _ what: String) { if !ok { fails += 1; print("FAIL \(what)") } }
let vectors = try! JSONDecoder().decode([Vector].self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))

check(OpwWebAuthn.pickAlgorithm([]) == -7, "no list means ES256")
check(OpwWebAuthn.pickAlgorithm([-257, -7, -49]) == -7, "the site's order counts (ES256 first)")
check(OpwWebAuthn.pickAlgorithm([-257]) == nil, "nothing this device can make")
check(OpwWebAuthn.canUse(alg: nil) && !OpwWebAuthn.canUse(alg: "ML-DSA-44") && !OpwWebAuthn.canUse(alg: "SLH-DSA"), "only what CryptoKit can sign with")

guard #available(macOS 26.0, *) else {
  check(OpwWebAuthn.pickAlgorithm([-49, -7]) == -7 && !OpwWebAuthn.canUse(alg: "ML-DSA-65"), "older systems don't offer ML-DSA")
  print("ML-DSA needs macOS 26: only the fallback was checked")
  exit(fails == 0 ? 0 : 1)
}
check(OpwWebAuthn.pickAlgorithm([-48, -49, -7]) == -49, "ML-DSA-44 is skipped, ML-DSA-65 chosen")
check(OpwWebAuthn.pickAlgorithm([-50, -7]) == -50, "ML-DSA-87")

var made: [[String: Any]] = []
for v in vectors {
  let json = #"{"credentialId":"\#(v.credentialId)","rpId":"example.com","userHandle":"\#(v.userHandle)","userName":"alice","alg":"\#(v.alg)","seed":"\#(v.seed)","signCount":0}"#
  let secret = try! JSONDecoder().decode(PasskeySecret.self, from: Data(json.utf8))
  let hash = Data(base64url: v.clientDataHash)!
  if v.alg == "ML-DSA-44" {
    check((try? OpwWebAuthn.assert(secret, clientDataHash: hash)) == nil, "ML-DSA-44 is refused")
    continue
  }
  let seed = Data(base64url: v.seed)!, signed = Data(base64url: v.authenticatorData)! + hash
  let pub = try! OpwWebAuthn.mlDsaPublicKey(v.alg, seed: seed)
  check(pub.base64url == v.pub, "\(v.alg): same public key as core")
  check(OpwWebAuthn.coseKey(mlDsa: v.cose, pub: pub).base64url == v.publicKeyCose, "\(v.alg): same COSE key as core")
  func valid(_ sig: Data, _ message: Data) -> Bool {
    v.alg == "ML-DSA-87" ? try! MLDSA87.PublicKey(rawRepresentation: pub).isValidSignature(sig, for: message) : try! MLDSA65.PublicKey(rawRepresentation: pub).isValidSignature(sig, for: message)
  }
  check(valid(Data(base64url: v.signature)!, signed), "\(v.alg): CryptoKit accepts core's signature")
  let a = try! OpwWebAuthn.assert(secret, clientDataHash: hash)
  check(a.authenticatorData.base64url == v.authenticatorData, "\(v.alg): same authenticator data")
  check(valid(a.signature, signed), "\(v.alg): own signature")
  made.append(["alg": v.alg, "pub": v.pub, "message": signed.base64url, "signature": a.signature.base64url])
  // a new passkey signs, and its stored form is the one core reads
  let c = try! OpwWebAuthn.create(rpId: "example.com", userName: "bob", userHandle: Data([1, 2]), alg: v.cose)
  let n = try! OpwWebAuthn.assert(c.secret, clientDataHash: hash)
  check(c.privateKeyJwk["kty"] == "AKP" && c.privateKeyJwk["alg"] == v.alg && c.privateKeyJwk["priv"] == c.secret.seed && c.secret.d == nil, "\(v.alg): stored as an AKP JWK")
  made.append(["alg": v.alg, "pub": c.privateKeyJwk["pub"]!, "seed": c.privateKeyJwk["priv"]!, "message": (n.authenticatorData + hash).base64url, "signature": n.signature.base64url, "publicKeyCose": c.publicKeyCose.base64url])
}
let es = try! OpwWebAuthn.create(rpId: "example.com", userName: "bob", userHandle: Data([1]))
check(es.privateKeyJwk["kty"] == "EC" && es.secret.alg == nil && (try? OpwWebAuthn.assert(es.secret, clientDataHash: Data(count: 32))) != nil, "ES256 still works")
try! JSONSerialization.data(withJSONObject: made).write(to: URL(fileURLWithPath: CommandLine.arguments[2]))
print(fails == 0 ? "ML-DSA passkeys: ok" : "\(fails) failed")
exit(fails == 0 ? 0 : 1)
