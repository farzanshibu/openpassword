// Compatibility check for the extension's crypto against @openpassword/core (driven by scripts/test-autofill-compat.mjs):
// opens an autofill file made by JavaScript, computes a one-time code, signs a passkey assertion, creates a
// passkey and queues it — the JavaScript side then verifies everything.
import CryptoKit
import Foundation

struct Expect: Codable {
    var password: String
    var totpTime: Double
    var clientDataHash: String
    var rpId: String
}

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write(Data("FAIL: \(msg)\n".utf8))
    exit(1)
}

// e2e mode: the file the OpenPassword app wrote, opened like the extension does, plus a new passkey queued for the app
if CommandLine.arguments.count > 3 && CommandLine.arguments[1] == "e2e" {
    let store = AutofillStore(directory: URL(fileURLWithPath: CommandLine.arguments[2]))
    guard let file = try store.loadFile() else { fail("no autofill file") }
    let password = String(data: FileHandle.standardInput.readDataToEndOfFile(), encoding: .utf8)!.trimmingCharacters(in: .newlines)
    let u = try store.unlock(file, password: password)
    let rpId = CommandLine.arguments[3]
    let reg = Passkeys.register(rpId: rpId, rpName: nil, userHandle: Data("swift-user".utf8), userName: "swift@\(rpId)", userDisplayName: "Swift")
    try store.queue(passkey: reg.passkey, origin: "https://\(rpId)", key: u.key)
    // and a fill, as the extension reports it (the app turns it into item usage)
    if let first = u.index.logins.first(where: { $0.vaultId != nil }) { store.queueUsage(itemId: first.id, vaultId: first.vaultId, field: "password", key: u.key) }
    let out: [String: Any] = [
        "server": file.server, "email": file.email,
        "logins": u.index.logins.map { ["id": $0.id, "vaultId": $0.vaultId ?? "", "fillOnly": $0.fillOnly ?? false, "title": $0.title, "username": $0.username, "password": $0.password, "otp": $0.otp.isEmpty ? "" : TOTP.code(TOTP.parse($0.otp)!)] },
        "passkeys": u.index.passkeys.map(\.rpId),
        "created": reg.passkey.credentialId,
    ]
    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]))
    exit(0)
}

let dir = URL(fileURLWithPath: CommandLine.arguments[1])
let expect = try! JSONDecoder().decode(Expect.self, from: Data(contentsOf: dir.appendingPathComponent("expect.json")))
let store = AutofillStore(directory: dir)
guard let file = try store.loadFile() else { fail("no autofill file") }

// wrong password is rejected by the authenticated encryption
do {
    _ = try store.unlock(file, password: expect.password + "x")
    fail("wrong password accepted")
} catch OpwError.wrongPassword {
} catch { fail("unexpected \(error)") }

let start = Date()
let u = try store.unlock(file, password: expect.password)
let unlockMs = Int(Date().timeIntervalSince(start) * 1000)
// the autofill key alone (Touch ID path) opens it too
let again = try store.unlock(file, autofillKey: u.keyData)
guard again.index.logins.count == u.index.logins.count else { fail("key unlock differs") }

guard let login = u.index.logins.first(where: { !$0.otp.isEmpty }), let otp = TOTP.parse(login.otp) else { fail("no otp login") }
let code = TOTP.code(otp, at: Date(timeIntervalSince1970: expect.totpTime / 1000))

guard let pk = u.index.passkeys.first, let cdh = B64.decode(expect.clientDataHash) else { fail("no passkey") }
let assertion = try Passkeys.assert(rpId: pk.rpId, jwk: pk.privateKeyJwk, signCount: pk.signCount, clientDataHash: cdh)

// post-quantum passkeys: those CryptoKit knows sign, the others aren't offered
let pq = try u.index.passkeys.filter { $0.privateKeyJwk.kty == "AKP" }.map { p -> [String: Any] in
    let a = try Passkeys.assert(rpId: p.rpId, jwk: p.privateKeyJwk, signCount: p.signCount, clientDataHash: cdh)
    return ["alg": p.privateKeyJwk.alg ?? "", "authenticatorData": B64.encode(a.authenticatorData), "signature": B64.encode(a.signature)]
}
var pqSupported = false
if #available(macOS 26.0, *) { pqSupported = true }

// WebAuthn PRF: the first passkey was made with it, the second one is from before (and has nothing to answer with)
let prfInput = Data("a salt of any length".utf8)
guard let hmac = pk.hmac, let prfOut = Passkeys.prf(hmac, prfInput) else { fail("no PRF secrets") }
guard u.index.passkeys.contains(where: { $0.userName == "before-prf" && $0.hmac == nil }) else { fail("a passkey without PRF") }
guard Passkeys.register(rpId: expect.rpId, rpName: nil, userHandle: Data([1]), userName: "x", userDisplayName: "x").passkey.hmac == nil else { fail("PRF secrets nobody asked for") }

let reg = Passkeys.register(rpId: expect.rpId, rpName: nil, userHandle: Data("user-42".utf8), userName: "carol@example.com", userDisplayName: "Carol", prf: true)
try store.queue(passkey: reg.passkey, origin: "https://\(expect.rpId)", key: u.key)
// a queued passkey is usable by the extension right away
let withPending = try store.unlock(file, autofillKey: u.keyData)
guard withPending.index.passkeys.contains(where: { $0.credentialId == reg.passkey.credentialId && $0.hmac?.uv == reg.passkey.hmac?.uv }) else { fail("queued passkey not merged") }
let newPrf = Passkeys.prf(reg.passkey.hmac!, prfInput)!

// which logins a site gets
Psl.rules = Psl.parse(try String(contentsOfFile: CommandLine.arguments[2], encoding: .utf8))
for (site, exact, page, want) in [
    ("https://github.io", false, "alice.github.io", false), ("https://alice.github.io", false, "github.io", false),
    ("https://a.auth0.com", false, "b.auth0.com", false), ("https://auth0.com", false, "b.auth0.com", false),
    ("https://azure.com", false, "b.westus.cloudapp.azure.com", false), ("https://azure.com", false, "portal.azure.com", true),
    ("https://example.com", false, "https://login.example.com/x", true), ("https://login.example.com", false, "example.com", false),
    ("https://example.com", true, "login.example.com", false), ("https://example.com", true, "example.com", true),
    ("https://nas.example.com:5001", true, "https://nas.example.com:5001/", true), ("https://nas.example.com:5001", true, "https://nas.example.com:8443/", false),
    ("https://example.com", false, "http://example.com/", false), ("https://www.example.com", false, "example.com", true),
] where Matching.matches(site: site, exact: exact, service: page) != want { fail("\(site) on \(page), exact \(exact): expected \(want)") }

let out: [String: Any] = [
    "unlockMs": unlockMs,
    "logins": u.index.logins.map { ["id": $0.id, "title": $0.title, "username": $0.username, "password": $0.password, "urls": $0.urls] },
    "matching": Matching.logins(u.index, for: ["login.acme.test"]).map(\.id),
    "totp": code,
    "assertion": ["authenticatorData": B64.encode(assertion.authenticatorData), "signature": B64.encode(assertion.signature), "credentialId": pk.credentialId],
    "prf": B64.url(prfOut.withUnsafeBytes { Data($0) }), "newPrf": B64.url(newPrf.withUnsafeBytes { Data($0) }),
    "pq": pq, "pqSupported": pqSupported,
    "registration": ["credentialId": B64.url(reg.credentialId), "attestationObject": B64.encode(reg.attestationObject)],
]
FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]))
