import CryptoKit
import Foundation
// macOS harness for what the Apple Watch app keeps (targets/watch/OpwWatchStore.swift, OpwWatchBox.swift): encrypted to
// the watch's key at rest, refused with any other key, gone after a wipe. The keychain is replaced by memory.
final class MemoryKey: OpwKeyHolder {
  var key: Curve25519.KeyAgreement.PrivateKey?
  func load() -> Curve25519.KeyAgreement.PrivateKey? { key }
  func create() throws -> Curve25519.KeyAgreement.PrivateKey { key = .init(); return key! }
  func delete() { key = nil }
}
var fails = 0
func check(_ ok: Bool, _ what: String) { if !ok { fails += 1; print("FAIL \(what)") } }

let holder = MemoryKey()
let file = URL(fileURLWithPath: CommandLine.arguments[1])
let store = OpwWatchStore(keys: holder, file: file)
// the JSON src/lib/watch-payload.ts makes
let json = #"{"v":1,"at":1,"items":[{"id":"i1","title":"Bank","subtitle":"alice","category":"LOGIN","fields":[{"id":"f","label":"password","value":"s3cret","type":"concealed"}],"places":[{"name":"Office","lat":1.5,"lng":2}]}]}"#

check(store.isEmpty, "starts empty")
let pub = try! store.publicKey()
check(try! store.publicKey() == pub && OpwWatchBox.isKey(pub) && !OpwWatchBox.isKey(Data([1, 2])), "one key, made once")
let box = try! OpwWatchBox.seal(Data(json.utf8), to: pub)
check(try! OpwWatchBox.seal(Data(json.utf8), to: pub) != box, "never the same box twice")
try! store.save(box)
let raw = try! Data(contentsOf: file)
check(raw == box && raw.range(of: Data("s3cret".utf8)) == nil && raw.range(of: Data("Bank".utf8)) == nil, "encrypted on disk")
let c = try! store.contents()
check(c.items.first?.fields.first?.value == "s3cret" && c.items.first?.places.first?.lat == 1.5, "opens with the key")

var changed = box
changed[changed.count - 1] ^= 1
check((try? store.save(changed)) == nil && (try! store.contents()).items.count == 1, "a changed box is refused, the old one stays")
let other = try! OpwWatchBox.seal(Data(json.utf8), to: Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation)
check((try? store.save(other)) == nil, "a box for another key is refused")

store.wipe()
check(store.isEmpty && holder.key == nil && (try? store.contents()) == nil, "wiped: items and key")
check((try? store.save(box)) == nil, "a box still on its way after a wipe can't be opened")
check(try! store.publicKey() != pub, "a new key afterwards")
print(fails == 0 ? "Apple Watch store: ok" : "\(fails) failed")
exit(fails == 0 ? 0 : 1)
