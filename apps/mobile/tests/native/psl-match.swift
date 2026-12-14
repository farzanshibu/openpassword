import Foundation
// macOS harness for the extension's PSL + matching code (OpwShared.swift)
OpwPsl.rules = Set(try! String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8).split(separator: "\n").map(String.init).filter { !$0.isEmpty && !$0.hasPrefix("//") })
var fails = 0
func check(_ a: String?, _ b: String?, _ what: String) { if a != b { fails += 1; print("FAIL \(what): \(a ?? "nil") != \(b ?? "nil")") } }
check(OpwPsl.registrableDomain("login.example.co.uk"), "example.co.uk", "co.uk")
check(OpwPsl.registrableDomain("alice.github.io"), "alice.github.io", "github.io private")
check(OpwPsl.registrableDomain("github.io"), nil, "bare suffix")
check(OpwPsl.registrableDomain("www.ck"), "www.ck", "!www.ck")
check(String(OpwPsl.isPublicSuffix("foo.ck")), "true", "*.ck")
check(String(OpwPsl.isPublicSuffix("s3.dualstack.us-east-1.amazonaws.com")), "true", "amazonaws")
let e = try! JSONDecoder().decode(IndexEntry.self, from: #"{"id":"1","vaultId":"v","type":"login","title":"t","subtitle":"","username":"u","urls":[{"url":"https://github.io","match":"default"},{"url":"https://example.com","match":"default"}],"apps":[],"hasPassword":true,"hasOtp":false,"passkeys":[]}"#.data(using: .utf8)!)
check(String(OpwMatch.quality(e, service: "alice.github.io")), "0", "no fill across github.io")
check(String(OpwMatch.quality(e, service: "login.example.com")), "1", "subdomain")
check(String(OpwMatch.quality(e, service: "https://www.example.com/login")), "2", "www same host")
print(fails == 0 ? "Swift PSL/match: all checks passed" : "Swift PSL/match: \(fails) failures")
exit(fails == 0 ? 0 : 1)
