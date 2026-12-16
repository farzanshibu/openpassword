import Foundation
// macOS harness for the extension's password-rules parser and generator (OpwShared.swift), used for iOS 26.2
// generate-password requests. Argument: targets/autofill/wordlist.txt
OpwWords.list = try! String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8).split(separator: "\n").map(String.init).filter { !$0.isEmpty && !$0.hasPrefix("//") }
var fails = 0
func check(_ ok: Bool, _ what: String) { if !ok { fails += 1; print("FAIL \(what)") } }

// parsing (Apple's examples from "Customizing Password AutoFill rules")
let r1 = OpwPasswordRules.parse("required: upper; required: lower; required: digit; max-consecutive: 2; minlength: 8;")!
check(r1.required.count == 3, "three required sets")
check(r1.maxConsecutive == 2 && r1.minLength == 8 && r1.maxLength == nil, "numbers")
check(r1.allowedSet == Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"), "required implies allowed")
let r2 = OpwPasswordRules.parse("required: upper; required: lower; required: digit, [-().&@?'#,/\"+]; max-consecutive: 2; minlength: 8;")!
check(r2.required.count == 3 && r2.required[2].contains(",") && r2.required[2].contains("7") && r2.required[2].contains("\""), "custom class with a comma, union with digit")
let r3 = OpwPasswordRules.parse("allowed: upper, lower, digit, [-_]; minlength: 10; maxlength: 12; maxlength: 16")!
check(r3.maxLength == 12 && r3.minLength == 10 && !r3.allowedSet.contains("!"), "allowed union, smallest maxlength")
check(OpwPasswordRules.parse("")  == nil && OpwPasswordRules.parse("pattern: x; foo") == nil, "nothing understood")
let r4 = OpwPasswordRules.parse("required: []abc]; allowed: lower")!
check(r4.required.first == Set("]abc"), "] first in a custom class is a member")
let none = OpwPasswordRules.parse("max-consecutive: 3")!
check(none.allowedSet.count == 95, "no allowed / required: ASCII printable")
check(OpwPasswordRules.parse("required: special")!.required[0].contains(" "), "special includes space")

// accepts
check(r1.accepts("Abcdef12") && !r1.accepts("Abcdef1") && !r1.accepts("Abbbcd12") && r1.accepts("Abbcdd12") && !r1.accepts("abcdefg1"), "accepts")

// generation honours the rules, every kind, many times
let samples: [String?] = [
  nil,
  "required: upper; required: lower; required: digit; max-consecutive: 2; minlength: 8;",
  "required: upper; required: lower; required: digit; required: [-().&@?'#,/\"+]; max-consecutive: 2; minlength: 8;",
  "allowed: upper, lower, digit; maxlength: 16;",
  "required: lower; required: digit; allowed: [_]; minlength: 6; maxlength: 8",
  "required: digit; maxlength: 6; minlength: 6",
  "required: upper, lower; required: digit; required: [!#$%]; maxlength: 30",
]
for text in samples {
  let rules = OpwPasswordRules.parse(text)
  for kind in OpwGenerator.Kind.allCases {
    var produced = 0
    for _ in 0..<200 {
      guard let pw = OpwGenerator.generate(kind, rules: rules) else { continue }
      produced += 1
      if let rules { check(rules.accepts(pw), "\(kind) \(pw) for \(text ?? "-")") }
    }
    if kind == .strong { check(produced == 200, "strong always works for \(text ?? "-")") }
  }
}
// no rules: like the app's generator
let plain = OpwGenerator.strong()
check(plain.count == 20 && plain.first!.isLetter && plain.contains { $0.isNumber } && plain.contains { "!@#$%^&*.-_=+?".contains($0) }, "default strong \(plain)")
check(OpwGenerator.generate(.alphanumeric, rules: nil)!.allSatisfy { $0.isLetter || $0.isNumber }, "alphanumeric")
check(OpwGenerator.generate(.alphanumeric, rules: OpwPasswordRules.parse("required: [!]")) == nil, "alphanumeric can't meet a required symbol")
let phrase = OpwGenerator.generate(.passphrase, rules: nil)!
check(phrase.split(separator: "-").count == 4 && phrase.contains { $0.isUppercase } && phrase.contains { $0.isNumber }, "passphrase \(phrase)")
check(OpwGenerator.generate(.passphrase, rules: OpwPasswordRules.parse("maxlength: 10")) == nil, "passphrase too long for maxlength 10")
check(OpwGenerator.generate(.passphrase, rules: OpwPasswordRules.parse("allowed: lower, upper, digit, [.]"))?.contains(".") == true, "passphrase separator from the allowed set")
check(OpwGenerator.lengthRange(OpwPasswordRules.parse("maxlength: 8")) == 8...8 && OpwGenerator.defaultLength(nil) == 20, "length range")
check(OpwGenerator.generate(.strong, rules: nil, length: 33)!.count == 33, "chosen length")

// the form-session token used to replace earlier save events of the same form
check(PendingPassword.token(session: "abc") == PendingPassword.token(session: "abc") && PendingPassword.token(session: "abc") != PendingPassword.token(session: "abd"), "session token")
check(PendingPassword.token(session: "").count == 36, "no session: a fresh id")

print(fails == 0 ? "Swift password rules/generator: all checks passed" : "Swift password rules/generator: \(fails) failures")
exit(fails == 0 ? 0 : 1)
