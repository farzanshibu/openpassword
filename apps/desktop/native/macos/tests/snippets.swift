// Tests for the snippet helper's matching (Snippets/Matcher.swift), without watching a single real key press:
// scripts/test-autofill-compat.mjs compiles only these two files.
@main struct Tests {
  static func check(_ what: String, _ ok: Bool) {
    guard ok else { fatalError("snippets: \(what)") }
    print("  ok  \(what)")
  }

  /// types character by character; `<` is Backspace
  static func typed(_ m: inout Matcher, _ s: String, from: Double = 100, every: Double = 0.1) -> [String] {
    var hits: [String] = []
    var now = from
    for c in s {
      if c == "<" { m.backspace() } else if let hit = m.type(String(c), at: now) { hits.append(hit) }
      now += every
    }
    return hits
  }

  static func main() {
    var m = Matcher()
    check("nothing is remembered without shortcuts", typed(&m, "hello ;sig") == [] && m.recent.isEmpty)
    m.use([";sig", "/address", "x"])
    check("a shortcut is found as soon as it's complete", typed(&m, "Hi ;sig") == [";sig"] && m.recent.isEmpty)
    check("each time it's typed", typed(&m, ";sig ;sig\u{20}/address") == [";sig", ";sig", "/address"])
    check("not in the middle of a word", typed(&m, "foo;sig 1;sig é;sig") == [])
    m.clear()
    check("after a bracket or another sign", typed(&m, "(;sig") == [";sig"])
    check("corrections count", typed(&m, ";sog<<ig") == [";sig"])
    check("case matters", typed(&m, ";Sig") == [])
    m.clear()
    check("never more than the longest shortcut and one character", { _ = typed(&m, String(repeating: "secret ", count: 50)); return m.recent.count == 9 }())
    m.clear()
    check("a click or an arrow key in between ends it", { let a = typed(&m, ";si"); m.clear(); return a.isEmpty && typed(&m, "g") == [] }())
    m.clear()
    check("so does a pause", { _ = typed(&m, ";si", from: 10); return m.type("g", at: 10.2 + Matcher.idle + 1) == nil && m.recent.count == 1 }())
    m.use([])
    check("removing the shortcuts forgets everything", m.recent.isEmpty && typed(&m, ";sig") == [])

    check("text is typed in small pieces, lines apart", pieces("a\nb") == [.text([97]), .newline, .text([98])])
    check("empty lines stay", pieces("\n\n") == [.newline, .newline])
    let long = String(repeating: "0123456789", count: 5) + "👩‍👩‍👧‍👦" + String(repeating: "é", count: 21)
    let parts = pieces(long)
    let units = parts.flatMap { (p: Piece) -> [UInt16] in if case .text(let u) = p { return u } else { return [] } }
    check("nothing is lost, and no piece is too long", String(decoding: units, as: UTF16.self) == long && parts.allSatisfy { if case .text(let u) = $0 { return u.count <= 20 } else { return false } })
    check("an emoji isn't cut", parts.contains { if case .text(let u) = $0 { return String(decoding: u, as: UTF16.self).contains("👩‍👩‍👧‍👦") } else { return false } })
  }
}
