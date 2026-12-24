/// Finds text snippet shortcuts in what's being typed. Pure logic, tested in tests/snippets.swift.
///
/// It remembers no more than the longest shortcut plus the character before it, only in memory, and forgets that as soon
/// as the text cursor may have moved (`clear`) or nothing was typed for a while.
struct Matcher {
  static let idle: Double = 5

  private(set) var recent: [Character] = []
  private var last: Double = 0
  private(set) var shortcuts: [[Character]] = []

  private var limit: Int { shortcuts.isEmpty ? 0 : shortcuts[0].count + 1 }

  mutating func use(_ list: [String]) {
    shortcuts = list.map(Array.init).filter { $0.count >= 3 && $0.count <= 32 }.sorted { $0.count > $1.count }
    clear()
  }

  mutating func clear() {
    recent.removeAll(keepingCapacity: false)
  }

  mutating func backspace() {
    if !recent.isEmpty { recent.removeLast() }
  }

  /// `text`: what one key press typed; `at`: seconds. Returns the shortcut it completes.
  mutating func type(_ text: String, at now: Double) -> String? {
    if now - last > Matcher.idle || now < last { clear() }
    last = now
    recent.append(contentsOf: text)
    if recent.count > limit { recent.removeFirst(recent.count - limit) }
    guard let hit = shortcuts.first(where: { recent.count >= $0.count && Array(recent.suffix($0.count)) == $0 }) else { return nil }
    // "R&D;sig": in the middle of a word it's part of the text
    if recent.count > hit.count, let before = recent.dropLast(hit.count).last, before.isLetter || before.isNumber { return nil }
    clear()
    return String(hit)
  }
}

/// One step of typing a text: up to 20 UTF-16 units (what one key event carries), or a line break.
enum Piece: Equatable {
  case text([UInt16])
  case newline
}

func pieces(_ text: String) -> [Piece] {
  var out: [Piece] = []
  var run: [UInt16] = []
  func flush() {
    if !run.isEmpty { out.append(.text(run)) }
    run = []
  }
  for c in text {
    if c == "\n" || c == "\r\n" {
      flush()
      out.append(.newline)
      continue
    }
    let units = Array(c.utf16)
    if run.count + units.count > 20 { flush() }
    if units.count <= 20 {
      run += units
      continue
    }
    // a very long cluster (stacked accents): by scalar, so that no surrogate pair is cut
    for s in c.unicodeScalars {
      let part = Array(String(s).utf16)
      if run.count + part.count > 20 { flush() }
      run += part
    }
  }
  flush()
  return out
}
