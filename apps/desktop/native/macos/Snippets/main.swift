// The helper that watches for text snippet shortcuts (apps/desktop/README.md → "Text snippets"). OpenPassword starts it
// only while the feature is on, the vault is unlocked and there is a snippet, and ends it otherwise; it also ends itself
// when the app is gone (its input closes) or the Accessibility permission is taken away.
//
// What it does with key presses: compares the last few characters with the shortcuts (Matcher.swift), in memory. Nothing
// typed is written, logged or sent, not even to OpenPassword: that only hears which shortcut was completed.
import AppKit
import ApplicationServices
import Carbon.HIToolbox

/// marks the events we post ourselves
let MARK: Int64 = 0x4F50_5753

struct Command: Decodable {
  let op: String
  let shortcuts: [String]?
  let exclude: [String]?
  let id: Int?
  let text: String?
}

func say(_ message: [String: Any]) {
  guard var line = try? JSONSerialization.data(withJSONObject: message) else { return }
  line.append(0x0A)
  try? FileHandle.standardOutput.write(contentsOf: line)
}

func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
  var value: CFTypeRef?
  return AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success ? value : nil
}

let everything = AXUIElementCreateSystemWide()

/// The app that gets the keys: not always the one in front (Spotlight and other panels).
func focusedPid() -> pid_t? {
  if let app = attribute(everything, kAXFocusedApplicationAttribute), CFGetTypeID(app) == AXUIElementGetTypeID() {
    var pid: pid_t = 0
    if AXUIElementGetPid(app as! AXUIElement, &pid) == .success, pid > 0 { return pid }
  }
  return NSWorkspace.shared.frontmostApplication?.processIdentifier
}

func inPasswordField() -> Bool {
  if IsSecureEventInputEnabled() { return true }
  guard let field = attribute(everything, kAXFocusedUIElementAttribute), CFGetTypeID(field) == AXUIElementGetTypeID() else { return false }
  return attribute(field as! AXUIElement, kAXSubroleAttribute) as? String == kAXSecureTextFieldSubrole
}

/// Input methods (Japanese, Chinese…) compose text: what the keys say isn't what ends up in the field.
func plainKeyboard() -> Bool {
  guard let source = TISCopyCurrentKeyboardInputSource()?.takeRetainedValue(), let raw = TISGetInputSourceProperty(source, kTISPropertyInputSourceType) else { return false }
  return CFEqual(Unmanaged<CFString>.fromOpaque(raw).takeUnretainedValue(), kTISTypeKeyboardLayout)
}

/// A completed shortcut whose text we're waiting for.
struct Pending {
  let id: Int
  let pid: pid_t
  let shortcut: String
  /// typed meanwhile: put back after the text
  var extra = ""
  let since = ProcessInfo.processInfo.systemUptime
}

final class Watcher {
  var tap: CFMachPort?
  private var matcher = Matcher()
  private var exclude: Set<String> = []
  private var excluded: [pid_t: Bool] = [:]
  private var pending: Pending?
  private var nextId = 1
  private var typing = false
  private let queue = DispatchQueue(label: "type")

  func forget() {
    matcher.clear()
    pending = nil
  }

  func appChanged() {
    forget()
    excluded = [:]
  }

  private func isExcluded(_ pid: pid_t) -> Bool {
    if pid == getppid() { return true }
    if let known = excluded[pid] { return known }
    let id = NSRunningApplication(processIdentifier: pid)?.bundleIdentifier
    let answer = id.map(exclude.contains) ?? false
    excluded[pid] = answer
    return answer
  }

  func saw(_ type: CGEventType, _ event: CGEvent) {
    if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
      forget()
      if let tap { CGEvent.tapEnable(tap: tap, enable: true) }
      return
    }
    if event.getIntegerValueField(.eventSourceUserData) == MARK { return }
    guard type == .keyDown else { return forget() }  // a click
    if typing || matcher.shortcuts.isEmpty { return matcher.clear() }
    let target = pid_t(truncatingIfNeeded: event.getIntegerValueField(.eventTargetUnixProcessID))
    guard let pid = target > 0 ? target : NSWorkspace.shared.frontmostApplication?.processIdentifier, !isExcluded(pid), !IsSecureEventInputEnabled(), plainKeyboard() else { return forget() }
    if !event.flags.isDisjoint(with: [.maskCommand, .maskControl]) { return forget() }

    let key = Int(event.getIntegerValueField(.keyboardEventKeycode))
    if key == kVK_Delete {
      if pending != nil || event.flags.contains(.maskAlternate) { return forget() }
      return matcher.backspace()
    }
    var length = 0
    var units = [UniChar](repeating: 0, count: 8)
    event.keyboardGetUnicodeString(maxStringLength: 8, actualStringLength: &length, unicodeString: &units)
    let text = String(utf16CodeUnits: units, count: min(length, 8))
    // return, tab, escape, arrows, page keys, function keys (Apple's private characters) and dead keys
    if text.isEmpty || text.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F || (0xF700...0xF8FF).contains($0.value) }) { return forget() }

    if var p = pending {
      p.extra += text
      pending = p.extra.count <= 10 ? p : nil
      return matcher.clear()
    }
    guard let shortcut = matcher.type(text, at: ProcessInfo.processInfo.systemUptime) else { return }
    guard let front = focusedPid(), !isExcluded(front), !inPasswordField() else { return }
    pending = Pending(id: nextId, pid: front, shortcut: shortcut)
    say(["op": "match", "id": nextId, "shortcut": shortcut])
    nextId += 1
  }

  func handle(_ c: Command) {
    switch c.op {
    case "set":
      exclude = Set(c.exclude ?? [])
      appChanged()
      matcher.use(c.shortcuts ?? [])
    case "cancel":
      if pending?.id == c.id { pending = nil }
    case "type":
      guard let p = pending, p.id == c.id, let text = c.text else { return }
      pending = nil
      matcher.clear()
      guard ProcessInfo.processInfo.systemUptime - p.since < 3, focusedPid() == p.pid, !inPasswordField() else { return }
      typing = true
      queue.async {
        self.replace(p, with: text)
        // our last events have passed the tap by then
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { self.typing = false }
      }
    default: break
    }
  }

  private func replace(_ p: Pending, with text: String) {
    let source = CGEventSource(stateID: .privateState)
    func press(_ key: Int, flags: CGEventFlags = [], units: [UInt16]? = nil) {
      for down in [true, false] {
        guard let e = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(key), keyDown: down) else { return }
        e.flags = flags  // not the Shift that may still be held from typing the shortcut
        if let units { e.keyboardSetUnicodeString(stringLength: units.count, unicodeString: units) }
        e.setIntegerValueField(.eventSourceUserData, value: MARK)
        e.post(tap: .cgSessionEventTap)
      }
      usleep(1500)
    }
    for _ in 0..<(p.shortcut.count + p.extra.count) { press(kVK_Delete) }
    for piece in pieces(text + p.extra) {
      // the person went elsewhere: the rest isn't for there
      guard focusedPid() == p.pid, !IsSecureEventInputEnabled() else { return }
      switch piece {
      case .text(let units): press(0, units: units)
      // Return alone would send a chat message half-way
      case .newline: press(kVK_Return, flags: .maskShift)
      }
    }
  }
}

setvbuf(stdout, nil, _IOLBF, 0)
AXUIElementSetMessagingTimeout(everything, 0.25)
let watcher = Watcher()

let events = [CGEventType.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown].reduce(CGEventMask(0)) { $0 | (1 << $1.rawValue) }
/// Listening is enough. The other kind of tap is for systems where that asks for a permission of its own; it passes every event on.
func makeTap(_ options: CGEventTapOptions) -> CFMachPort? {
  CGEvent.tapCreate(tap: .cgAnnotatedSessionEventTap, place: .tailAppendEventTap, options: options, eventsOfInterest: events, callback: { _, type, event, _ in
    watcher.saw(type, event)
    return Unmanaged.passUnretained(event)
  }, userInfo: nil)
}
guard AXIsProcessTrusted(), let tap = makeTap(.listenOnly) ?? makeTap(.defaultTap) else {
  say(["op": "denied"])
  exit(0)
}
watcher.tap = tap
CFRunLoopAddSource(CFRunLoopGetMain(), CFMachPortCreateRunLoopSource(nil, tap, 0), .commonModes)
NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main) { _ in watcher.appChanged() }
Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in
  if AXIsProcessTrusted() { return }
  CFMachPortInvalidate(tap)
  say(["op": "denied"])
  exit(0)
}
Thread.detachNewThread {
  while let line = readLine(strippingNewline: true) {
    guard let c = try? JSONDecoder().decode(Command.self, from: Data(line.utf8)) else { continue }
    DispatchQueue.main.async { watcher.handle(c) }
  }
  exit(0)
}
say(["op": "ready"])
CFRunLoopRun()
