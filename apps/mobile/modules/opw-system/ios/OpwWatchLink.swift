import Foundation
import WatchConnectivity

/// The phone's side of the Apple Watch app (targets/watch). The watch makes a key pair in its own keychain and sends
/// the public half; items go the other way encrypted to it (OpwWatchBox), so neither the phone's transfer queue nor the
/// watch's disk has them in the clear. The application context is used in both directions: only the latest state
/// counts, and it's delivered when the other side is next in reach.
final class OpwWatchLink: NSObject, WCSessionDelegate {
  static let shared = OpwWatchLink()
  nonisolated(unsafe) static var listener: (() -> Void)?
  private static let keyName = "opwWatchKey"
  /// WatchConnectivity refuses larger contexts (262,144 bytes in all)
  static let limit = 250_000

  private var publicKey: Data? {
    get { UserDefaults.standard.data(forKey: Self.keyName) }
    set { UserDefaults.standard.set(newValue, forKey: Self.keyName) }
  }

  func activate() {
    guard WCSession.isSupported(), WCSession.default.delegate == nil else { return }
    WCSession.default.delegate = self
    WCSession.default.activate()
  }

  var status: [String: Bool] {
    guard WCSession.isSupported() else { return ["supported": false, "paired": false, "installed": false, "ready": false] }
    let s = WCSession.default
    let on = s.activationState == .activated
    return ["supported": Self.hasWatchApp, "paired": on && s.isPaired, "installed": on && s.isWatchAppInstalled, "ready": on && s.isWatchAppInstalled && publicKey != nil]
  }

  /// this build has the watch app in it (OPENPASSWORD_WATCH, app.config.ts)
  private static let hasWatchApp: Bool = {
    let dir = Bundle.main.bundleURL.appendingPathComponent("Watch")
    return ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).contains { $0.hasSuffix(".app") }
  }()

  func send(_ json: String) throws {
    guard let key = publicKey else { throw OpwWatchBox.Failure.noKey }
    let sealed = try OpwWatchBox.seal(Data(json.utf8), to: key)
    guard sealed.count <= Self.limit else { throw OpwWatchBox.Failure.tooLarge }
    try WCSession.default.updateApplicationContext(["v": 1, "data": sealed])
  }

  func wipe() throws {
    guard WCSession.isSupported(), WCSession.default.activationState == .activated, WCSession.default.isWatchAppInstalled else { return }
    let message: [String: Any] = ["v": 1, "wipe": Date().timeIntervalSince1970]
    try WCSession.default.updateApplicationContext(message)
    // right away when the watch app is open, too
    if WCSession.default.isReachable { WCSession.default.sendMessage(message, replyHandler: nil, errorHandler: nil) }
  }

  private func received(_ message: [String: Any]) {
    guard let key = message["key"] as? Data, OpwWatchBox.isKey(key) else { return }
    let changed = key != publicKey
    publicKey = key
    // a new key (first start, or the watch app deleted its data) or a watch that asks because it has nothing
    if changed || message["empty"] as? Bool == true { Self.listener?() }
  }

  func session(_ session: WCSession, activationDidCompleteWith state: WCSessionActivationState, error: Error?) {
    received(session.receivedApplicationContext)
    Self.listener?()
  }
  func sessionDidBecomeInactive(_ session: WCSession) {}
  func sessionDidDeactivate(_ session: WCSession) {
    // another watch was paired: its app has its own key
    publicKey = nil
    WCSession.default.activate()
  }
  func sessionWatchStateDidChange(_ session: WCSession) {
    if !session.isWatchAppInstalled { publicKey = nil }
    Self.listener?()
  }
  func session(_ session: WCSession, didReceiveApplicationContext context: [String: Any]) { received(context) }
  func session(_ session: WCSession, didReceiveMessage message: [String: Any]) { received(message) }
}
