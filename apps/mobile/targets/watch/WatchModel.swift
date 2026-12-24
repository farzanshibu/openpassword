import CoreLocation
import SwiftUI
import WatchConnectivity

/// Talks to the iPhone (modules/opw-system/ios/OpwWatchLink.swift) and holds the decrypted items while on screen.
final class WatchModel: NSObject, ObservableObject, WCSessionDelegate, CLLocationManagerDelegate {
  enum Phase { case waiting, noPasscode, ready }

  @Published var phase: Phase = .waiting
  @Published var items: [WatchItem] = []
  @Published var here: CLLocation?
  @Published var locationDenied = false

  private let store = OpwWatchStore(keys: OpwKeychainKey(), file: URL.applicationSupportDirectory.appendingPathComponent("items.box"))
  private let location = CLLocationManager()

  override init() {
    super.init()
    try? FileManager.default.createDirectory(at: URL.applicationSupportDirectory, withIntermediateDirectories: true)
    location.delegate = self
    location.desiredAccuracy = kCLLocationAccuracyHundredMeters
    WCSession.default.delegate = self
    WCSession.default.activate()
  }

  /// On screen: decrypt. What the phone sent last comes first, so a request to delete is never overtaken.
  func show() {
    guard WCSession.default.activationState == .activated else { return } // called again once it is
    apply(WCSession.default.receivedApplicationContext)
    if !store.isEmpty, let c = try? store.contents() {
      items = c.items
      phase = .ready
      return
    }
    // nothing yet, or it can't be opened (watchOS deletes the key when the passcode is turned off): start again
    if !store.isEmpty { store.wipe() }
    items = []
    phase = .waiting
    hello()
  }

  func hide() {
    items = []
    here = nil
  }

  /// Gives the iPhone this watch's public key, and says when there's nothing here.
  private func hello() {
    guard WCSession.default.activationState == .activated else { return }
    let key: Data
    do { key = try store.publicKey() } catch {
      phase = .noPasscode
      return
    }
    // "at" makes a repeated request a new state, so it's delivered again
    let message: [String: Any] = ["key": key, "empty": store.isEmpty, "at": Date().timeIntervalSince1970]
    try? WCSession.default.updateApplicationContext(message)
    if WCSession.default.isReachable { WCSession.default.sendMessage(message, replyHandler: nil, errorHandler: nil) }
  }

  private func apply(_ message: [String: Any]) {
    if message["wipe"] != nil {
      // seen again on every start until something else is sent: once there's nothing left, the new key stays
      if !store.isEmpty { store.wipe() }
    } else if let box = message["data"] as? Data {
      try? store.save(box)
    }
  }

  private func received(_ message: [String: Any]) {
    apply(message)
    // refresh only what's on screen: in the background nothing is decrypted
    if WKApplication.shared().applicationState == .active { show() }
  }

  // MARK: nearby

  private var asking = false

  func findNearby() {
    switch location.authorizationStatus {
    case .notDetermined:
      asking = true
      location.requestWhenInUseAuthorization()
    case .denied, .restricted: locationDenied = true
    default: location.requestLocation()
    }
  }

  /// items with a place within 500 m, nearest first (packages/core/src/locations.ts nearbyItems)
  var nearby: [(item: WatchItem, place: WatchPlace, distance: Double)] {
    guard let here else { return [] }
    return items.compactMap { i in
      i.places.map { (item: i, place: $0, distance: here.distance(from: CLLocation(latitude: $0.lat, longitude: $0.lng))) }.min { $0.distance < $1.distance }
    }.filter { $0.distance <= 500 }.sorted { $0.distance < $1.distance }
  }

  func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
    // only for a request just made: starting the app doesn't look up where the person is
    guard asking, manager.authorizationStatus != .notDetermined else { return }
    asking = false
    findNearby()
  }
  func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) { here = locations.last }
  func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {}

  // MARK: WCSessionDelegate

  func session(_ session: WCSession, activationDidCompleteWith state: WCSessionActivationState, error: Error?) {
    DispatchQueue.main.async { self.received(session.receivedApplicationContext) }
  }
  func session(_ session: WCSession, didReceiveApplicationContext context: [String: Any]) { DispatchQueue.main.async { self.received(context) } }
  func session(_ session: WCSession, didReceiveMessage message: [String: Any]) { DispatchQueue.main.async { self.received(message) } }
}
