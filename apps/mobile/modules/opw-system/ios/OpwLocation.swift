import CoreLocation

/// One position on request, with "while using the app" access. Nothing is stored and no updates keep running.
@MainActor
final class OpwLocation: NSObject, CLLocationManagerDelegate {
  static let shared = OpwLocation()
  private let manager = CLLocationManager()
  private var asked: [CheckedContinuation<String, Never>] = []
  private var waiting: [CheckedContinuation<CLLocation, Error>] = []

  override init() {
    super.init()
    manager.delegate = self
    manager.desiredAccuracy = kCLLocationAccuracyHundredMeters
  }

  var permission: String {
    switch manager.authorizationStatus {
    case .authorizedAlways, .authorizedWhenInUse: return "granted"
    case .notDetermined: return "undetermined"
    default: return "denied"
    }
  }

  func request() async -> String {
    guard permission == "undetermined" else { return permission }
    return await withCheckedContinuation { c in
      asked.append(c)
      manager.requestWhenInUseAuthorization()
    }
  }

  func position() async throws -> CLLocation {
    guard permission == "granted" else { throw CLError(.denied) }
    if let l = manager.location, l.timestamp.timeIntervalSinceNow > -60 { return l }
    return try await withCheckedThrowingContinuation { c in
      waiting.append(c)
      if waiting.count == 1 { manager.requestLocation() }
    }
  }

  private func finish(_ r: Result<CLLocation, Error>) {
    let w = waiting
    waiting = []
    for c in w { c.resume(with: r) }
  }

  nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
    Task { @MainActor in
      guard self.permission != "undetermined" else { return }
      let a = self.asked
      self.asked = []
      for c in a { c.resume(returning: self.permission) }
    }
  }
  nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
    guard let l = locations.last else { return }
    Task { @MainActor in self.finish(.success(l)) }
  }
  nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
    Task { @MainActor in self.finish(.failure(error)) }
  }
}
