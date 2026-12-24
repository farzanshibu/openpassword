import Foundation
import UserNotifications

/// Local notifications for items that are about to expire. JavaScript decides what they say (src/lib/expiry.ts): an
/// item's title only when the person allowed it.
enum OpwAlerts {
  static func permission() async -> String {
    switch await UNUserNotificationCenter.current().notificationSettings().authorizationStatus {
    case .notDetermined: return "undetermined"
    case .denied: return "denied"
    default: return "granted"
    }
  }

  static func request() async -> String {
    _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
    return await permission()
  }

  /// Identifiers start with "<account>|": another account's notifications stay.
  static func set(accountId: String, _ entries: [(id: String, at: Double, title: String, body: String, link: String)]) async throws {
    let center = UNUserNotificationCenter.current()
    let prefix = "\(accountId)|"
    center.removePendingNotificationRequests(withIdentifiers: await center.pendingNotificationRequests().map(\.identifier).filter { $0.hasPrefix(prefix) })
    if entries.isEmpty {
      center.removeDeliveredNotifications(withIdentifiers: await center.deliveredNotifications().map(\.request.identifier).filter { $0.hasPrefix(prefix) })
    }
    for e in entries {
      let c = UNMutableNotificationContent()
      c.title = e.title
      c.body = e.body
      c.sound = .default
      c.userInfo = ["link": e.link]
      let when = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: Date(timeIntervalSince1970: e.at / 1000))
      try await center.add(UNNotificationRequest(identifier: prefix + e.id, content: c, trigger: UNCalendarNotificationTrigger(dateMatching: when, repeats: false)))
    }
  }
}
