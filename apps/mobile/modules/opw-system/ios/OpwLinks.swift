import CoreSpotlight
import ExpoModulesCore
import UIKit
import UserNotifications

/// Where the app should go because of a Spotlight result, an App Intent or a notification, kept until JavaScript is
/// running to ask for it. Only ever an openpassword:// link: it names a screen or an item, never a secret, and the
/// app opens it after it has been unlocked (src/lib/links.ts).
public enum OpwLinks {
  nonisolated(unsafe) private static var pending: String?
  nonisolated(unsafe) static var listener: (() -> Void)?
  private static let lock = NSLock()

  public static func post(_ link: String) {
    lock.withLock { pending = link }
    listener?()
  }

  static func take() -> String? {
    lock.withLock {
      defer { pending = nil }
      return pending
    }
  }
}

public class OpwSystemDelegate: ExpoAppDelegateSubscriber, UNUserNotificationCenterDelegate {
  public func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
    UNUserNotificationCenter.current().delegate = self
    OpwWatchLink.shared.activate()
    return false
  }

  public func application(_ application: UIApplication, continue userActivity: NSUserActivity, restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void) -> Bool {
    guard userActivity.activityType == CSSearchableItemActionType,
      let id = userActivity.userInfo?[CSSearchableItemActivityIdentifier] as? String, let link = OpwSpotlight.link(id)
    else {
      restorationHandler(nil)
      return false
    }
    OpwLinks.post(link)
    restorationHandler(nil)
    return true
  }

  public func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
    [.banner, .list]
  }

  public func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
    if let link = response.notification.request.content.userInfo["link"] as? String { OpwLinks.post(link) }
  }
}
