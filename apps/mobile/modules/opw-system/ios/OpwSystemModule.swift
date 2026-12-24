import CoreLocation
import ExpoModulesCore

struct SpotlightEntry: Record {
  @Field var id: String = ""
  @Field var title: String = ""
  @Field var detail: String = ""
}

struct AlertEntry: Record {
  @Field var id: String = ""
  @Field var at: Double = 0
  @Field var title: String = ""
  @Field var body: String = ""
  @Field var link: String = ""
}

/// System integrations beside AutoFill: Spotlight, one-shot location, expiry notifications, the Apple Watch app, and
/// the links they open the app with.
public class OpwSystemModule: Module {
  public func definition() -> ModuleDefinition {
    Name("OpwSystem")

    Events("onLink", "onWatch")

    // no OnDestroy: when JavaScript reloads, the new module is created before the old one goes, and would lose these
    OnCreate {
      OpwLinks.listener = { [weak self] in self?.sendEvent("onLink") }
      OpwWatchLink.listener = { [weak self] in self?.sendEvent("onWatch") }
    }

    AsyncFunction("takeLink") { () -> String? in OpwLinks.take() }

    AsyncFunction("spotlightSet") { (accountId: String, entries: [SpotlightEntry]) in
      try await OpwSpotlight.set(accountId: accountId, entries: entries.map { ($0.id, $0.title, $0.detail) })
    }
    AsyncFunction("spotlightClear") { (accountId: String?) in
      try await OpwSpotlight.clear(accountId: accountId)
    }

    AsyncFunction("locationPermission") { () -> String in await OpwLocation.shared.permission }
    AsyncFunction("requestLocation") { () -> String in await OpwLocation.shared.request() }
    AsyncFunction("position") { () -> [String: Double] in
      let c = try await OpwLocation.shared.position().coordinate
      return ["lat": c.latitude, "lng": c.longitude]
    }

    AsyncFunction("notificationPermission") { () -> String in await OpwAlerts.permission() }
    AsyncFunction("requestNotifications") { () -> String in await OpwAlerts.request() }
    AsyncFunction("setAlerts") { (accountId: String, entries: [AlertEntry]) in
      try await OpwAlerts.set(accountId: accountId, entries.map { ($0.id, $0.at, $0.title, $0.body, $0.link) })
    }

    AsyncFunction("watchStatus") { () -> [String: Bool] in OpwWatchLink.shared.status }
    AsyncFunction("watchSend") { (json: String) in try OpwWatchLink.shared.send(json) }
    AsyncFunction("watchWipe") { try OpwWatchLink.shared.wipe() }
  }
}
