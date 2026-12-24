import CoreSpotlight
import UniformTypeIdentifiers

/// Item titles and user names in Spotlight, for people who turned it on. The index has the "complete" protection
/// class: it's encrypted while the iPhone is locked and never leaves it. Entries expire by themselves after a month
/// (the system's default), so an app that's never opened again doesn't leave them behind.
enum OpwSpotlight {
  private static let index = CSSearchableIndex(name: "openpassword", protectionClass: .complete)

  static func set(accountId: String, entries: [(id: String, title: String, detail: String)]) async throws {
    try await index.deleteSearchableItems(withDomainIdentifiers: [accountId])
    let items = entries.map { e in
      let a = CSSearchableItemAttributeSet(contentType: .content)
      a.title = e.title
      a.contentDescription = e.detail.isEmpty ? nil : e.detail
      return CSSearchableItem(uniqueIdentifier: "\(accountId)|\(e.id)", domainIdentifier: accountId, attributeSet: a)
    }
    if !items.isEmpty { try await index.indexSearchableItems(items) }
  }

  static func clear(accountId: String?) async throws {
    if let accountId { try await index.deleteSearchableItems(withDomainIdentifiers: [accountId]) } else { try await index.deleteAllSearchableItems() }
  }

  /// "<account>|<item>" → the link that opens it
  static func link(_ identifier: String) -> String? {
    let parts = identifier.split(separator: "|").map(String.init)
    guard parts.count == 2 else { return nil }
    return itemLink(account: parts[0], item: parts[1])
  }

  static func itemLink(account: String, item: String) -> String? {
    var c = URLComponents()
    c.scheme = "openpassword"
    c.host = "item"
    c.queryItems = [URLQueryItem(name: "account", value: account), URLQueryItem(name: "id", value: item)]
    return c.string
  }
}
