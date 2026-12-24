// App Intents for Siri, Spotlight and the Shortcuts app. Copied into the app target by modules/opw-system/plugin (edit
// it there). They only open the app at a screen: it stays locked until the person unlocks it, and nothing from the
// vault is ever returned to Siri or a shortcut.
import AppIntents
import Foundation
internal import OpwSystem

private func open(_ host: String, _ query: [String: String] = [:]) {
  var c = URLComponents()
  c.scheme = "openpassword"
  c.host = host
  if !query.isEmpty { c.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) } }
  if let link = c.string { OpwLinks.post(link) }
}

struct OpwSearchIntent: AppIntent {
  static let title: LocalizedStringResource = "Search OpenPassword"
  static let description = IntentDescription("Opens OpenPassword and searches your items after you unlock it.")
  static let openAppWhenRun = true

  @Parameter(title: "Search for", requestValueDialog: "What do you want to search for?")
  var query: String

  static var parameterSummary: some ParameterSummary { Summary("Search OpenPassword for \(\.$query)") }

  @MainActor func perform() async throws -> some IntentResult {
    open("search", ["q": query])
    return .result()
  }
}

/// "Search OpenPassword for …" said to Siri, or typed in Spotlight
@available(iOS 17.2, *)
struct OpwInAppSearchIntent: ShowInAppSearchResultsIntent {
  static let title: LocalizedStringResource = "Search in OpenPassword"
  static let searchScopes: [StringSearchScope] = [.general]

  @Parameter(title: "Search for")
  var criteria: StringSearchCriteria

  @MainActor func perform() async throws -> some IntentResult {
    open("search", ["q": criteria.term])
    return .result()
  }
}

struct OpwNewLoginIntent: AppIntent {
  static let title: LocalizedStringResource = "New Login"
  static let description = IntentDescription("Opens OpenPassword to add a login.")
  static let openAppWhenRun = true

  @MainActor func perform() async throws -> some IntentResult {
    open("new", ["category": "LOGIN"])
    return .result()
  }
}

struct OpwNewNoteIntent: AppIntent {
  static let title: LocalizedStringResource = "New Secure Note"
  static let description = IntentDescription("Opens OpenPassword to add a secure note.")
  static let openAppWhenRun = true

  @MainActor func perform() async throws -> some IntentResult {
    open("new", ["category": "SECURE_NOTE"])
    return .result()
  }
}

struct OpwGeneratorIntent: AppIntent {
  static let title: LocalizedStringResource = "Open Password Generator"
  static let description = IntentDescription("Opens OpenPassword's password generator.")
  static let openAppWhenRun = true

  @MainActor func perform() async throws -> some IntentResult {
    open("generator")
    return .result()
  }
}

struct OpwShortcuts: AppShortcutsProvider {
  static var appShortcuts: [AppShortcut] {
    AppShortcut(intent: OpwSearchIntent(), phrases: ["Search \(.applicationName)", "Find something in \(.applicationName)"], shortTitle: "Search", systemImageName: "magnifyingglass")
    AppShortcut(intent: OpwNewLoginIntent(), phrases: ["New login in \(.applicationName)", "Add a login to \(.applicationName)"], shortTitle: "New Login", systemImageName: "key.fill")
    AppShortcut(intent: OpwNewNoteIntent(), phrases: ["New secure note in \(.applicationName)"], shortTitle: "New Secure Note", systemImageName: "note.text")
    AppShortcut(intent: OpwGeneratorIntent(), phrases: ["Open the password generator in \(.applicationName)", "Generate a password with \(.applicationName)"], shortTitle: "Password Generator", systemImageName: "wand.and.stars")
  }
}
