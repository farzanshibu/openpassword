import SwiftUI

@main
struct OpwWatchApp: App {
  @StateObject private var model = WatchModel()
  @Environment(\.scenePhase) private var scene

  var body: some Scene {
    WindowGroup {
      ItemsView()
        .environmentObject(model)
        // wrist down or another app: nothing decrypted stays in memory
        .onChange(of: scene, initial: true) { _, now in now == .active ? model.show() : model.hide() }
    }
  }
}

struct ItemsView: View {
  @EnvironmentObject var model: WatchModel

  var body: some View {
    NavigationStack {
      Group {
        switch model.phase {
        case .noPasscode:
          Message(icon: "lock.trianglebadge.exclamationmark", title: "Set a passcode", text: "OpenPassword keeps items on your watch only while it has a passcode. Set one in Settings → Passcode.")
        case .waiting:
          Message(icon: "iphone.and.arrow.forward", title: "No items yet", text: "On your iPhone, open OpenPassword, turn on Settings → Apple Watch and choose “Show on Apple Watch” in an item.")
        case .ready: list
        }
      }
      .navigationTitle("OpenPassword")
      // ids only: an open item is looked up again after the wrist was down
      .navigationDestination(for: String.self) { ItemView(id: $0) }
    }
  }

  private var list: some View {
    List {
      if model.items.contains(where: { !$0.places.isEmpty }) {
        Section("Nearby") {
          ForEach(model.nearby, id: \.item.id) { n in ItemRow(item: n.item, detail: n.place.name) }
          if model.nearby.isEmpty {
            Button { model.findNearby() } label: { Label(model.here == nil ? "Find Nearby Items" : "Nothing nearby. Look again", systemImage: "location") }
          }
          if model.locationDenied { Text("Allow location access in the watch's Settings → Privacy.").font(.footnote).foregroundStyle(.secondary) }
        }
      }
      Section { ForEach(model.items) { ItemRow(item: $0, detail: $0.subtitle) } }
    }
  }
}

private struct ItemRow: View {
  let item: WatchItem
  let detail: String

  var body: some View {
    NavigationLink(value: item.id) {
      HStack {
        Image(systemName: symbol(item.category)).foregroundStyle(.tint).frame(width: 24)
        VStack(alignment: .leading) {
          Text(verbatim: item.title).lineLimit(1)
          if !detail.isEmpty { Text(verbatim: detail).font(.footnote).foregroundStyle(.secondary).lineLimit(1) }
        }
      }
    }
  }
}

func symbol(_ category: String) -> String {
  switch category {
  case "LOGIN", "PASSWORD": return "key.fill"
  case "CREDIT_CARD", "BANK_ACCOUNT": return "creditcard.fill"
  case "SECURE_NOTE": return "note.text"
  case "WIRELESS_ROUTER": return "wifi"
  case "IDENTITY", "PASSPORT", "DRIVER_LICENSE", "MEMBERSHIP": return "person.text.rectangle.fill"
  default: return "lock.fill"
  }
}

struct Message: View {
  let icon: String
  let title: LocalizedStringKey
  let text: LocalizedStringKey

  var body: some View {
    ScrollView {
      VStack(spacing: 8) {
        Image(systemName: icon).font(.title).foregroundStyle(.tint)
        Text(title).font(.headline)
        Text(text).font(.footnote).foregroundStyle(.secondary)
      }
      .multilineTextAlignment(.center)
    }
  }
}

struct ItemView: View {
  @EnvironmentObject var model: WatchModel
  let id: String

  var body: some View {
    if let item = model.items.first(where: { $0.id == id }) {
      List(item.fields) { FieldView(field: $0) }.navigationTitle(Text(verbatim: item.title))
    } else {
      Image(systemName: "lock.fill").font(.title).foregroundStyle(.secondary)
    }
  }
}

struct FieldView: View {
  let field: WatchField
  @State private var shown = false
  @Environment(\.scenePhase) private var scene

  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(verbatim: field.label).font(.caption2).foregroundStyle(.secondary)
      if field.type == "otp" {
        OtpView(uri: field.value)
      } else {
        Button { shown.toggle() } label: {
          Text(verbatim: field.type == "concealed" && !shown ? "••••••••" : field.value)
            .font(field.type == "concealed" ? .body.monospaced() : .body)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .buttonStyle(.plain)
        .disabled(field.type != "concealed")
        .accessibilityHint(field.type == "concealed" ? Text(shown ? "Conceal" : "Reveal") : Text(verbatim: ""))
        if field.type != "concealed" || shown {
          NavigationLink { LargeType(text: field.value) } label: { Label("Large Type", systemImage: "textformat.size").font(.footnote) }
        }
      }
    }
    .privacySensitive()
    .onChange(of: scene) { _, now in if now != .active { shown = false } }
  }
}

/// The code is worked out here, from the secret: the iPhone doesn't have to be near.
struct OtpView: View {
  let uri: String

  var body: some View {
    TimelineView(.periodic(from: .now, by: 1)) { t in
      if let c = OpwTotp.code(uri, at: t.date) {
        HStack {
          Text(verbatim: grouped(c.code)).font(.title2.monospacedDigit().bold()).minimumScaleFactor(0.6).lineLimit(1)
          Spacer()
          Text(verbatim: "\(c.remaining)").font(.footnote.monospacedDigit()).foregroundStyle(c.remaining <= 5 ? .red : .secondary)
        }
      } else {
        Text("Invalid one-time password")
      }
    }
  }

  private func grouped(_ s: String) -> String { s.count == 6 || s.count == 8 ? "\(s.prefix(s.count / 2)) \(s.suffix(s.count / 2))" : s }
}

/// Big characters, a few per line, with digits and symbols in their own colours like on the iPhone.
struct LargeType: View {
  let text: String
  @Environment(\.scenePhase) private var scene
  @Environment(\.dismiss) private var dismiss

  var body: some View {
    ScrollView {
      LazyVGrid(columns: [GridItem(.adaptive(minimum: 28))], spacing: 6) {
        ForEach(Array(text.enumerated()), id: \.offset) { i, ch in
          VStack(spacing: 0) {
            Text(verbatim: ch == " " ? "␣" : String(ch)).font(.system(size: 28, weight: .semibold, design: .monospaced))
              .foregroundStyle(ch.isNumber ? Color.accentColor : ch.isLetter || ch == " " ? .primary : .red)
            Text(verbatim: "\(i + 1)").font(.system(size: 9)).foregroundStyle(.secondary)
          }
        }
      }
    }
    .privacySensitive()
    .onChange(of: scene) { _, now in if now != .active { dismiss() } }
  }
}
