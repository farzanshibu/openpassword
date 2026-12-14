// OpenPassword AutoFill (credential provider extension).
//
// Every fill needs user presence (Face ID / Touch ID / passcode): the index is encrypted to a Keychain key whose
// private half has the .userPresence access control, so nothing can be decrypted without it — not even QuickType
// fills, which return userInteractionRequired and come back through prepareInterfaceToProvideCredential.
// New passkeys and saved passwords are queued (encrypted to the app's inbound key) for the app to save to the vault
// the next time it's unlocked; a copy encrypted to the unlock key lets a new passkey sign in before that.
import AuthenticationServices
import LocalAuthentication
import SwiftUI

final class CredentialProviderViewController: ASCredentialProviderViewController {
  private let model = AutofillModel()

  override func viewDidLoad() {
    super.viewDidLoad()
    model.vc = self
    let host = UIHostingController(rootView: AutofillView(model: model))
    addChild(host)
    host.view.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(host.view)
    NSLayoutConstraint.activate([
      host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
      host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
      host.view.topAnchor.constraint(equalTo: view.topAnchor),
      host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
    ])
    host.didMove(toParent: self)
  }

  // Face ID needs the extension's UI on screen: ask once it has appeared
  override func viewDidAppear(_ animated: Bool) {
    super.viewDidAppear(animated)
    model.viewVisible = true
    model.unlockIfPending()
  }

  // MARK: lists

  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
    model.start(.passwords(services: serviceIdentifiers, passkeys: nil))
  }

  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
    model.start(.passwords(services: serviceIdentifiers, passkeys: requestParameters))
  }

  @available(iOS 18.0, *)
  override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
    model.start(.oneTimeCodes(services: serviceIdentifiers))
  }

  @available(iOS 18.0, *)
  override func prepareInterfaceForUserChoosingTextToInsert() {
    model.start(.textToInsert)
  }

  // MARK: QuickType / direct requests

  override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
    // the index only opens with user presence
    extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
  }

  override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
    model.start(.provide(credentialRequest))
  }

  // MARK: passkey registration

  override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
    guard let req = registrationRequest as? ASPasskeyCredentialRequest else {
      extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.failed.rawValue))
      return
    }
    model.start(.register(req))
  }

  // MARK: save / generate passwords (iOS 26.2+)

  @available(iOS 26.2, *)
  override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
    extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
  }

  @available(iOS 26.2, *)
  override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
    model.start(.savePassword(service: savePasswordRequest.serviceIdentifier.identifier, user: savePasswordRequest.credential.user, password: savePasswordRequest.credential.password, title: savePasswordRequest.title))
  }

  @available(iOS 26.2, *)
  override func performWithoutUserInteraction(generatePasswordsRequest: ASGeneratePasswordsRequest) {
    let results = [ASGeneratedPassword(kind: .strong, value: OpwGenerator.strong(length: 20)), ASGeneratedPassword(kind: .alphanumeric, value: OpwGenerator.strong(length: 24).filter { $0.isLetter || $0.isNumber })]
    extensionContext.completeGeneratePasswordRequest(results: results, completionHandler: nil)
  }

  @available(iOS 26.2, *)
  override func prepareInterface(for generatePasswordsRequest: ASGeneratePasswordsRequest) {
    performWithoutUserInteraction(generatePasswordsRequest: generatePasswordsRequest)
  }

  // MARK: completion helpers used by the model

  func cancel(_ code: ASExtensionError.Code = .userCanceled) {
    extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
  }

  func complete(password user: String, _ password: String) {
    extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password), completionHandler: nil)
  }

  func complete(assertion: ASPasskeyAssertionCredential) {
    extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
  }

  func complete(registration: ASPasskeyRegistrationCredential) {
    extensionContext.completeRegistrationRequest(using: registration, completionHandler: nil)
  }

  func complete(code: String) {
    if #available(iOS 18.0, *) { extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil) }
  }

  func complete(text: String) {
    if #available(iOS 18.0, *) { extensionContext.completeRequest(withTextToInsert: text, completionHandler: nil) }
  }

  func completeSave() {
    if #available(iOS 26.2, *) { extensionContext.completeSavePasswordRequest(completionHandler: nil) }
  }
}

// MARK: - model

struct Candidate: Identifiable {
  let id: String
  let account: IndexMeta
  let entry: IndexEntry
  let secret: EntrySecret
  let quality: Int
}

struct PasskeyCandidate: Identifiable {
  var id: String { secret.credentialId }
  let accountName: String
  let title: String
  let secret: PasskeySecret
}

final class AutofillModel: ObservableObject {
  enum Mode {
    case passwords(services: [ASCredentialServiceIdentifier], passkeys: ASPasskeyCredentialRequestParameters?)
    case oneTimeCodes(services: [ASCredentialServiceIdentifier])
    case textToInsert
    case provide(ASCredentialRequest)
    case register(ASPasskeyCredentialRequest)
    case savePassword(service: String, user: String, password: String, title: String?)
  }
  enum Phase: Equatable { case idle, locked, unlocked, working, done(String), failed(String) }

  @Published var phase: Phase = .idle
  @Published var query = ""
  @Published var accounts: [AccountIndex] = []
  @Published var pending: [PendingPasskey] = []
  @Published var chosenAccount: String?
  var mode: Mode = .textToInsert
  var viewVisible = false
  private var unlockPending = false
  weak var vc: CredentialProviderViewController?
  private var context = LAContext()

  var serviceHosts: [String] {
    switch mode {
    case .passwords(let s, _), .oneTimeCodes(let s): return s.map(\.identifier)
    default: return []
    }
  }

  func start(_ mode: Mode) {
    self.mode = mode
    DispatchQueue.main.async {
      if !OpwIndex.hasAny {
        self.phase = .failed(L("Open OpenPassword, unlock it and turn on Settings → Autofill & Passkeys first."))
        return
      }
      self.phase = .locked
      self.unlockPending = true
      self.unlockIfPending()
    }
  }

  func unlockIfPending() {
    guard unlockPending, viewVisible, phase == .locked else { return }
    unlockPending = false
    unlock()
  }

  func unlock() {
    context = LAContext()
    context.localizedCancelTitle = L("Cancel")
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: L("Unlock OpenPassword")) { ok, error in
      DispatchQueue.main.async {
        guard ok else {
          if let e = error as? LAError, [.userCancel, .appCancel, .systemCancel, .notInteractive].contains(e.code) { self.phase = .locked } else { self.phase = .failed(error?.localizedDescription ?? L("Couldn't unlock.")) }
          return
        }
        do {
          let r = try OpwIndex.readAll(context: self.context)
          self.accounts = r.accounts
          self.pending = r.pending
          self.chosenAccount = r.accounts.first?.meta.accountId
          self.phase = .unlocked
          self.afterUnlock()
        } catch {
          self.phase = .failed(error.localizedDescription)
        }
      }
    }
  }

  private func afterUnlock() {
    // the system sheet already asked "Save a passkey / password to OpenPassword?": with one account there's nothing
    // more to choose, so finish right away
    if accounts.count == 1 {
      if case .register = mode { register(); return }
      if case .savePassword = mode { savePassword(); return }
    }
    // the site named exactly which credential it wants (allowCredentials) and it's one of ours: use it
    if case .passwords(_, let params?) = mode, !params.allowedCredentials.isEmpty {
      let candidates = passkeysForRequest()
      if candidates.count == 1 { choosePasskey(candidates[0]); return }
    }
    guard case .provide(let req) = mode else { return }
    let record = req.credentialIdentity.recordIdentifier ?? ""
    let parts = record.split(separator: "|").map(String.init)
    if let pk = req as? ASPasskeyCredentialRequest, let ident = req.credentialIdentity as? ASPasskeyCredentialIdentity {
      let cid = ident.credentialID.base64url
      if let p = allPasskeys(rp: ident.relyingPartyIdentifier).first(where: { $0.secret.credentialId == cid }) {
        assert(p.secret, clientDataHash: pk.clientDataHash)
      } else { phase = .failed(L("This passkey is no longer in OpenPassword.")) }
      return
    }
    guard parts.count >= 3, let c = candidate(account: parts[0], item: parts[1]) else {
      phase = .failed(L("This item is no longer in OpenPassword."))
      return
    }
    if parts[2] == "otp" {
      if let otp = c.secret.otp, let code = OpwTotp.code(otp) { filled(c, "otp"); vc?.complete(code: code.code) } else { phase = .failed(L("No one-time password.")) }
    } else {
      filled(c, "password")
      vc?.complete(password: c.entry.username, c.secret.password ?? "")
    }
  }

  /// Item usage for the account's reports ("fill", ids and the kind of field only): queued for the app, which sends it
  /// to the server the next time it's unlocked (docs/vault-permissions.md, rule 11).
  func filled(_ c: Candidate, _ field: String) {
    try? OpwIndex.queueInbound(["type": "usage", "accountId": c.account.accountId, "itemId": c.entry.id, "vaultId": c.entry.vaultId, "action": "fill", "field": field, "at": Int(Date().timeIntervalSince1970 * 1000)])
  }

  func candidate(account: String, item: String) -> Candidate? {
    guard let a = accounts.first(where: { $0.meta.accountId == account }), let e = a.meta.entries.first(where: { $0.id == item }) else { return nil }
    return Candidate(id: "\(account)|\(item)", account: a.meta, entry: e, secret: a.secrets.entries[item] ?? EntrySecret(), quality: 0)
  }

  /// "Sign in with Google" reminders for the sites being filled (iOS can't fill these; it's information only).
  func signInReminders() -> [(title: String, method: IndexSignIn)] {
    var out: [(String, IndexSignIn)] = []
    for a in accounts {
      for e in a.meta.entries where e.type == "login" {
        let q = serviceHosts.map { OpwMatch.quality(e, service: $0) }.max() ?? 0
        if q > 0 { for m in e.signIn ?? [] { out.append((e.title, m)) } }
      }
    }
    return out
  }

  /// Logins (best match first) for the services the system asked about; `onlyMatches` hides the rest.
  func logins(requireOtp: Bool = false) -> [Candidate] {
    var out: [Candidate] = []
    for a in accounts {
      for e in a.meta.entries where e.type == "login" && (requireOtp ? e.hasOtp : e.hasPassword) {
        let q = serviceHosts.map { OpwMatch.quality(e, service: $0) }.max() ?? 0
        out.append(Candidate(id: "\(a.meta.accountId)|\(e.id)", account: a.meta, entry: e, secret: a.secrets.entries[e.id] ?? EntrySecret(), quality: q))
      }
    }
    let ql = query.lowercased()
    return out
      .filter { ql.isEmpty || $0.entry.title.lowercased().contains(ql) || $0.entry.username.lowercased().contains(ql) || $0.entry.urls.contains { $0.url.lowercased().contains(ql) } }
      .sorted { ($0.quality, $1.entry.title) > ($1.quality, $0.entry.title) }
  }

  func others(_ type: String) -> [Candidate] {
    accounts.flatMap { a in
      a.meta.entries.filter { $0.type == type }.map { Candidate(id: "\(a.meta.accountId)|\($0.id)", account: a.meta, entry: $0, secret: a.secrets.entries[$0.id] ?? EntrySecret(), quality: 0) }
    }
  }

  func allPasskeys(rp: String) -> [PasskeyCandidate] {
    var out: [PasskeyCandidate] = []
    for a in accounts {
      for e in a.meta.entries {
        for p in a.secrets.entries[e.id]?.passkeys ?? [] where p.rpId == rp {
          out.append(PasskeyCandidate(accountName: a.meta.accountName, title: e.title, secret: p))
        }
      }
    }
    for p in pending where p.rpId == rp && !out.contains(where: { $0.secret.credentialId == p.secret.credentialId }) {
      out.append(PasskeyCandidate(accountName: L("Not yet saved"), title: p.rpName, secret: p.secret))
    }
    return out
  }

  func passkeysForRequest() -> [PasskeyCandidate] {
    guard case .passwords(_, let params?) = mode else { return [] }
    let allowed = Set(params.allowedCredentials.map { $0.base64url })
    return allPasskeys(rp: params.relyingPartyIdentifier).filter { allowed.isEmpty || allowed.contains($0.secret.credentialId) }
  }

  func assert(_ p: PasskeySecret, clientDataHash: Data) {
    do {
      let a = try OpwWebAuthn.assert(p, clientDataHash: clientDataHash)
      guard let uh = Data(base64url: p.userHandle), let cid = Data(base64url: p.credentialId) else { throw OpwError.crypto("bad passkey") }
      vc?.complete(assertion: ASPasskeyAssertionCredential(userHandle: uh, relyingParty: p.rpId, signature: a.signature, clientDataHash: clientDataHash, authenticatorData: a.authenticatorData, credentialID: cid))
    } catch {
      phase = .failed(error.localizedDescription)
    }
  }

  func choosePasskey(_ p: PasskeyCandidate) {
    guard case .passwords(_, let params?) = mode else { return }
    assert(p.secret, clientDataHash: params.clientDataHash)
  }

  // MARK: registration

  var registration: ASPasskeyCredentialRequest? {
    if case .register(let r) = mode { return r }
    return nil
  }

  func register() {
    guard let req = registration, let ident = req.credentialIdentity as? ASPasskeyCredentialIdentity else { return }
    guard let accountId = chosenAccount ?? accounts.first?.meta.accountId else {
      phase = .failed(L("Turn on autofill in OpenPassword first."))
      return
    }
    if #available(iOS 18.0, *), let excluded = req.excludedCredentials, !excluded.isEmpty {
      let mine = Set(allPasskeys(rp: ident.relyingPartyIdentifier).map(\.secret.credentialId))
      if excluded.contains(where: { mine.contains($0.credentialID.base64url) }) {
        vc?.cancel(.matchedExcludedCredential)
        return
      }
    }
    if !req.supportedAlgorithms.isEmpty && !req.supportedAlgorithms.contains(.ES256) {
      phase = .failed(L("This site doesn't accept the passkey type OpenPassword creates (ES256)."))
      return
    }
    phase = .working
    let created = OpwWebAuthn.create(rpId: ident.relyingPartyIdentifier, userName: ident.userName, userHandle: ident.userHandle)
    let now = Date().timeIntervalSince1970 * 1000
    let origin = "https://\(ident.relyingPartyIdentifier)"
    let s = created.secret
    // the passkey as the vault stores it (packages/core PasskeyData)
    let passkey: [String: Any] = [
      "credentialId": s.credentialId, "rpId": s.rpId, "rpName": ident.relyingPartyIdentifier, "userHandle": s.userHandle,
      "userName": s.userName, "userDisplayName": "",
      "privateKeyJwk": ["kty": "EC", "crv": "P-256", "x": s.x, "y": s.y, "d": s.d],
      "publicKeyCose": created.publicKeyCose.base64url, "signCount": 0, "createdAt": now,
    ]
    do {
      try OpwIndex.queueInbound(["type": "passkey", "accountId": accountId, "origin": origin, "passkey": passkey])
      try OpwIndex.addPending(PendingPasskey(accountId: accountId, rpId: s.rpId, rpName: s.rpId, origin: origin, secret: s, userDisplayName: "", publicKeyCose: created.publicKeyCose.base64url, createdAt: now))
      let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: s.rpId, userName: s.userName, credentialID: created.credentialId, userHandle: ident.userHandle, recordIdentifier: "\(accountId)|pending|pk|\(s.credentialId)")
      ASCredentialIdentityStore.shared.saveCredentialIdentities([identity], completion: nil)
      vc?.complete(registration: ASPasskeyRegistrationCredential(relyingParty: s.rpId, clientDataHash: req.clientDataHash, credentialID: created.credentialId, attestationObject: created.attestationObject))
    } catch {
      phase = .failed(error.localizedDescription)
    }
  }

  // MARK: save password (iOS 26.2+)

  func savePassword() {
    guard case .savePassword(let service, let user, let password, let title) = mode else { return }
    let host = URLComponents(string: service.contains("://") ? service : "https://\(service)")?.host ?? service
    do {
      try OpwIndex.queueInbound(["type": "save", "kind": "login", "username": user, "password": password, "webDomain": host, "title": title ?? host, "source": "ios-extension", "accountId": chosenAccount ?? ""])
      vc?.completeSave()
    } catch {
      phase = .failed(error.localizedDescription)
    }
  }
}

// MARK: - views

struct AutofillView: View {
  @ObservedObject var model: AutofillModel

  var body: some View {
    NavigationStack {
      content
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .cancellationAction) { Button(L("Cancel")) { model.vc?.cancel() } }
        }
    }
  }

  var title: String {
    switch model.mode {
    case .register: return L("Save Passkey")
    case .oneTimeCodes: return L("Verification Codes")
    case .textToInsert: return L("Insert from OpenPassword")
    case .savePassword: return L("Save Password")
    default: return "OpenPassword"
    }
  }

  @ViewBuilder var content: some View {
    switch model.phase {
    case .idle, .working:
      ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
    case .locked:
      VStack(spacing: 18) {
        Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(.tint)
        Text(L("OpenPassword is locked")).font(.title3.weight(.semibold))
        Button { model.unlock() } label: { Label(L("Unlock"), systemImage: "faceid").frame(maxWidth: 240) }.buttonStyle(.borderedProminent).controlSize(.large)
      }.frame(maxWidth: .infinity, maxHeight: .infinity)
    case .failed(let msg), .done(let msg):
      VStack(spacing: 14) {
        Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 40)).foregroundStyle(.orange)
        Text(msg).multilineTextAlignment(.center).padding(.horizontal, 24)
        Button(L("Close")) { model.vc?.cancel() }.buttonStyle(.bordered)
      }.frame(maxWidth: .infinity, maxHeight: .infinity)
    case .unlocked:
      unlockedContent
    }
  }

  @ViewBuilder var unlockedContent: some View {
    switch model.mode {
    case .passwords:
      PasswordList(model: model)
    case .oneTimeCodes:
      OtpList(model: model)
    case .textToInsert:
      TextInsertList(model: model)
    case .register(let req):
      RegisterView(model: model, request: req)
    case .savePassword(let service, let user, _, _):
      SaveView(model: model, service: service, user: user)
    case .provide:
      ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
    }
  }
}

struct EntryRow: View {
  let title: String
  let subtitle: String
  let systemImage: String
  var body: some View {
    HStack(spacing: 12) {
      Image(systemName: systemImage).font(.system(size: 17, weight: .semibold)).foregroundStyle(.white)
        .frame(width: 34, height: 34).background(RoundedRectangle(cornerRadius: 8).fill(Color.accentColor))
      VStack(alignment: .leading, spacing: 2) {
        Text(title).font(.body.weight(.medium)).lineLimit(1)
        if !subtitle.isEmpty { Text(subtitle).font(.subheadline).foregroundStyle(.secondary).lineLimit(1) }
      }
    }
  }
}

struct PasswordList: View {
  @ObservedObject var model: AutofillModel
  var body: some View {
    let items = model.logins()
    let suggested = items.filter { $0.quality > 0 }
    let passkeys = model.passkeysForRequest()
    List {
      if !passkeys.isEmpty {
        Section(L("Passkeys")) {
          ForEach(passkeys) { p in
            Button { model.choosePasskey(p) } label: { EntryRow(title: p.secret.userName, subtitle: "\(p.title) · \(p.secret.rpId)", systemImage: "person.badge.key.fill") }
              .accessibilityIdentifier("passkey-\(p.secret.userName)")
          }
        }
      }
      if !suggested.isEmpty && model.query.isEmpty {
        Section(L("Suggested")) { rows(suggested) }
      }
      let reminders = model.signInReminders()
      if !reminders.isEmpty && model.query.isEmpty {
        Section {
          ForEach(Array(reminders.enumerated()), id: \.offset) { _, r in
            EntryRow(title: L("Sign in with %@", r.method.name), subtitle: r.method.account.isEmpty ? r.title : "\(r.title) · \(r.method.account)", systemImage: "person.crop.circle.badge.checkmark")
          }
        } header: { Text(L("You sign in to this site with")) } footer: { Text(L("Use that button on the site; there's no password to fill.")) }
      }
      Section(model.query.isEmpty ? L("All Logins") : L("Results")) { rows(model.query.isEmpty ? items.filter { $0.quality == 0 } : items) }
    }
    .searchable(text: $model.query, prompt: L("Search logins"))
  }

  func rows(_ list: [Candidate]) -> some View {
    ForEach(list) { c in
      Button { model.filled(c, "password"); model.vc?.complete(password: c.entry.username, c.secret.password ?? "") } label: {
        EntryRow(title: c.entry.title, subtitle: c.entry.username, systemImage: "key.fill")
      }.accessibilityIdentifier("login-\(c.entry.title)")
    }
  }
}

struct OtpList: View {
  @ObservedObject var model: AutofillModel
  var body: some View {
    List {
      ForEach(model.logins(requireOtp: true)) { c in
        Button {
          if let otp = c.secret.otp, let code = OpwTotp.code(otp) { model.filled(c, "otp"); model.vc?.complete(code: code.code) }
        } label: {
          EntryRow(title: c.entry.title, subtitle: c.entry.username, systemImage: "clock.badge.checkmark.fill")
        }
      }
    }.searchable(text: $model.query)
  }
}

/// iOS 18 "text to insert": any single value — card details, address lines, usernames, passwords, codes.
struct TextInsertList: View {
  @ObservedObject var model: AutofillModel
  var body: some View {
    List {
      ForEach(model.others("card")) { c in
        if let card = c.secret.card {
          Section(c.entry.title) {
            value(c, "card", L("Card number"), card.number, "creditcard.fill")
            value(c, "card", L("Name on card"), card.holder, "person.fill")
            value(c, "card", L("Expiry"), card.expMonth.isEmpty ? "" : "\(card.expMonth)/\(card.expYear.suffix(2))", "calendar")
            value(c, "card", L("Security code"), card.cvv, "lock.fill")
          }
        }
      }
      ForEach(model.others("identity")) { c in
        if let i = c.secret.identity {
          Section(c.entry.title) {
            value(c, "other", L("Full name"), i.fullName, "person.fill")
            value(c, "other", L("Email"), i.email, "envelope.fill")
            value(c, "other", L("Phone"), i.phone, "phone.fill")
            value(c, "other", L("Street"), i.street, "house.fill")
            value(c, "other", L("City"), i.city, "building.2.fill")
            value(c, "other", L("Postcode"), i.zip, "number")
            value(c, "other", L("Address"), [i.street, [i.city, i.state, i.zip].filter { !$0.isEmpty }.joined(separator: " "), i.country].filter { !$0.isEmpty }.joined(separator: ", "), "map.fill")
          }
        }
      }
      // one section per login with a row for each value (inserting a password or code is filling: allowed even in
      // "fill only" vaults; values are never displayed)
      ForEach(model.logins()) { c in
        Section {
          if !c.entry.username.isEmpty {
            insertRow(L("Username"), c.entry.username, "person.fill") { model.filled(c, "username"); model.vc?.complete(text: c.entry.username) }
              .accessibilityIdentifier("insert-username-\(c.entry.title)")
          }
          if let p = c.secret.password {
            insertRow(L("Password"), "••••••••", "key.fill") { model.filled(c, "password"); model.vc?.complete(text: p) }
              .accessibilityIdentifier("insert-password-\(c.entry.title)")
          }
          if let otp = c.secret.otp, let code = OpwTotp.code(otp) {
            insertRow(L("One-time code"), L("%@ s", "\(code.remaining)"), "clock.fill") { model.filled(c, "otp"); model.vc?.complete(text: code.code) }
              .accessibilityIdentifier("insert-otp-\(c.entry.title)")
          }
        } header: {
          Text(c.entry.title)
        }
      }
    }.searchable(text: $model.query)
  }

  func insertRow(_ label: String, _ detail: String, _ icon: String, action: @escaping () -> Void) -> some View {
    Button(action: action) {
      HStack {
        Label(label, systemImage: icon)
        Spacer()
        Text(detail).foregroundStyle(.secondary).lineLimit(1)
      }
    }
  }

  @ViewBuilder func value(_ c: Candidate, _ field: String, _ label: String, _ v: String, _ icon: String) -> some View {
    if !v.isEmpty {
      Button { model.filled(c, field); model.vc?.complete(text: v) } label: {
        HStack {
          Label(label, systemImage: icon)
          Spacer()
          Text(label == L("Card number") ? "•••• \(v.suffix(4))" : label == L("Security code") ? "•••" : v).foregroundStyle(.secondary).lineLimit(1)
        }
      }
    }
  }
}

struct AccountPicker: View {
  @ObservedObject var model: AutofillModel
  var body: some View {
    if model.accounts.count > 1 {
      Picker(L("Account"), selection: $model.chosenAccount) {
        ForEach(model.accounts, id: \.meta.accountId) { a in Text("\(a.meta.accountName) (\(a.meta.email))").tag(Optional(a.meta.accountId)) }
      }
    }
  }
}

struct RegisterView: View {
  @ObservedObject var model: AutofillModel
  let request: ASPasskeyCredentialRequest
  var body: some View {
    let ident = request.credentialIdentity as? ASPasskeyCredentialIdentity
    Form {
      Section {
        VStack(alignment: .leading, spacing: 6) {
          Label(L("Save a passkey for %@", ident?.relyingPartyIdentifier ?? L("this site")), systemImage: "person.badge.key.fill").font(.headline)
          Text(ident?.userName ?? "").foregroundStyle(.secondary)
        }
      } footer: {
        Text(L("The passkey is stored in your OpenPassword vault and syncs to your other devices. Open OpenPassword to finish saving it to your vault."))
      }
      AccountPicker(model: model)
      Section {
        Button { model.register() } label: { Text(L("Save Passkey")).frame(maxWidth: .infinity).bold() }
          .accessibilityIdentifier("save-passkey")
      }
    }
  }
}

struct SaveView: View {
  @ObservedObject var model: AutofillModel
  let service: String
  let user: String
  var body: some View {
    Form {
      Section {
        Label(L("Save password for %@", service), systemImage: "key.fill").font(.headline)
        Text(user).foregroundStyle(.secondary)
      } footer: { Text(L("OpenPassword adds it to your vault the next time you open the app.")) }
      AccountPicker(model: model)
      Section { Button { model.savePassword() } label: { Text(L("Save")).frame(maxWidth: .infinity).bold() } }
    }
  }
}
