// OpenPassword AutoFill (credential provider extension).
//
// Every fill needs user presence (Face ID / Touch ID / passcode): the index is encrypted to a Keychain key whose
// private half has the .userPresence access control, so nothing can be decrypted without it — not even QuickType
// fills, which return userInteractionRequired and come back through prepareInterfaceToProvideCredential.
// New passkeys and saved passwords are queued (encrypted to the app's inbound key) for the app to save to the vault
// the next time it's unlocked; a copy encrypted to the unlock key lets a new passkey sign in / a new password be
// filled before that.
//
// Saving passwords (iOS 26.2+, SupportsSavePasswordCredentials): queuing only needs the two public keys, so a save
// never needs Face ID. The system sends three kinds of save event:
//   generatedPasswordFilled  a password OpenPassword generated was filled into a form not submitted yet: kept silently
//                            (no UI allowed) so it can't be lost; the app asks about it if no submit follows
//   userInitiated            the person chose to save: saved silently (with one account and a user name)
//   formDidDisappear         a form was submitted without the system asking: OpenPassword shows its own "Save
//                            password?" sheet — unless the password is one it filled itself in the last 15 minutes
//                            (nothing to save) or one it generated for this form (saved silently)
// Later events of the same form (sessionID) replace earlier ones in the queue.
import AuthenticationServices
import CryptoKit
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
    let s = SaveInfo(savePasswordRequest)
    guard !s.password.isEmpty else { return cancel(.failed) }
    // filled by OpenPassword a moment ago and unchanged: it's saved already
    if OpwRecentFills.contains(service: s.service, user: s.user, password: s.password) { return completeSave() }
    guard OpwIndex.hasAny else {
      // not set up: explain it when the person asked to save, otherwise stay out of the way
      return cancel(s.event == .userInitiated ? .userInteractionRequired : .failed)
    }
    if s.event == .generatedPasswordFilled { return save(s, user: s.user, accountId: "", confirmed: false) }
    // the person chose to save, or submitted the form OpenPassword generated this password for
    let decided = s.event == .userInitiated || OpwIndex.wasGenerated(token: s.token, password: s.password)
    if decided && OpwIndex.accountCount == 1 && !s.user.isEmpty { return save(s, user: s.user, accountId: "", confirmed: true) }
    // submitted without a prompt (a new password or a changed one?), no user name, or several accounts: ask
    cancel(.userInteractionRequired)
  }

  @available(iOS 26.2, *)
  override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
    let s = SaveInfo(savePasswordRequest)
    // a generated password in a form that isn't submitted: nothing to ask (and nothing would reach the form)
    if s.event == .generatedPasswordFilled, OpwIndex.hasAny { return save(s, user: s.user, accountId: "", confirmed: false) }
    model.startSave(s)
  }

  @available(iOS 26.2, *)
  override func performWithoutUserInteraction(generatePasswordsRequest: ASGeneratePasswordsRequest) {
    let info = GenerateInfo(generatePasswordsRequest)
    let results = OpwGenerator.Kind.allCases.compactMap { kind in info.suggestion(kind).map { ASGeneratedPassword(kind: kind.system, value: $0) } }
    extensionContext.completeGeneratePasswordRequest(results: results.isEmpty ? [ASGeneratedPassword(kind: .strong, value: OpwGenerator.strong())] : results, completionHandler: nil)
  }

  @available(iOS 26.2, *)
  override func prepareInterface(for generatePasswordsRequest: ASGeneratePasswordsRequest) {
    model.startGenerate(GenerateInfo(generatePasswordsRequest))
  }

  /// queue + fill copy + QuickType suggestion, then tell the system it's saved
  func save(_ s: SaveInfo, user: String, accountId: String, confirmed: Bool) {
    do {
      try OpwSaveQueue.save(s, user: user, accountId: accountId, confirmed: confirmed) { [weak self] in self?.completeSave() }
    } catch {
      NSLog("OpenPassword: couldn't queue a saved password: %@", String(describing: error))
      cancel(.failed)
    }
  }

  // MARK: completion helpers used by the model

  func cancel(_ code: ASExtensionError.Code = .userCanceled) {
    extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
  }

  /// `service`: the site or app it was filled for ("app:<App ID>" for an app), remembered for 15 minutes so that
  /// submitting the form doesn't offer to save the same password again
  func complete(password user: String, _ password: String, service: String?) {
    if let service { OpwRecentFills.note(service: service, user: user, password: password) }
    extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password), completionHandler: nil)
  }

  func completeGenerated(kind: OpwGenerator.Kind, value: String) {
    if #available(iOS 26.2, *) {
      extensionContext.completeGeneratePasswordRequest(results: [ASGeneratedPassword(kind: kind.system, value: value)], completionHandler: nil)
    }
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

// MARK: - save / generate requests as plain data (the system's classes are iOS 26.2+)

struct SaveInfo {
  enum Event: String { case userInitiated, formDidDisappear, generatedPasswordFilled }
  /// website host; "" when it was an app without a website
  var host = ""
  var scheme = "https"
  /// iOS App ID ("<TEAMID>.<bundle id>") for an app without a website
  var app: String?
  /// the site or app as the system names it
  var display = ""
  var user = ""
  var password = ""
  var title: String?
  var session = ""
  var event = Event.formDidDisappear

  var token: String { PendingPassword.token(session: session) }
  /// key for OpwRecentFills
  var service: String { app.map { "app:\($0)" } ?? host }
}

extension SaveInfo {
  @available(iOS 26.2, *)
  init(_ r: ASSavePasswordRequest) {
    let sid = r.serviceIdentifier
    switch sid.type {
    case .app:
      app = sid.identifier
    case .URL:
      let u = URLComponents(string: sid.identifier)
      host = u?.host?.lowercased() ?? sid.identifier.lowercased()
      if u?.scheme?.lowercased() == "http" { scheme = "http" }
    default:
      host = sid.identifier.lowercased()
    }
    if host.hasSuffix(".") { host.removeLast() }
    display = sid.displayName ?? (host.isEmpty ? sid.identifier : host)
    user = r.credential.user
    password = r.credential.password
    title = r.title
    session = r.sessionID
    switch r.event {
    case .userInitiated: event = .userInitiated
    case .generatedPasswordFilled: event = .generatedPasswordFilled
    default: event = .formDidDisappear
    }
  }
}

struct GenerateInfo {
  var display = ""
  /// the site's rules: Apple's quirks list, else the password field's / confirmation field's passwordrules
  var rules: OpwPasswordRules?

  func suggestion(_ kind: OpwGenerator.Kind, length: Int? = nil, words: Int = 4) -> String? {
    OpwGenerator.generate(kind, rules: rules, length: length, words: words)
  }
}

extension GenerateInfo {
  @available(iOS 26.2, *)
  init(_ r: ASGeneratePasswordsRequest) {
    let sid = r.serviceIdentifier
    display = sid.displayName ?? sid.identifier
    rules = OpwPasswordRules.parse(r.passwordRulesFromQuirks) ?? OpwPasswordRules.parse(r.passwordFieldPasswordRules)
      ?? OpwPasswordRules.parse(r.confirmPasswordFieldPasswordRules)
  }
}

extension OpwGenerator.Kind {
  @available(iOS 26.2, *)
  var system: ASGeneratedPassword.Kind {
    switch self {
    case .strong: return .strong
    case .alphanumeric: return .alphanumeric
    case .passphrase: return .passphrase
    }
  }

  /// the system's name for the kind ("Strong Password", …), in the device language
  var localizedName: String {
    if #available(iOS 26.2, *) { return ASGeneratedPassword(kind: system, value: "").localizedName }
    return rawValue
  }
}

/// Queues a saved password for the app (inbound, encrypted to the app-only key), keeps a copy for filling
/// (pending-pw, encrypted to the unlock key) and registers it with QuickType.
enum OpwSaveQueue {
  static func record(_ token: String) -> String { "pending|pw|\(token)" }

  static func save(_ s: SaveInfo, user: String, accountId: String, confirmed: Bool, done: @escaping () -> Void) throws {
    let token = s.token
    let generated = s.event == .generatedPasswordFilled
    var ev: [String: Any] = [
      "type": "save", "kind": "login", "source": "ios-extension", "username": user, "password": s.password,
      "accountId": accountId, "event": s.event.rawValue, "confirmed": confirmed, "generated": generated,
    ]
    if let app = s.app {
      ev["iosApp"] = app
      ev["title"] = s.title ?? s.display
    } else {
      ev["webDomain"] = s.host
      ev["webScheme"] = s.scheme
      if let t = s.title, !t.isEmpty { ev["title"] = t }
    }
    try OpwIndex.queueInbound(ev, token: token)
    if generated { OpwIndex.noteGenerated(token: token, password: s.password) }
    let title = s.title ?? s.display
    try OpwIndex.addPending(PendingPassword(id: token, accountId: accountId, host: s.host, app: s.app, title: title, user: user, password: s.password, generated: generated, createdAt: Date().timeIntervalSince1970 * 1000))
    Task {
      // a generated password in a form that wasn't submitted isn't an account yet: no suggestion for it
      await updateIdentity(token: token, s: s, user: user.isEmpty ? title : user, add: !generated && OpwIndex.quickTypeOn)
      DispatchQueue.main.async { done() }
    }
  }

  /// "You are responsible for updating the ASCredentialIdentityStore" (completeSavePasswordRequest)
  static func updateIdentity(token: String, s: SaveInfo, user: String, add: Bool) async {
    let store = ASCredentialIdentityStore.shared
    guard await store.state().isEnabled else { return }
    let rec = record(token)
    if #available(iOS 17.4, *) {
      let old = await store.credentialIdentities(forService: nil, credentialIdentityTypes: [.password]).filter { $0.recordIdentifier == rec }
      if !old.isEmpty { try? await store.removeCredentialIdentities(old) }
    }
    guard add else { return }
    let sid: ASCredentialServiceIdentifier
    if let app = s.app {
      guard #available(iOS 26.2, *) else { return }
      sid = ASCredentialServiceIdentifier(identifier: app, type: .app)
    } else {
      guard !s.host.isEmpty else { return }
      sid = ASCredentialServiceIdentifier(identifier: s.host, type: .domain)
    }
    do {
      try await store.saveCredentialIdentities([ASPasswordCredentialIdentity(serviceIdentifier: sid, user: user, recordIdentifier: rec)])
    } catch {
      NSLog("OpenPassword: couldn't add the saved password to QuickType: %@", String(describing: error))
    }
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
    case savePassword(SaveInfo)
    case generate(GenerateInfo)
  }
  enum Phase: Equatable { case idle, locked, unlocked, working, done(String), failed(String) }

  @Published var phase: Phase = .idle
  @Published var query = ""
  @Published var accounts: [AccountIndex] = []
  @Published var pending: [PendingPasskey] = []
  /// passwords saved here that the app hasn't added to the vault yet
  @Published var pendingPasswords: [PendingPassword] = []
  @Published var chosenAccount: String?
  /// save sheet: the user name (editable — some forms don't send one)
  @Published var saveUser = ""
  /// generate sheet
  struct GenOption: Identifiable { let id: OpwGenerator.Kind; let value: String }
  @Published var genOptions: [GenOption] = []
  @Published var genSelected: OpwGenerator.Kind = .strong
  @Published var genLength = 20 { didSet { if genLength != oldValue { regenerate() } } }
  @Published var genWords = 4 { didSet { if genWords != oldValue { regenerate() } } }
  var mode: Mode = .textToInsert
  var viewVisible = false
  private var unlockPending = false
  weak var vc: CredentialProviderViewController?
  private var context = LAContext()

  var services: [ASCredentialServiceIdentifier] {
    switch mode {
    case .passwords(let s, _), .oneTimeCodes(let s): return s
    default: return []
    }
  }

  static func isApp(_ sid: ASCredentialServiceIdentifier) -> Bool {
    if #available(iOS 26.2, *) { return sid.type == .app }
    return false
  }

  /// the site / app a fill is for, as OpwRecentFills keys it
  static func serviceKey(_ sid: ASCredentialServiceIdentifier) -> String {
    isApp(sid) ? "app:\(sid.identifier)" : sid.identifier
  }

  /// 2 = same host / app, 1 = subdomain, 0 = no match (best over the services the system asked about)
  func quality(_ e: IndexEntry) -> Int {
    services.map { Self.isApp($0) ? OpwMatch.quality(e, app: $0.identifier) : OpwMatch.quality(e, service: $0.identifier) }.max() ?? 0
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

  /// "Save password?": queuing needs no Face ID; only choosing between several accounts unlocks the index
  func startSave(_ s: SaveInfo) {
    mode = .savePassword(s)
    saveUser = s.user
    DispatchQueue.main.async {
      if !OpwIndex.hasAny {
        self.phase = .failed(L("Open OpenPassword, unlock it and turn on Settings → Autofill & Passkeys first."))
      } else if OpwIndex.accountCount > 1 {
        self.phase = .locked
        self.unlockPending = true
        self.unlockIfPending()
      } else {
        self.phase = .unlocked
      }
    }
  }

  /// "Suggest a password": no vault needed
  func startGenerate(_ g: GenerateInfo) {
    mode = .generate(g)
    let len = OpwGenerator.defaultLength(g.rules)
    DispatchQueue.main.async {
      self.genLength = len
      self.regenerate()
      self.genSelected = self.genOptions.first?.id ?? .strong
      self.phase = .unlocked
    }
  }

  func regenerate() {
    guard case .generate(let g) = mode else { return }
    var out: [GenOption] = []
    for kind in OpwGenerator.Kind.allCases {
      guard let v = g.suggestion(kind, length: genLength, words: genWords) else { continue }
      // "letters and numbers" adds nothing when the site allows no symbols anyway
      if kind == .alphanumeric, let strong = out.first(where: { $0.id == .strong }), strong.value.allSatisfy({ $0.isLetter || $0.isNumber }) { continue }
      out.append(GenOption(id: kind, value: v))
    }
    if out.isEmpty { out = [GenOption(id: .strong, value: OpwGenerator.strong())] }
    genOptions = out
    if !out.contains(where: { $0.id == genSelected }) { genSelected = out[0].id }
  }

  func useGenerated() {
    guard let o = genOptions.first(where: { $0.id == genSelected }) ?? genOptions.first else { return }
    vc?.completeGenerated(kind: o.id, value: o.value)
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
          self.pendingPasswords = r.passwords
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
    // the system sheet already asked "Save a passkey to OpenPassword?": with one account there's nothing more to
    // choose, so finish right away
    if accounts.count == 1, case .register = mode { register(); return }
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
        var inputs: OpwWebAuthn.PrfInputs?
        if #available(iOS 18.0, *), case .assertion(let ext) = pk.extensionInput { inputs = Self.prfInputs(ext.prf, credentialID: ident.credentialID) }
        assert(p.secret, clientDataHash: pk.clientDataHash, prf: inputs)
      } else { phase = .failed(L("This passkey is no longer in OpenPassword.")) }
      return
    }
    let service = (req.credentialIdentity as? ASPasswordCredentialIdentity).map { Self.serviceKey($0.serviceIdentifier) }
    // a password saved here that the app hasn't added to the vault yet ("pending|pw|<token>")
    if parts.count >= 3, parts[0] == "pending", parts[1] == "pw" {
      if let p = pendingPasswords.first(where: { $0.id == parts[2] }) { vc?.complete(password: p.user, p.password, service: service) } else { phase = .failed(L("This item is no longer in OpenPassword.")) }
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
      vc?.complete(password: c.entry.username, c.secret.password ?? "", service: service)
    }
  }

  /// fill from the list: remembered for the site the system asked about
  func fill(_ c: Candidate) {
    filled(c, "password")
    vc?.complete(password: c.entry.username, c.secret.password ?? "", service: services.first.map(Self.serviceKey))
  }

  func fill(_ p: PendingPassword) {
    vc?.complete(password: p.user, p.password, service: services.first.map(Self.serviceKey))
  }

  /// passwords saved here and not in the vault yet, for the services asked about (all of them when searching)
  func pendingLogins() -> [PendingPassword] {
    let ql = query.lowercased()
    return pendingPasswords.filter { p in
      if !ql.isEmpty { return p.title.lowercased().contains(ql) || p.user.lowercased().contains(ql) || p.host.contains(ql) }
      let entry = IndexEntry(id: p.id, vaultId: "", type: "login", title: p.title, subtitle: p.user, username: p.user,
                             urls: p.host.isEmpty ? [] : [IndexUrl(url: "https://\(p.host)", match: "default")], apps: [],
                             iosApps: p.app.map { [$0] }, hasPassword: true, hasOtp: false, passkeys: [], signIn: nil)
      return quality(entry) > 0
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
        let q = quality(e)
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
        let q = quality(e)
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
        for p in a.secrets.entries[e.id]?.passkeys ?? [] where p.rpId == rp && OpwWebAuthn.canUse(alg: p.alg) {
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

  /// The site's PRF inputs for this passkey: its own entry, else the ones for any passkey. The system passes them as
  /// the site gave them (not hashed yet).
  @available(iOS 18.0, *)
  static func prfInputs(_ prf: ASAuthorizationPublicKeyCredentialPRFAssertionInput?, credentialID: Data) -> OpwWebAuthn.PrfInputs? {
    guard let v = prf?.perCredentialInputValues?[credentialID] ?? prf?.inputValues else { return nil }
    return OpwWebAuthn.PrfInputs(first: v.saltInput1, second: v.saltInput2)
  }

  /// `prf`: only when the site asked for it. A passkey made without PRF gives no result.
  func assert(_ p: PasskeySecret, clientDataHash: Data, prf: OpwWebAuthn.PrfInputs? = nil) {
    do {
      let a = try OpwWebAuthn.assert(p, clientDataHash: clientDataHash)
      guard let uh = Data(base64url: p.userHandle), let cid = Data(base64url: p.credentialId) else { throw OpwError.crypto("bad passkey") }
      let credential = ASPasskeyAssertionCredential(userHandle: uh, relyingParty: p.rpId, signature: a.signature, clientDataHash: clientDataHash, authenticatorData: a.authenticatorData, credentialID: cid)
      if #available(iOS 18.0, *), let prf, let out = OpwWebAuthn.prf(p, prf) {
        credential.extensionOutput = ASPasskeyAssertionCredentialExtensionOutput(prf: .init(first: SymmetricKey(data: out.first), second: out.second.map { SymmetricKey(data: $0) }))
      }
      vc?.complete(assertion: credential)
    } catch {
      phase = .failed(error.localizedDescription)
    }
  }

  func choosePasskey(_ p: PasskeyCandidate) {
    guard case .passwords(_, let params?) = mode else { return }
    var inputs: OpwWebAuthn.PrfInputs?
    if #available(iOS 18.0, *), let cid = Data(base64url: p.secret.credentialId) { inputs = Self.prfInputs(params.extensionInput?.prf, credentialID: cid) }
    assert(p.secret, clientDataHash: params.clientDataHash, prf: inputs)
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
    // the site's first choice this device can make: ES256, or ML-DSA on iOS 26+
    guard let alg = OpwWebAuthn.pickAlgorithm(req.supportedAlgorithms.map(\.rawValue)) else {
      phase = .failed(L("This site doesn't accept any passkey type OpenPassword can create on this device."))
      return
    }
    phase = .working
    // the PRF extension: secrets for the new passkey when the site asks, and results when it already gives inputs
    var wantsPrf = false
    var prfInputs: OpwWebAuthn.PrfInputs?
    if #available(iOS 18.0, *), case .registration(let ext) = req.extensionInput, let prf = ext.prf {
      wantsPrf = true
      prfInputs = prf.inputValues.map { OpwWebAuthn.PrfInputs(first: $0.saltInput1, second: $0.saltInput2) }
    }
    let created: OpwWebAuthn.Created
    do {
      created = try OpwWebAuthn.create(rpId: ident.relyingPartyIdentifier, userName: ident.userName, userHandle: ident.userHandle, alg: alg, prf: wantsPrf)
    } catch {
      phase = .failed(error.localizedDescription)
      return
    }
    let now = Date().timeIntervalSince1970 * 1000
    let origin = "https://\(ident.relyingPartyIdentifier)"
    let s = created.secret
    // the passkey as the vault stores it (packages/core PasskeyData)
    var passkey: [String: Any] = [
      "credentialId": s.credentialId, "rpId": s.rpId, "rpName": ident.relyingPartyIdentifier, "userHandle": s.userHandle,
      "userName": s.userName, "userDisplayName": "",
      "privateKeyJwk": created.privateKeyJwk,
      "publicKeyCose": created.publicKeyCose.base64url, "signCount": 0, "createdAt": now,
    ]
    if let h = s.hmac { passkey["hmac"] = ["uv": h.uv, "noUv": h.noUv] }
    do {
      try OpwIndex.queueInbound(["type": "passkey", "accountId": accountId, "origin": origin, "passkey": passkey])
      try OpwIndex.addPending(PendingPasskey(accountId: accountId, rpId: s.rpId, rpName: s.rpId, origin: origin, secret: s, userDisplayName: "", publicKeyCose: created.publicKeyCose.base64url, createdAt: now))
      let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: s.rpId, userName: s.userName, credentialID: created.credentialId, userHandle: ident.userHandle, recordIdentifier: "\(accountId)|pending|pk|\(s.credentialId)")
      ASCredentialIdentityStore.shared.saveCredentialIdentities([identity], completion: nil)
      let credential = ASPasskeyRegistrationCredential(relyingParty: s.rpId, clientDataHash: req.clientDataHash, credentialID: created.credentialId, attestationObject: created.attestationObject)
      if #available(iOS 18.0, *), wantsPrf {
        let out = prfInputs.flatMap { OpwWebAuthn.prf(s, $0) }
        credential.extensionOutput = ASPasskeyRegistrationCredentialExtensionOutput(prf: out.map { .init(first: SymmetricKey(data: $0.first), second: $0.second.map { SymmetricKey(data: $0) }) } ?? .supported)
      }
      vc?.complete(registration: credential)
    } catch {
      phase = .failed(error.localizedDescription)
    }
  }

  // MARK: save password (iOS 26.2+)

  /// the person tapped Save in the sheet: confirmed, so the app adds it without asking again (unless it would change
  /// an existing login)
  func savePassword() {
    guard case .savePassword(let s) = mode else { return }
    phase = .working
    let account = accounts.count > 1 ? (chosenAccount ?? "") : ""
    do {
      try OpwSaveQueue.save(s, user: saveUser.trimmingCharacters(in: .whitespacesAndNewlines), accountId: account, confirmed: true) { [weak self] in self?.vc?.completeSave() }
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
    case .generate: return L("New Password")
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
    case .savePassword(let s):
      SaveView(model: model, info: s)
    case .generate(let g):
      GenerateView(model: model, info: g)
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
      let unsaved = model.pendingLogins()
      if !unsaved.isEmpty {
        Section(L("Not yet saved")) {
          ForEach(unsaved, id: \.id) { p in
            Button { model.fill(p) } label: { EntryRow(title: p.title, subtitle: p.user, systemImage: "key.fill") }
              .accessibilityIdentifier("pending-\(p.title)")
          }
        }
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
      Button { model.fill(c) } label: {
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

/// "Save password?" — OpenPassword's own prompt for a submitted form (iOS 26.2+). No Face ID: saving only encrypts
/// to public keys; with several accounts the index is unlocked first to choose one.
struct SaveView: View {
  @ObservedObject var model: AutofillModel
  let info: SaveInfo
  var body: some View {
    Form {
      Section {
        Label(L("Save password for %@", info.display), systemImage: "key.fill").font(.headline)
        TextField(L("Username"), text: $model.saveUser)
          .textInputAutocapitalization(.never)
          .autocorrectionDisabled()
          .accessibilityIdentifier("save-username")
        HStack {
          Text(L("Password"))
          Spacer()
          Text(String(repeating: "•", count: min(12, info.password.count))).foregroundStyle(.secondary)
        }
      } footer: { Text(L("OpenPassword adds it to your vault the next time you open the app.")) }
      AccountPicker(model: model)
      Section {
        Button { model.savePassword() } label: { Text(L("Save")).frame(maxWidth: .infinity).bold() }
          .accessibilityIdentifier("save-password")
        Button { model.vc?.cancel() } label: { Text(L("Not Now")).frame(maxWidth: .infinity) }
          .accessibilityIdentifier("save-not-now")
      }
    }
  }
}

/// "Suggest a password" picked by the person (iOS 26.2+): the kinds that meet the site's password rules, with
/// length / word count and regenerate.
struct GenerateView: View {
  @ObservedObject var model: AutofillModel
  let info: GenerateInfo
  var body: some View {
    Form {
      Section {
        ForEach(model.genOptions) { o in
          Button { model.genSelected = o.id } label: {
            HStack {
              VStack(alignment: .leading, spacing: 4) {
                Text(o.id.localizedName).font(.subheadline).foregroundStyle(.secondary)
                Text(o.value).font(.body.monospaced()).foregroundStyle(.primary).lineLimit(3)
              }
              Spacer()
              if model.genSelected == o.id { Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(.tint) }
            }
          }.accessibilityIdentifier("generated-\(o.id.rawValue)")
        }
      } header: {
        Text(L("Suggested passwords for %@", info.display))
      } footer: {
        if info.rules != nil { Text(L("These follow the site's password rules.")) }
      }
      Section {
        if model.genSelected == .passphrase {
          Stepper(value: $model.genWords, in: 3...8) { HStack { Text(L("Words")); Spacer(); Text("\(model.genWords)").foregroundStyle(.secondary) } }
        } else {
          Stepper(value: $model.genLength, in: OpwGenerator.lengthRange(info.rules)) { HStack { Text(L("Length")); Spacer(); Text("\(model.genLength)").foregroundStyle(.secondary) } }
        }
        Button { model.regenerate() } label: { Label(L("Regenerate"), systemImage: "arrow.clockwise") }
      }
      Section {
        Button { model.useGenerated() } label: { Text(L("Use Password")).frame(maxWidth: .infinity).bold() }
          .accessibilityIdentifier("use-generated")
      }
    }
  }
}
