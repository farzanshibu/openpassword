// OpenPassword AutoFill: a macOS credential provider (passwords, one-time codes, passkeys) for Safari, other
// browsers and apps. It reads the encrypted index the OpenPassword app keeps in the shared App Group container,
// unlocks it with the account password or Touch ID, and queues passkeys it creates for the app to save.
import AppKit
import AuthenticationServices
import CryptoKit

final class CredentialProviderViewController: ASCredentialProviderViewController, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate {
    private enum Mode {
        case list(services: [String], passkeys: ASPasskeyCredentialRequestParameters?, oneTimeCodes: Bool)
        case provide(ASCredentialRequest)
        case register(ASPasskeyCredentialRequest)
        case configure
    }

    private enum Entry {
        case password(AutofillIndex.Login)
        case passkey(AutofillIndex.Passkey)
        case oneTimeCode(AutofillIndex.Login)

        var title: String {
            switch self {
            case .password(let l), .oneTimeCode(let l): return l.title.isEmpty ? Matching.host(l.urls.first ?? "") : l.title
            case .passkey(let p): return p.title.isEmpty ? p.rpId : p.title
            }
        }

        var subtitle: String {
            switch self {
            case .password(let l): return l.username
            case .oneTimeCode(let l): return "One-time code · \(l.username)"
            case .passkey(let p): return "Passkey · \(p.userName.isEmpty ? p.userDisplayName : p.userName)"
            }
        }
    }

    private let store = AutofillStore()
    private var mode: Mode = .configure
    private var unlocked: Unlocked?
    private var entries: [Entry] = []
    private var shown: [Entry] = []

    private let stack = NSStackView()
    private let titleLabel = NSTextField(labelWithString: "OpenPassword")
    private let messageLabel = NSTextField(wrappingLabelWithString: "")
    private let passwordField = NSSecureTextField()
    private let rememberCheck = NSButton(checkboxWithTitle: "Use Touch ID next time", target: nil, action: nil)
    private let searchField = NSSearchField()
    private let table = NSTableView()
    private let scroll = NSScrollView()
    private let primary = NSButton(title: "Unlock", target: nil, action: nil)
    private let secondary = NSButton(title: "Use Touch ID", target: nil, action: nil)
    private let cancel = NSButton(title: "Cancel", target: nil, action: nil)

    // MARK: - view

    override func loadView() {
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 420))
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 18, left: 20, bottom: 16, right: 20)
        stack.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: root.leadingAnchor), stack.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            stack.topAnchor.constraint(equalTo: root.topAnchor), stack.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            root.widthAnchor.constraint(greaterThanOrEqualToConstant: 420), root.heightAnchor.constraint(greaterThanOrEqualToConstant: 300),
        ])
        titleLabel.font = .systemFont(ofSize: 17, weight: .semibold)
        messageLabel.textColor = .secondaryLabelColor
        passwordField.placeholderString = "Account password"
        passwordField.target = self
        passwordField.action = #selector(primaryAction)
        rememberCheck.state = .on
        searchField.placeholderString = "Search OpenPassword"
        searchField.delegate = self
        let column = NSTableColumn(identifier: .init("entry"))
        column.resizingMask = .autoresizingMask
        table.addTableColumn(column)
        table.headerView = nil
        table.rowHeight = 40
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.doubleAction = #selector(chooseSelected)
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        for (b, a) in [(primary, #selector(primaryAction)), (secondary, #selector(secondaryAction)), (cancel, #selector(cancelAction))] {
            b.target = self
            b.action = a
            b.bezelStyle = .rounded
        }
        primary.keyEquivalent = "\r"
        cancel.keyEquivalent = "\u{1b}"
        let buttons = NSStackView(views: [cancel, NSView(), secondary, primary])
        buttons.orientation = .horizontal
        for v in [titleLabel, messageLabel, passwordField, rememberCheck, searchField, scroll, buttons] as [NSView] {
            stack.addArrangedSubview(v)
            if v !== titleLabel && v !== rememberCheck { v.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -40).isActive = true }
        }
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 200).isActive = true
        view = root
        preferredContentSize = root.frame.size
    }

    // MARK: - requests from the system

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        mode = .list(services: serviceIdentifiers.map(\.identifier), passkeys: nil, oneTimeCodes: false)
        start()
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
        mode = .list(services: serviceIdentifiers.map(\.identifier), passkeys: requestParameters, oneTimeCodes: false)
        start()
    }

    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        mode = .list(services: serviceIdentifiers.map(\.identifier), passkeys: nil, oneTimeCodes: true)
        start()
    }

    /** The QuickType bar: the index is encrypted, so the person has to unlock first. */
    override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
        mode = .provide(credentialRequest)
        start()
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
        guard let r = registrationRequest as? ASPasskeyCredentialRequest else { return fail(.failed) }
        mode = .register(r)
        start()
    }

    override func prepareInterfaceForExtensionConfiguration() {
        mode = .configure
        start()
    }

    // MARK: - unlock

    private func start() {
        _ = view
        guard let file = (try? store.loadFile()) ?? nil else {
            show(title: "Turn on AutoFill in OpenPassword", message: "Open the OpenPassword app, unlock it, and turn on Settings → Security → Desktop app → AutoFill in other apps.", fields: [], primary: nil)
            return
        }
        let canTouch = UnlockKeychain.biometryAvailable && UnlockKeychain.has(for: file)
        show(title: "Unlock OpenPassword", message: file.email, fields: [passwordField] + (UnlockKeychain.biometryAvailable && !canTouch ? [rememberCheck] : []), primary: "Unlock", secondary: canTouch ? "Use Touch ID" : nil)
        view.window?.makeFirstResponder(passwordField)
        if canTouch { secondaryAction() }
    }

    @objc private func primaryAction() {
        if unlocked == nil { return unlockWithPassword() }
        switch mode {
        case .register(let r): register(r)
        case .configure: extensionContext.completeExtensionConfigurationRequest()
        default: chooseSelected()
        }
    }

    @objc private func secondaryAction() {
        guard unlocked == nil, let file = (try? store.loadFile()) ?? nil else { return }
        Task { @MainActor in
            guard let k = await UnlockKeychain.load(for: file, reason: "unlock OpenPassword AutoFill") else { return }
            do {
                didUnlock(try store.unlock(file, autofillKey: k))
            } catch {
                UnlockKeychain.delete(for: file) // the app made a new autofill key: the password is needed once
                messageLabel.stringValue = "Enter your account password to unlock."
            }
        }
    }

    private func unlockWithPassword() {
        guard let file = (try? store.loadFile()) ?? nil else { return }
        let pw = passwordField.stringValue
        guard !pw.isEmpty else { return }
        primary.isEnabled = false
        messageLabel.stringValue = "Unlocking…"
        let remember = rememberCheck.state == .on && !rememberCheck.isHidden
        Task.detached(priority: .userInitiated) { [store] in
            let result = Result { try store.unlock(file, password: pw) }
            await MainActor.run {
                self.primary.isEnabled = true
                self.passwordField.stringValue = ""
                switch result {
                case .success(let u):
                    if remember { UnlockKeychain.save(u.keyData, for: file) }
                    self.didUnlock(u)
                case .failure(let e):
                    self.messageLabel.stringValue = (e as? LocalizedError)?.errorDescription ?? "Couldn't unlock."
                }
            }
        }
    }

    private func didUnlock(_ u: Unlocked) {
        unlocked = u
        Task { await IdentityStore.replace(with: u.index) }
        switch mode {
        case .list(let services, let params, let codes): showList(services: services, params: params, oneTimeCodes: codes)
        case .provide(let request): provide(request)
        case .register(let r):
            let identity = r.credentialIdentity as? ASPasskeyCredentialIdentity
            show(title: "Save a passkey?", message: "Save a passkey for \(identity?.userName ?? "") on \(identity?.relyingPartyIdentifier ?? "this site") to OpenPassword. It's added to your Personal vault the next time the OpenPassword app is unlocked.", fields: [], primary: "Save Passkey")
        case .configure:
            show(title: "OpenPassword AutoFill is ready", message: "Your passwords, one-time codes and passkeys now appear when you sign in to websites and apps.", fields: [], primary: "Done")
        }
    }

    // MARK: - list

    private func showList(services: [String], params: ASPasskeyCredentialRequestParameters?, oneTimeCodes: Bool) {
        guard let u = unlocked else { return }
        if oneTimeCodes {
            entries = Matching.logins(u.index, for: services).filter { !$0.otp.isEmpty }.map(Entry.oneTimeCode)
        } else {
            var list: [Entry] = []
            if let p = params {
                let allowed = Set(p.allowedCredentials.map { B64.url($0) })
                list += u.index.passkeys.filter { $0.rpId == p.relyingPartyIdentifier && (allowed.isEmpty || allowed.contains($0.credentialId)) }.map(Entry.passkey)
            }
            list += Matching.logins(u.index, for: services).filter { !$0.password.isEmpty || !$0.username.isEmpty }.map(Entry.password)
            entries = list
        }
        shown = entries
        show(title: services.first.map { "Sign in to \(Matching.host($0))" } ?? "OpenPassword", message: entries.isEmpty ? "No saved items for this site. Search all your logins:" : "", fields: [searchField, scroll], primary: "Fill")
        table.reloadData()
        if !shown.isEmpty { table.selectRowIndexes([0], byExtendingSelection: false) }
        view.window?.makeFirstResponder(searchField)
    }

    func controlTextDidChange(_ obj: Notification) {
        guard let u = unlocked else { return }
        let q = searchField.stringValue.trimmingCharacters(in: .whitespaces).lowercased()
        if q.isEmpty {
            shown = entries
        } else {
            let codes: Bool = { if case .list(_, _, true) = mode { return true }; return false }()
            let logins = u.index.logins.filter { "\($0.title) \($0.username) \($0.urls.joined(separator: " "))".lowercased().contains(q) }
            shown = codes ? logins.filter { !$0.otp.isEmpty }.map(Entry.oneTimeCode) : logins.map(Entry.password)
            if case .list(_, let p?, _) = mode {
                shown = u.index.passkeys.filter { $0.rpId == p.relyingPartyIdentifier && "\($0.title) \($0.userName)".lowercased().contains(q) }.map(Entry.passkey) + shown
            }
        }
        table.reloadData()
        if !shown.isEmpty { table.selectRowIndexes([0], byExtendingSelection: false) }
    }

    func numberOfRows(in tableView: NSTableView) -> Int { shown.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let e = shown[row]
        let title = NSTextField(labelWithString: e.title)
        title.font = .systemFont(ofSize: 13, weight: .medium)
        let sub = NSTextField(labelWithString: e.subtitle)
        sub.font = .systemFont(ofSize: 11)
        sub.textColor = .secondaryLabelColor
        let v = NSStackView(views: [title, sub])
        v.orientation = .vertical
        v.alignment = .leading
        v.spacing = 1
        v.edgeInsets = NSEdgeInsets(top: 3, left: 6, bottom: 3, right: 6)
        return v
    }

    @objc private func chooseSelected() {
        let row = table.selectedRow
        guard row >= 0, row < shown.count else { return }
        complete(with: shown[row])
    }

    private func complete(with e: Entry) {
        switch e {
        case .password(let l):
            reportFill(l.id, l.vaultId, field: l.password.isEmpty ? "username" : "password")
            extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: l.username, password: l.password), completionHandler: nil)
        case .oneTimeCode(let l):
            guard let p = TOTP.parse(l.otp) else { return fail(.credentialIdentityNotFound) }
            if #available(macOS 15.0, *) {
                reportFill(l.id, l.vaultId, field: "otp")
                extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: TOTP.code(p)), completionHandler: nil)
            }
        case .passkey(let pk):
            guard case .list(_, let params?, _) = mode else { return }
            if #available(macOS 15.0, *) { return assertPasskey(pk, clientDataHash: params.clientDataHash, prf: PrfInput(params.extensionInput?.prf, credentialId: pk.credentialId)) }
            assertPasskey(pk, clientDataHash: params.clientDataHash)
        }
    }

    // MARK: - one credential the system asked for

    private func provide(_ request: ASCredentialRequest) {
        guard let u = unlocked else { return }
        if let r = request as? ASPasskeyCredentialRequest, let id = r.credentialIdentity as? ASPasskeyCredentialIdentity {
            let cred = B64.url(id.credentialID)
            guard let pk = u.index.passkeys.first(where: { $0.credentialId == cred }) else { return staleIdentity() }
            if #available(macOS 15.0, *), case .assertion(let input) = r.extensionInput {
                return assertPasskey(pk, clientDataHash: r.clientDataHash, prf: PrfInput(input.prf, credentialId: pk.credentialId))
            }
            return assertPasskey(pk, clientDataHash: r.clientDataHash)
        }
        if #available(macOS 15.0, *), let r = request as? ASOneTimeCodeCredentialRequest {
            guard let rid = r.credentialIdentity.recordIdentifier, let l = u.index.logins.first(where: { $0.id == rid }), let p = TOTP.parse(l.otp) else { return staleIdentity() }
            reportFill(l.id, l.vaultId, field: "otp")
            return extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: TOTP.code(p)), completionHandler: nil)
        }
        guard let rid = request.credentialIdentity.recordIdentifier, let l = u.index.logins.first(where: { $0.id == rid }) else { return staleIdentity() }
        reportFill(l.id, l.vaultId, field: l.password.isEmpty ? "username" : "password")
        extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: l.username, password: l.password), completionHandler: nil)
    }

    private func assertPasskey(_ pk: AutofillIndex.Passkey, clientDataHash: Data, prf: PrfInput? = nil) {
        do {
            let a = try Passkeys.assert(rpId: pk.rpId, jwk: pk.privateKeyJwk, signCount: pk.signCount, clientDataHash: clientDataHash)
            guard let userHandle = B64.decode(pk.userHandle), let credentialId = B64.decode(pk.credentialId) else { return fail(.failed) }
            let credential = ASPasskeyAssertionCredential(userHandle: userHandle, relyingParty: pk.rpId, signature: a.signature, clientDataHash: clientDataHash, authenticatorData: a.authenticatorData, credentialID: credentialId)
            // a passkey without PRF secrets answers without PRF: the site sees that it isn't there
            if #available(macOS 15.0, *), let prf, let hmac = pk.hmac, let first = Passkeys.prf(hmac, prf.first) {
                credential.extensionOutput = ASPasskeyAssertionCredentialExtensionOutput(prf: .init(first: first, second: prf.second.flatMap { Passkeys.prf(hmac, $0) }))
            }
            reportFill(pk.itemId, pk.vaultId, field: "other")
            extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)
        } catch {
            fail(.failed)
        }
    }

    // MARK: - new passkeys

    private func register(_ r: ASPasskeyCredentialRequest) {
        guard let u = unlocked, let id = r.credentialIdentity as? ASPasskeyCredentialIdentity else { return fail(.failed) }
        guard r.supportedAlgorithms.isEmpty || r.supportedAlgorithms.contains(ASCOSEAlgorithmIdentifier.ES256) else {
            messageLabel.stringValue = "This site needs a kind of passkey OpenPassword can't create."
            return
        }
        var asksPrf = false
        var prf: PrfInput?
        if #available(macOS 15.0, *), case .registration(let input) = r.extensionInput, let asked = input.prf {
            asksPrf = true
            prf = asked.inputValues.map(PrfInput.init)
        }
        let reg = Passkeys.register(rpId: id.relyingPartyIdentifier, rpName: nil, userHandle: id.userHandle, userName: id.userName, userDisplayName: id.userName, prf: asksPrf)
        do {
            // queued first: a passkey OpenPassword can't keep must never reach the site
            try store.queue(passkey: reg.passkey, origin: "https://\(id.relyingPartyIdentifier)", key: u.key)
        } catch {
            messageLabel.stringValue = "Couldn't save the passkey: \(error.localizedDescription)"
            return
        }
        Task {
            await IdentityStore.add(passkey: reg.passkey)
        }
        let credential = ASPasskeyRegistrationCredential(relyingParty: id.relyingPartyIdentifier, clientDataHash: r.clientDataHash, credentialID: reg.credentialId, attestationObject: reg.attestationObject)
        if #available(macOS 15.0, *), let hmac = reg.passkey.hmac {
            // the site may ask for the first values right away; most only want to know that it works
            let first = prf.flatMap { Passkeys.prf(hmac, $0.first) }
            let second = prf?.second.flatMap { Passkeys.prf(hmac, $0) }
            credential.extensionOutput = ASPasskeyRegistrationCredentialExtensionOutput(prf: first.map { .init(first: $0, second: second) } ?? .supported)
        }
        extensionContext.completeRegistrationRequest(using: credential, completionHandler: nil)
    }

    // MARK: - helpers

    @objc private func cancelAction() { fail(.userCanceled) }

    /** Queued for the app, which reports it as item usage when the account asks for that. */
    private func reportFill(_ itemId: String, _ vaultId: String?, field: String) {
        guard let u = unlocked else { return }
        store.queueUsage(itemId: itemId, vaultId: vaultId, field: field, key: u.key)
    }

    /**
     * QuickType offered something the index no longer has (Travel Mode hid its vault, it was deleted, or access
     * changed): refresh the suggestions from the current index before failing, so it doesn't come back.
     */
    private func staleIdentity() {
        guard let u = unlocked else { return fail(.credentialIdentityNotFound) }
        Task { @MainActor in
            await IdentityStore.replace(with: u.index)
            self.fail(.credentialIdentityNotFound)
        }
    }

    private func fail(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private func show(title: String, message: String, fields: [NSView], primary primaryTitle: String?, secondary secondaryTitle: String? = nil) {
        titleLabel.stringValue = title
        messageLabel.stringValue = message
        for v in [passwordField, rememberCheck, searchField, scroll] as [NSView] { v.isHidden = !fields.contains(where: { $0 === v }) }
        primary.isHidden = primaryTitle == nil
        primary.title = primaryTitle ?? ""
        secondary.isHidden = secondaryTitle == nil
        secondary.title = secondaryTitle ?? ""
    }
}

/** What a site asks the PRF extension for: one or two inputs of any length. (The system's own types need macOS 15.) */
struct PrfInput {
    var first: Data
    var second: Data?

    @available(macOS 15.0, *)
    init(_ v: ASAuthorizationPublicKeyCredentialPRFAssertionInput.InputValues) {
        first = v.saltInput1
        second = v.saltInput2
    }

    /** The inputs for this passkey: its own, else the ones for all of them. */
    @available(macOS 15.0, *)
    init?(_ input: ASAuthorizationPublicKeyCredentialPRFAssertionInput?, credentialId: String) {
        guard let v = B64.decode(credentialId).flatMap({ input?.perCredentialInputValues?[$0] }) ?? input?.inputValues else { return nil }
        self.init(v)
    }
}

/** QuickType suggestions: what the system shows before the extension is opened (no secrets). */
enum IdentityStore {
    static func replace(with index: AutofillIndex) async {
        let state = await ASCredentialIdentityStore.shared.state()
        guard state.isEnabled else { return }
        var ids: [any ASCredentialIdentity] = []
        for l in index.logins {
            // a host shared by unrelated sites (github.io) isn't registered: the system would suggest it on all of them
            for host in Set(l.urls.map(Matching.host)) where !host.isEmpty && (!host.contains(".") || !Psl.isSharedHost(host)) {
                let service = ASCredentialServiceIdentifier(identifier: host, type: .domain)
                if !l.username.isEmpty || !l.password.isEmpty { ids.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: l.username, recordIdentifier: l.id)) }
                if #available(macOS 15.0, *), !l.otp.isEmpty { ids.append(ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: l.title, recordIdentifier: l.id)) }
            }
        }
        for p in index.passkeys {
            guard let cred = B64.decode(p.credentialId), let user = B64.decode(p.userHandle) else { continue }
            ids.append(ASPasskeyCredentialIdentity(relyingPartyIdentifier: p.rpId, userName: p.userName, credentialID: cred, userHandle: user, recordIdentifier: p.itemId.isEmpty ? nil : p.itemId))
        }
        try? await ASCredentialIdentityStore.shared.replaceCredentialIdentities(ids)
    }

    static func add(passkey p: PasskeyData) async {
        guard let cred = B64.decode(p.credentialId), let user = B64.decode(p.userHandle) else { return }
        try? await ASCredentialIdentityStore.shared.saveCredentialIdentities([ASPasskeyCredentialIdentity(relyingPartyIdentifier: p.rpId, userName: p.userName, credentialID: cred, userHandle: user, recordIdentifier: nil)])
    }
}
