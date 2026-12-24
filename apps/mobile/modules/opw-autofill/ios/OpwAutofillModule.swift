import AuthenticationServices
import ExpoModulesCore
import LocalAuthentication
import UIKit

/// App side of iOS AutoFill: writes the encrypted index (OpwShared.swift), keeps the QuickType identities
/// (ASCredentialIdentityStore) in step with it, and hands what the extension queued (passkeys, saved passwords)
/// to JavaScript.
public class OpwAutofillModule: Module {
  public func definition() -> ModuleDefinition {
    Name("OpwAutofill")

    Events("onInbound")

    AsyncFunction("getStatus") { (promise: Promise) in
      ASCredentialIdentityStore.shared.getState { state in
        promise.resolve([
          "platform": "ios",
          "supported": true,
          "enabled": state.isEnabled,
          "secureLockScreen": true,
          "passkeyProvider": true,
          "osVersion": "iOS \(UIDevice.current.systemVersion)",
        ])
      }
    }

    AsyncFunction("setLanguage") { (tag: String?) in
      UserDefaults(suiteName: OpwConfig.appGroup)?.set(tag, forKey: OpwL10n.key)
      // system-drawn UI in the app (permission prompts, search bar buttons) follows from the next launch
      if let tag { UserDefaults.standard.set([tag == "zh-CN" ? "zh-Hans" : tag], forKey: "AppleLanguages") }
      else { UserDefaults.standard.removeObject(forKey: "AppleLanguages") }
    }

    AsyncFunction("writeIndex") { (accountId: String, meta: String, secrets: String) in
      try OpwIndex.write(accountId: accountId, meta: meta, secrets: secrets)
      guard let data = meta.data(using: .utf8) else { return }
      let m = try JSONDecoder().decode(IndexMeta.self, from: data)
      // the extension reads this before registering a password it saved (it can't open the index without Face ID)
      OpwIndex.setQuickType(m.quickType != false)
      await Self.replaceIdentities(accountId: accountId, meta: m.quickType == false ? nil : m)
    }

    AsyncFunction("clearIndex") { (accountId: String?) in
      OpwIndex.clear(accountId: accountId)
      await Self.replaceIdentities(accountId: accountId, meta: nil)
    }

    AsyncFunction("openSettings") { () -> Bool in
      try? await ASSettingsHelper.openCredentialProviderAppSettings()
      return true
    }

    AsyncFunction("takeInbound") { () -> String in
      let items = OpwIndex.takeInbound()
      let data = try JSONSerialization.data(withJSONObject: items)
      return String(data: data, encoding: .utf8) ?? "[]"
    }

    // Biometric-protected secrets (the account key for "Unlock with Face ID"): Keychain item with
    // .biometryCurrentSet access control, read with an LAContext that has just passed Face ID / Touch ID, so the
    // person sees exactly one prompt and the item is invalidated when the enrolled biometrics change.
    AsyncFunction("bioSet") { (key: String, value: String) in
      try BioStore.set(key: key, value: value)
    }
    AsyncFunction("bioGet") { (key: String, prompt: String, promise: Promise) in
      BioStore.get(key: key, prompt: prompt) { result in
        switch result {
        case .success(let v): promise.resolve(v)
        case .failure(let e): promise.reject("ERR_BIOMETRIC", e.localizedDescription)
        }
      }
    }
    AsyncFunction("bioDelete") { (key: String) in
      BioStore.delete(key: key)
    }

    /// Diagnostics: what the system's credential identity store holds for OpenPassword.
    AsyncFunction("identityReport") { () -> String in
      let store = ASCredentialIdentityStore.shared
      let state = await store.state()
      var counts: [String: Int] = [:]
      if #available(iOS 17.4, *) {
        for i in await store.credentialIdentities(forService: nil, credentialIdentityTypes: [.password, .passkey, .oneTimeCode]) {
          let k = i is ASPasskeyCredentialIdentity ? "passkey" : i is ASPasswordCredentialIdentity ? "password" : "code"
          counts[k, default: 0] += 1
        }
      }
      return "enabled=\(state.isEnabled) \(counts) last=\(Self.lastIdentityResult)"
    }

    AsyncFunction("ackInbound") { (ids: [String]) in
      // a password the extension saved: its fill copy goes with it, and so does its "not yet saved" QuickType entry
      // (the index written after the save registers the vault item instead)
      let tokens = OpwIndex.ackInbound(ids)
      if !tokens.isEmpty { await Self.removePendingIdentities(tokens) }
    }

    AsyncFunction("copy") { (text: String, sensitive: Bool, expireSeconds: Int) in
      await MainActor.run {
        var options: [UIPasteboard.OptionsKey: Any] = [:]
        if sensitive { options[.localOnly] = true }
        if expireSeconds > 0 { options[.expirationDate] = Date().addingTimeInterval(TimeInterval(expireSeconds)) }
        UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: text]], options: options)
      }
    }
  }

  /// Removes the QuickType entries of passwords the extension saved ("pending|pw|<token>").
  static func removePendingIdentities(_ tokens: [String]) async {
    guard #available(iOS 17.4, *) else { return }
    let store = ASCredentialIdentityStore.shared
    guard await store.state().isEnabled else { return }
    let records = Set(tokens.map { "pending|pw|\($0)" })
    let mine = await store.credentialIdentities(forService: nil, credentialIdentityTypes: [.password]).filter { records.contains($0.recordIdentifier ?? "") }
    if !mine.isEmpty { try? await store.removeCredentialIdentities(mine) }
  }

  /// Replaces this account's QuickType identities (recordIdentifier "<accountId>|<itemId>|…").
  static func replaceIdentities(accountId: String?, meta: IndexMeta?) async {
    let store = ASCredentialIdentityStore.shared
    let state = await store.state()
    guard state.isEnabled else { return }
    if accountId == nil {
      try? await store.removeAllCredentialIdentities()
      return
    }
    let prefix = "\(accountId!)|"
    if #available(iOS 17.4, *) {
      let existing = await store.credentialIdentities(forService: nil, credentialIdentityTypes: [.password, .passkey, .oneTimeCode])
      let mine = existing.filter { ($0.recordIdentifier ?? "").hasPrefix(prefix) }
      if !mine.isEmpty { try? await store.removeCredentialIdentities(mine) }
    }
    guard let meta else { return }
    var ids: [ASCredentialIdentity] = []
    var appIds: [ASCredentialIdentity] = []
    for e in meta.entries where e.type == "login" {
      for u in e.urls {
        guard let host = URLComponents(string: u.url)?.host else { continue }
        let svc = ASCredentialServiceIdentifier(identifier: host, type: .domain)
        if e.hasPassword {
          ids.append(ASPasswordCredentialIdentity(serviceIdentifier: svc, user: e.username.isEmpty ? e.title : e.username, recordIdentifier: "\(prefix)\(e.id)|pw"))
        }
        if e.hasOtp, #available(iOS 18.0, *) {
          ids.append(ASOneTimeCodeCredentialIdentity(serviceIdentifier: svc, label: e.username.isEmpty ? e.title : "\(e.title) (\(e.username))", recordIdentifier: "\(prefix)\(e.id)|otp"))
        }
      }
      // the system must not suggest a passkey this device can't sign with
      for p in e.passkeys where OpwWebAuthn.canUse(alg: p.alg) {
        guard let cid = Data(base64url: p.credentialId), let uh = Data(base64url: p.userHandle) else { continue }
        ids.append(ASPasskeyCredentialIdentity(relyingPartyIdentifier: p.rpId, userName: p.userName, credentialID: cid, userHandle: uh, recordIdentifier: "\(prefix)\(e.id)|pk|\(p.credentialId)"))
      }
      // logins saved from an app without a website ("iosapp://<App ID>"): App ID identities (iOS 26.2+)
      if e.hasPassword, #available(iOS 26.2, *) {
        for app in e.iosApps ?? [] {
          appIds.append(ASPasswordCredentialIdentity(serviceIdentifier: ASCredentialServiceIdentifier(identifier: app, type: .app), user: e.username.isEmpty ? e.title : e.username, recordIdentifier: "\(prefix)\(e.id)|pw|app"))
        }
      }
    }
    if !ids.isEmpty {
      do {
        try await store.saveCredentialIdentities(ids)
        lastIdentityResult = "saved \(ids.count) identities"
      } catch {
        lastIdentityResult = "save failed: \(error.localizedDescription)"
        NSLog("OpenPassword: saving credential identities failed: %@", String(describing: error))
      }
    }
    // a separate call: if the system refuses App ID identities, the website ones above still stand
    if !appIds.isEmpty {
      do {
        try await store.saveCredentialIdentities(appIds)
      } catch {
        NSLog("OpenPassword: saving app credential identities failed: %@", String(describing: error))
      }
    }
  }

  nonisolated(unsafe) static var lastIdentityResult = ""
}


enum BioStore {
  static let service = "com.openpassword.biometric"

  static func base(_ key: String) -> [String: Any] {
    var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: key]
    if let g = OpwConfig.appKeychainGroup { q[kSecAttrAccessGroup as String] = g }
    return q
  }

  static func set(key: String, value: String) throws {
    SecItemDelete(base(key) as CFDictionary)
    var error: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &error) else {
      throw OpwError.crypto(L("Biometrics aren't available on this device."))
    }
    var q = base(key)
    q[kSecValueData as String] = Data(value.utf8)
    q[kSecAttrAccessControl as String] = ac
    let s = SecItemAdd(q as CFDictionary, nil)
    if s != errSecSuccess { throw OpwError.crypto(L("Couldn't store the key (%@). Set a device passcode and Face ID first.", "\(s)")) }
  }

  static func get(key: String, prompt: String, done: @escaping (Result<String?, Error>) -> Void) {
    let ctx = LAContext()
    ctx.localizedFallbackTitle = ""
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: prompt) { ok, err in
      guard ok else {
        // JavaScript recognises a cancelled prompt by this word, whatever language the system's message is in
        if let e = err as? LAError, [.userCancel, .appCancel, .systemCancel].contains(e.code) { return done(.failure(OpwError.crypto("cancelled"))) }
        done(.failure(err ?? OpwError.locked))
        return
      }
      var q = base(key)
      q[kSecReturnData as String] = true
      q[kSecMatchLimit as String] = kSecMatchLimitOne
      q[kSecUseAuthenticationContext as String] = ctx
      var out: CFTypeRef?
      let s = SecItemCopyMatching(q as CFDictionary, &out)
      if s == errSecItemNotFound { return done(.success(nil)) }
      guard s == errSecSuccess, let d = out as? Data else {
        return done(.failure(OpwError.crypto("The biometric key is no longer valid (\(s)).")))
      }
      done(.success(String(data: d, encoding: .utf8)))
    }
  }

  static func delete(key: String) {
    SecItemDelete(base(key) as CFDictionary)
  }
}
