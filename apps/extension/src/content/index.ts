/**
 * OpenPassword content script (isolated world, all frames): inline menu in login, card and address fields,
 * filling, keyboard-command fill, save/update prompts after sign-in or checkout, and the passkey bridge
 * (top frame).
 */
import type { FormKind } from "../shared/formfields.ts";
import { send, type Command, type ContentState, type FillData, type PromptInfo, type TabMsg } from "../shared/messages.ts";
import { classify, fillOtp, findTarget, isNewPasswordField, isUsernameSuggestion, isVisible, otpFields, passwordFields, setValue, standaloneUsername, stepOf, unlock, usernameFor, type FieldKind } from "./fields.ts";
import { captureForm, fillForm, formFieldKind, formScope, formsHere } from "./forms.ts";
import { PasskeyBridge } from "./passkeys.ts";
import { hasSecretKey, pickSubmit } from "../shared/signin.ts";
import { throttled } from "../shared/throttle.ts";
import { isSshKeyBox, sshKeyPage } from "../shared/sshpages.ts";
import { providerFromHints, providerIconDomain, socialProvider } from "@openpassword/core/social-login";
import type { SocialEntry } from "../shared/messages.ts";
import { accountFromClick, accountFromForm, loginUiVisible, providerButtons, providerOfClick, providerPage, waitSignedIn } from "./social.ts";
import { apiKeysOnPage } from "./apikeys.ts";
import { apiVendor } from "../shared/apikeys.ts";
import { maybeSetupPage, otpInQr, otpInText } from "./otpsetup.ts";
import { Ui, type MenuRow } from "./ui.ts";
import { getLocale, setLocale, t } from "@openpassword/core/i18n/index";
import { useMessages } from "../shared/i18n.ts";

/** false once the extension was reloaded or updated (this copy of the script is orphaned) */
const alive = () => {
  try {
    return !!chrome.runtime?.id;
  } catch {
    return false;
  }
};

// after an update the new copy can share the isolated world with an orphaned one;
// documents with an opaque origin (sandboxed frames) never get anything
const g = globalThis as { __opwContent?: { alive: () => boolean } };
if (self.origin !== "null" && !g.__opwContent?.alive()) {
  g.__opwContent = { alive };
  document.querySelectorAll("opw-ui").forEach((el) => el.remove());
  main();
}

function main() {
  const isTop = window.top === window;
  const ui = new Ui();
  const passkeys = isTop ? new PasskeyBridge(ui, alive, () => refreshState()) : null;
  const host = () => location.hostname.replace(/^www\./, "");
  let state: ContentState | null = null;
  /** the focused field OpenPassword shows its badge in, and what it is */
  let focused: HTMLElement | null = null;
  let focusedKind: Target | null = null;
  let suppressMenuUntil = 0;
  /** set while OpenPassword itself moves the focus through the fields it fills */
  let filling = false;
  function whileFilling<T>(fn: () => T): T {
    filling = true;
    try {
      return fn();
    } finally {
      filling = false;
    }
  }

  /** the language OpenPassword speaks in this page: content scripts can't read the catalog, so the background sends it */
  async function useLanguage(locale: ContentState["locale"]) {
    if (locale === getLocale()) return;
    if (locale === "en") return setLocale("en");
    const r = await send("cs:messages").catch(() => null);
    if (r) useMessages(r.locale, r.messages);
  }

  async function refreshState(): Promise<ContentState | null> {
    if (!alive()) return null;
    state = await send("cs:state").catch(() => null);
    if (state) await useLanguage(state.locale);
    return state;
  }

  function deepActive(): Element | null {
    let a = document.activeElement;
    while (a?.shadowRoot?.activeElement) a = a.shadowRoot.activeElement;
    return a;
  }

  const focusedField = (): HTMLInputElement | null => {
    const a = deepActive();
    return a instanceof HTMLInputElement && classify(a) ? a : null;
  };

  type Target = { login: FieldKind } | { form: FormKind } | { ssh: true };

  /** the public key box on a code host's SSH key page (top frame only) */
  const sshBox = (el: Element) =>
    isTop &&
    el instanceof HTMLTextAreaElement &&
    !el.disabled &&
    !el.readOnly &&
    sshKeyPage(location.href) &&
    isSshKeyBox({
      name: el.name,
      id: el.id,
      placeholder: el.placeholder,
      ariaLabel: el.getAttribute("aria-label") ?? "",
      label: Array.from(el.labels ?? [], (l) => l.textContent ?? "").join(" ").slice(0, 200),
    });

  /**
   * What a field is for: a login field, or a card / address field. A username-looking field (email,
   * autocomplete=username) in a form with a password field is a login field; in an address form it's an
   * address field.
   */
  function targetOf(el: Element | null): Target | null {
    if (!el || !(el instanceof HTMLElement)) return null;
    if (sshBox(el)) return { ssh: true };
    const login = classify(el);
    if (login && login !== "username") return { login };
    const form = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement ? formFieldKind(el) : null;
    if (form && !(login === "username" && passwordFields(formScope(el)).length)) return { form: form.kind };
    return login ? { login } : null;
  }

  const focusedFormField = (kind?: FormKind): HTMLElement | null => {
    const a = deepActive();
    const t = targetOf(a);
    return t && "form" in t && (!kind || t.form === kind) ? (a as HTMLElement) : null;
  };

  // ───────────────────────────── filling ─────────────────────────────

  /** when OpenPassword last filled a login here, and when the page last submitted a form */
  let filledAt = 0;
  let submittedAt = 0;

  async function doFill(data: FillData, anchor: HTMLInputElement | null): Promise<number> {
    suppressMenuUntil = Date.now() + 1500;
    ui.closeMenu();
    const t = findTarget(anchor);
    const filled: HTMLInputElement[] = [];
    const otpOnly = anchor && classify(anchor) === "otp";
    filledAt = performance.now();
    filling = true;
    try {
      if (!otpOnly) {
        // (some sites keep these read-only until they get the focus)
        if (t.username && data.username && (await unlock(t.username))) {
          setValue(t.username, data.username);
          filled.push(t.username);
        }
        if (t.password && data.password && (await unlock(t.password))) {
          setValue(t.password, data.password);
          filled.push(t.password);
        }
      }
      if (data.otp && t.otp.length && (otpOnly || t.otp.every((o) => o !== t.username && o !== t.password))) {
        filled.push(...fillOtp(t.otp, data.otp));
      }
    } finally {
      filling = false;
    }
    filled.forEach((f) => ui.flash(f));
    return filled.length;
  }

  async function fillItem({ id: itemId, accountId }: { id: string; accountId?: string }, anchor: HTMLInputElement | null) {
    try {
      const data = await send("cs:fill", { itemId, accountId });
      const filled = await doFill(data, anchor);
      if (anchor && filled && state?.autoSignIn) await signInAfterFill(anchor);
      // a sign-in in two steps: only the username had a field, so offer the password on the next page
      if (anchor && classify(anchor) !== "otp") void send("cs:bar", data.password && !findTarget(anchor).password ? { op: "finish-set", itemId, accountId } : { op: "finish-clear" }).catch(() => {});
    } catch (e) {
      ui.toast(e instanceof Error ? e.message : t("Couldn't fill"));
    }
  }

  /** "Sign in automatically": not on sign-up and change-password forms, where filling isn't the last step */
  async function signInAfterFill(anchor: HTMLInputElement) {
    if (classify(anchor) === "otp") return submitFrom(anchor, true);
    const { password } = findTarget(anchor);
    if (password && isNewPasswordField(password)) return;
    if (!password && classify(anchor) === "username" && stepOf(anchor) !== "yes") return;
    await submitFrom(anchor);
  }

  /** a generated password goes into the field and the confirmation field after it */
  function fillPassword(password: string, anchor: HTMLInputElement | null): number {
    suppressMenuUntil = Date.now() + 1500;
    ui.closeMenu();
    const scope = anchor?.form ?? document;
    const pws = passwordFields(scope);
    let targets: HTMLInputElement[];
    if (anchor && anchor.type === "password") targets = pws.slice(Math.max(0, pws.indexOf(anchor)), pws.indexOf(anchor) + 2);
    else {
      const fresh = pws.filter((p) => isNewPasswordField(p));
      targets = (fresh.length ? fresh : pws).slice(-2);
      if (pws.length >= 3) targets = pws.slice(1, 3); // current / new / confirm
    }
    targets.forEach((t) => {
      setValue(t, password);
      ui.flash(t);
    });
    return targets.length;
  }

  // ───────────────────────────── inline menu ─────────────────────────────

  /** arrow keys / Enter typed while the menu is still being opened (replayed once it's open) */
  let opening: { field: HTMLElement; keys: string[] } | null = null;

  async function openMenuFor(field: HTMLElement, t: Target, auto: boolean) {
    try {
      if ("form" in t) await buildFormMenu(field, t.form, auto);
      else if ("ssh" in t) await buildSshMenu(field, auto);
      else if (field instanceof HTMLInputElement) await buildMenu(field, t.login, auto);
    } catch {
      /* extension reloaded or unavailable */
    }
    const o = opening;
    if (o?.field === field) {
      opening = null;
      if (ui.menuOpen) for (const key of o.keys) ui.menuKey({ key } as KeyboardEvent);
    }
  }

  async function fillFormItem({ id: itemId, accountId }: { id: string; accountId?: string }) {
    suppressMenuUntil = Date.now() + 400;
    ui.closeMenu();
    try {
      const r = await send("cs:fillForm", { itemId, accountId });
      if (!r.filled) ui.toast(t("No fields to fill here"));
    } catch (e) {
      ui.toast(e instanceof Error ? e.message : t("Couldn't fill"));
    }
  }

  /** cards in card fields, identities in address fields */
  async function buildFormMenu(field: HTMLElement, kind: FormKind, auto: boolean) {
    const st = await refreshState();
    if (!st || !st.inlineMenu || (auto && focused !== field)) return;
    const h = host();
    const openPopup = () => void send("cs:openPopup").catch(() => {});
    if (st.phase !== "unlocked") {
      if (auto) return;
      const subtitle = kind === "card" ? t("to fill cards on {host}", { host: h }) : t("to fill addresses on {host}", { host: h });
      return ui.openMenu(field, [{ kind: "unlock", title: st.phase === "setup" ? t("Sign in to OpenPassword") : t("Unlock OpenPassword"), subtitle, onChoose: openPopup }], { host: h });
    }
    if (kind === "card" && !window.isSecureContext) {
      if (!auto) ui.toast(t("OpenPassword only fills cards on secure (HTTPS) pages."));
      return;
    }
    const { items } = await send("cs:formItems", { kind });
    const rows: MenuRow[] = items.map((it) => ({ kind, title: it.title, subtitle: it.subtitle, itemId: it.id, accountId: it.accountId, onChoose: () => void fillFormItem(it) }));
    if (auto && (!rows.length || focused !== field || Date.now() < suppressMenuUntil)) return;
    ui.openMenu(field, rows, { host: h, emptyText: kind === "card" ? t("No credit cards saved in OpenPassword") : t("No identities saved in OpenPassword") });
  }

  /** the vault's SSH keys, to put a public key into the box */
  async function buildSshMenu(field: HTMLElement, auto: boolean) {
    const st = await refreshState();
    if (!st || !st.inlineMenu || (auto && focused !== field)) return;
    const h = host();
    if (st.phase !== "unlocked") {
      if (auto) return;
      const openPopup = () => void send("cs:openPopup").catch(() => {});
      return ui.openMenu(field, [{ kind: "unlock", title: st.phase === "setup" ? t("Sign in to OpenPassword") : t("Unlock OpenPassword"), subtitle: t("to add an SSH public key on {host}", { host: h }), onChoose: openPopup }], { host: h });
    }
    const { keys } = await send("cs:sshKeys");
    const rows: MenuRow[] = keys.map((k) => ({ kind: "sshKey", title: k.title, subtitle: `${t("Public key")} · ${k.keyType} · ${k.fingerprint.slice(0, 19)}…`, accountId: k.accountId, onChoose: () => void fillSshKey(k, field) }));
    if (auto && (!rows.length || focused !== field || Date.now() < suppressMenuUntil)) return;
    ui.openMenu(field, rows, { host: h, emptyText: t("No SSH keys saved in OpenPassword") });
  }

  async function fillSshKey({ itemId, accountId }: { itemId: string; accountId?: string }, field: HTMLElement) {
    suppressMenuUntil = Date.now() + 1500;
    ui.closeMenu();
    try {
      const { publicKey } = await send("cs:sshPublicKey", { itemId, accountId });
      if (!(field instanceof HTMLTextAreaElement) || !field.isConnected || !sshKeyPage(location.href)) return;
      whileFilling(() => setValue(field, publicKey));
      ui.flash(field);
    } catch (e) {
      ui.toast(e instanceof Error ? e.message : t("Couldn't fill"));
    }
  }

  async function buildMenu(field: HTMLInputElement, kind: FieldKind, auto: boolean) {
    const st = await refreshState();
    if (!st || !st.inlineMenu || (auto && focused !== field)) return;
    const rows: MenuRow[] = [];
    const h = host();
    const openPopup = () => void send("cs:openPopup").catch(() => {});
    if (st.phase !== "unlocked") {
      if (auto && !(passkeys?.conditional?.locked && kind === "username")) return;
      rows.push(
        st.phase === "setup"
          ? { kind: "unlock", title: t("Sign in to OpenPassword"), subtitle: t("Set up the extension to fill logins"), onChoose: openPopup }
          : { kind: "unlock", title: t("Unlock OpenPassword"), subtitle: passkeys?.conditional?.locked ? t("to sign in to {host} with a passkey", { host: h }) : t("to fill logins on {host}", { host: h }), onChoose: openPopup },
      );
      return ui.openMenu(field, rows, { host: h });
    }
    if (passkeys?.conditional?.locked) await passkeys.refreshConditional();
    if (passkeys?.conditional && kind === "username") {
      for (const c of passkeys.conditional.candidates)
        rows.push({ kind: "passkey", title: c.userName || c.userDisplayName || t("Passkey"), subtitle: `${t("Passkey")} · ${c.itemTitle}`, onChoose: () => void passkeys.chooseConditional(c.credentialId) });
    }
    if (kind === "new-password" || (kind === "password" && isNewPasswordField(field))) {
      const { password, id } = await send("generate", { maxLength: field.maxLength, minLength: field.minLength, passwordRules: field.getAttribute("passwordrules") ?? "" });
      const use = () => {
        fillPassword(password, field);
        void send("cs:generatedUsed", { id }).catch(() => {});
      };
      rows.push({ kind: "generate", title: t("Use suggested password"), subtitle: st.hideGenerated ? "••••••••••••" : password, onChoose: use });
    }
    const { items, social } = await send("cs:matches");
    const list = kind === "otp" ? items.filter((i) => i.hasOtp) : items.filter((i) => i.hasPassword || i.username);
    for (const it of list)
      rows.push({ kind: "login", title: it.title, subtitle: kind === "otp" ? t("Fill one-time code") : it.username || t("No username"), iconDomain: it.iconDomain, accountId: it.accountId, onChoose: () => void fillItem(it, field) });
    if (kind !== "otp") for (const e of social ?? []) rows.push(socialRow(e));
    // another account is locked: what's looked for may be in there (always shown when a passkey of its is asked for)
    const passkeyLocked = !!passkeys?.conditional?.locked && kind === "username";
    if (st.lockedAccounts && (passkeyLocked || !auto))
      rows.push({ kind: "unlock", title: t("Unlock another account"), subtitle: passkeyLocked ? t("to sign in to {host} with a passkey", { host: h }) : t("to fill logins on {host}", { host: h }), onChoose: openPopup });
    if (auto && (!rows.length || focused !== field || Date.now() < suppressMenuUntil)) return;
    ui.openMenu(field, rows, { host: h, emptyText: kind === "otp" ? t("No one-time codes saved for {host}", { host: h }) : t("No logins saved for {host}", { host: h }) });
  }

  const socialRow = (e: SocialEntry): MenuRow => ({
    kind: "social",
    title: t("Sign in with {provider}", { provider: e.providerName }),
    letter: e.providerName,
    subtitle: e.account ? `${e.account} · ${e.itemTitle}` : e.itemTitle,
    accountId: e.accountId,
    iconDomain: providerIconDomain(socialProvider(e.provider)),
    color: socialProvider(e.provider).color,
    onChoose: () => {
      void send("cs:socialUsed", { itemId: e.itemId, accountId: e.accountId }).catch(() => {});
      socialSignIn(e.provider, e.account);
    },
  });

  /** clicks the site's "Sign in with <provider>" button; a reminder when it's in the provider's own iframe or missing */
  function socialSignIn(provider: string, account?: string): boolean {
    const name = socialProvider(provider).name;
    const buttons = providerButtons().filter((b) => b.provider.id === provider);
    const btn = buttons.find((b) => !b.frame);
    // (toasts are in the page: no account names in them)
    void account;
    if (btn) {
      ui.flash(btn.el);
      ui.toast(t("Signing in with {provider}…", { provider: name }));
      btn.el.click();
      return true;
    }
    ui.toast(buttons.length ? t("Choose “Sign in with {provider}”", { provider: name }) : t("Use “Sign in with {provider}” — OpenPassword couldn't find the button on this page", { provider: name }));
    if (buttons[0]) ui.flash(buttons[0].el);
    return false;
  }

  async function onFieldFocus(field: HTMLElement, t: Target) {
    const st = await refreshState();
    if (!st?.inlineMenu || focused !== field) return;
    if ("form" in t) {
      // no badge where there's nothing to fill (no saved cards / identities, or locked: the badge still offers to unlock)
      const count = t.form === "card" ? st.cards : st.identities;
      if (st.phase === "unlocked" && !count) return;
      if (t.form === "card" && !window.isSecureContext) return;
    }
    // an email field that isn't for signing in (a site asking for a passkey there is signing in)
    if ("login" in t && t.login === "username" && !st.usernames && !passkeys?.conditional && isUsernameSuggestion(field as HTMLInputElement)) return;
    ui.showBadge(field);
    if (Date.now() < suppressMenuUntil || (field as HTMLInputElement).value) return;
    void openMenuFor(field, t, true);
  }

  // a choice in our frame that may not have been the person's (covered / see-through frame): offer the popup
  ui.onBlocked = () => void send("cs:openPopup").catch(() => {});

  ui.onBadgeClick = (field) => {
    field.focus({ preventScroll: true });
    void openMenuFor(field, targetOf(field) ?? { login: "username" }, false);
  };

  if (passkeys)
    passkeys.onConditionalChange = () => {
      const f = focusedField();
      if (f && classify(f) === "username" && !f.value) void openMenuFor(f, { login: "username" }, true);
      else if (!passkeys.conditional && ui.menuOpen && f && classify(f) === "username") void openMenuFor(f, { login: "username" }, false);
    };

  document.addEventListener(
    "focusin",
    (e) => {
      if (!alive() || ui.owns(e.target)) return;
      const el = e.composedPath()[0] as Element;
      if (filling) return;
      const t = targetOf(el);
      if (!t) {
        if (focused && focused !== el) {
          focused = null;
          focusedKind = null;
          ui.hideFieldUi();
        }
        return;
      }
      if (focused === el) return;
      focused = el as HTMLElement;
      focusedKind = t;
      void onFieldFocus(focused, t);
    },
    true,
  );

  document.addEventListener(
    "focusout",
    () => {
      setTimeout(() => {
        if (ui.owns(document.activeElement)) return;
        const a = deepActive();
        if (focused && a !== focused) {
          focused = null;
          focusedKind = null;
          ui.hideFieldUi();
        }
      }, 150);
    },
    true,
  );

  // typing elsewhere means the person isn't picking from the menu
  document.addEventListener(
    "input",
    (e) => {
      if (!alive() || !e.isTrusted || !ui.menuOpen || e.composedPath()[0] !== focused) return;
      // typing part of a username, or of a card's or identity's name, looks it up in the open menu
      if (focusedKind && ("form" in focusedKind || ("login" in focusedKind && focusedKind.login === "username"))) ui.filterMenu((focused as HTMLInputElement).value);
      else ui.closeMenu();
    },
    true,
  );

  document.addEventListener(
    "mousedown",
    (e) => {
      if (ui.menuOpen && !ui.owns(e.target) && e.composedPath()[0] !== focused) ui.closeMenu();
    },
    true,
  );

  // ───────────────────────────── pasting secrets ─────────────────────────────

  /** puts text where the cursor is, as pasting would (undo keeps working); falls back to setting the value */
  function insertText(el: HTMLInputElement, text: string) {
    el.focus({ preventScroll: true });
    if (!document.execCommand("insertText", false, text)) whileFilling(() => setValue(el, text));
  }

  let secretKeyWarned = 0;
  document.addEventListener(
    "paste",
    (e) => {
      if (!e.isTrusted || !alive() || !state || state.isAppOrigin) return;
      const text = e.clipboardData?.getData("text/plain") ?? "";
      // (before signing in, OpenPassword doesn't know the server's address, where the Secret Key belongs)
      if (state.phase !== "setup" && hasSecretKey(text)) {
        if (Date.now() - secretKeyWarned < 15_000) return;
        secretKeyWarned = Date.now();
        e.preventDefault();
        e.stopImmediatePropagation();
        return ui.toast(t("OpenPassword stopped a Secret Key from being pasted here: only your own server needs it. Paste again to allow it."));
      }
      const el = e.composedPath()[0];
      if (!state.pasteWarning || state.phase !== "unlocked" || !text || !(el instanceof HTMLInputElement) || el.type !== "password") return;
      // the page gets nothing until the background has compared it with the saved passwords
      e.preventDefault();
      e.stopImmediatePropagation();
      void (async () => {
        const r = await send("cs:pasteCheck", { password: text }).catch(() => null);
        if (r?.savedFor && !(await ui.askPaste({ host: host(), savedFor: r.savedFor }))) return;
        if (el.isConnected) insertText(el, text);
      })();
    },
    true,
  );

  // ───────────────────────────── save prompts ─────────────────────────────

  let lastCapture = { key: "", at: 0 };

  function scopeFor(el: Element | null): ParentNode {
    if (!el) return document;
    const form = (el as HTMLInputElement).form ?? el.closest("form");
    if (form) return form;
    let n: Element | null = el;
    for (let i = 0; n && i < 8; i++, n = n.parentElement) if (n.querySelector('input[type="password"]')) return n;
    return document;
  }

  async function showPrompt(p: PromptInfo) {
    if (!isTop || state?.hidden) return;
    ui.showPrompt(p, async (action, prompt, extra) => {
      try {
        const r = await send("cs:promptAction", { id: prompt.id, action, account: extra.account });
        return { next: r.next ?? null };
      } catch (e) {
        return { error: e instanceof Error ? e.message : t("Couldn't save") };
      }
    });
  }

  let lastFormCapture = { key: "", at: 0 };

  /** a submitted checkout / address form: offer to save the card and the address */
  function captureCardOrAddress(from: Element | null) {
    if (!alive() || state?.isAppOrigin || state?.hidden || state?.offerToSaveForms === false || state?.phase !== "unlocked") return;
    const c = captureForm(from);
    if (!c.card && !c.identity) return;
    const key = JSON.stringify(c);
    if (key === lastFormCapture.key && Date.now() - lastFormCapture.at < 4000) return;
    lastFormCapture = { key, at: Date.now() };
    void send("cs:capturedForm", c)
      .then((r) => r.prompt && showPrompt(r.prompt))
      .catch(() => {});
  }

  function capture(from: Element | null) {
    if (!alive() || state?.isAppOrigin || state?.hidden || state?.offerToSave === false) return;
    const scope = scopeFor(from);
    const pws = passwordFields(scope).filter((p) => p.value && classify(p) !== "otp");
    let username = "";
    let password = "";
    let oldPassword: string | undefined;
    if (!pws.length) {
      const u = standaloneUsername(scope);
      if (!u?.value || !isVisible(u)) return;
      void send("cs:captured", { username: u.value, password: "", usernameOnly: true }).catch(() => {});
      return;
    }
    if (pws.length === 1) password = pws[0].value;
    else if (pws.length === 2) {
      if (pws[0].value === pws[1].value) password = pws[0].value; // sign up: new + confirm
      else {
        oldPassword = pws[0].value; // change password: current + new
        password = pws[1].value;
      }
    } else {
      oldPassword = pws[0].value;
      password = pws[pws.length - 1].value;
    }
    username = usernameFor(pws[0])?.value ?? "";
    const key = `${username}\u0000${password}\u0000${oldPassword ?? ""}`;
    if (key === lastCapture.key && Date.now() - lastCapture.at < 4000) return;
    lastCapture = { key, at: Date.now() };
    void send("cs:captured", { username, password, oldPassword })
      .then((r) => r.prompt && showPrompt(r.prompt))
      .catch(() => {});
  }

  document.addEventListener(
    "submit",
    (e) => {
      submittedAt = performance.now();
      if (!e.isTrusted) return;
      capture(e.target as Element);
      captureCardOrAddress(e.target as Element);
    },
    true,
  );

  document.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted || !alive() || ui.owns(e.target)) return;
      const t = (e.composedPath()[0] as Element)?.closest?.('button, input[type="submit"], input[type="button"], input[type="image"], [role="button"], a');
      if (!t) return;
      const form = (t as HTMLButtonElement).form ?? t.closest("form");
      const label = (t.textContent || (t as HTMLInputElement).value || t.getAttribute("aria-label") || "").toLowerCase();
      if (!form && !/log ?in|sign ?in|sign ?up|continue|next|submit|register|create|save|update|change|verify|confirm|pay|order|checkout|check out|purchase|buy|place|complete|add/.test(label)) return;
      capture(form ?? t);
      captureCardOrAddress(form ?? t);
    },
    true,
  );

  document.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted || !alive()) return;
      if (ui.menuOpen && ui.menuKey(e)) {
        e.preventDefault();
        e.stopPropagation();
        return;
      }
      const f = e.composedPath()[0];
      // the menu is on its way (opened by ArrowDown just now): keep the keys for it
      if (opening && f === opening.field && (e.key === "ArrowDown" || e.key === "ArrowUp" || (e.key === "Enter" && opening.keys.length))) {
        e.preventDefault();
        e.stopPropagation();
        opening.keys.push(e.key);
        return;
      }
      // (in a key box with text in it, the arrows move the cursor)
      if (e.key === "ArrowDown" && f === focused && focused && focusedKind && !ui.menuOpen && state?.inlineMenu && !(focused instanceof HTMLTextAreaElement && focused.value)) {
        e.preventDefault();
        opening = { field: focused, keys: ["ArrowDown"] };
        void openMenuFor(focused, focusedKind, false);
      } else if (e.key === "Enter" && f instanceof HTMLInputElement) {
        if (classify(f)) capture(f);
        if (focusedKind && "form" in focusedKind && f === focused) captureCardOrAddress(f);
      }
    },
    true,
  );

  // ───────────────────────────── messages from the background ─────────────────────────────

  /** keyboard shortcut: fill-login fills whatever the focused field is for; fill-card / fill-identity are explicit */
  async function commandFill(command: Command) {
    if (isTop) {
      const a = document.activeElement;
      if (a && (a.tagName === "IFRAME" || a.tagName === "FRAME")) return; // the focused frame handles it
    } else if (!document.hasFocus()) return;
    const st = await refreshState();
    if (!st) return;
    if (st.phase !== "unlocked") {
      ui.toast(st.phase === "setup" ? t("Sign in to OpenPassword first") : t("OpenPassword is locked"));
      void send("cs:openPopup").catch(() => {});
      return;
    }
    const target = targetOf(deepActive());
    if (target && "ssh" in target) return void openMenuFor(deepActive() as HTMLElement, target, false);
    const formKind: FormKind | null = command === "fill-card" ? "card" : command === "fill-identity" ? "identity" : target && "form" in target ? target.form : null;
    if (formKind) {
      if (formKind === "card" && !window.isSecureContext) return ui.toast(t("OpenPassword only fills cards on secure (HTTPS) pages."));
      const found = formsHere();
      if (!(formKind === "card" ? found.card : found.identity) && !focusedFormField(formKind)) return ui.toast(formKind === "card" ? t("No card fields on this page") : t("No address fields on this page"));
      const { items } = await send("cs:formItems", { kind: formKind });
      if (!items[0]) return ui.toast(formKind === "card" ? t("No credit cards saved in OpenPassword") : t("No identities saved in OpenPassword"));
      return fillFormItem(items[0]);
    }
    const { items } = await send("cs:matches");
    const anchor = focusedField();
    const pick = classify(anchor) === "otp" ? items.find((i) => i.hasOtp) : items[0];
    if (!pick) return ui.toast(t("No logins saved for {host}", { host: host() }));
    await fillItem(pick, anchor);
  }

  chrome.runtime.onMessage.addListener((msg: TabMsg, _sender, sendResponse) => {
    switch (msg.type) {
      case "bg:fill":
        // the background checked this frame's origin; it may have navigated since
        if (msg.origin && msg.origin !== location.origin) sendResponse({ filled: 0 });
        else {
          const at = focusedField() ?? loginAnchor();
          void doFill(msg.data, focusedField()).then((filled) => {
            sendResponse({ filled });
            if (msg.signIn && filled && at) void signInAfterFill(at);
          });
          return true;
        }
        return false;
      case "bg:fillForm": {
        if (msg.origin !== location.origin) {
          sendResponse({ filled: 0 });
          return false;
        }
        suppressMenuUntil = Date.now() + 400;
        ui.closeMenu();
        const anchor = focusedFormField(msg.data.kind);
        const filled = whileFilling(() => fillForm(msg.data, anchor));
        filled.forEach((f) => ui.flash(f));
        sendResponse({ filled: filled.length });
        return false;
      }
      case "bg:detectForms":
        sendResponse(formsHere());
        return false;
      case "bg:fillPassword":
        sendResponse({ filled: fillPassword(msg.password, focusedField()) });
        return false;
      case "bg:command":
        void commandFill(msg.command);
        sendResponse({});
        return false;
      case "bg:showPrompt":
        void showPrompt(msg.prompt);
        sendResponse({});
        return false;
      case "bg:hidePrompt":
        ui.hidePrompt(msg.id);
        return false;
      case "bg:locked":
        ui.closeMenu();
        ui.hideFieldUi();
        return false;
      case "bg:uiResult":
      case "bg:uiSize":
        ui.handleFrameMessage(msg);
        return false;
      case "bg:checkSignedIn":
        void waitSignedIn(msg.waitMs).then((ok) => sendResponse({ loginUi: !ok }));
        return true;
      case "bg:socialSignIn":
        sendResponse({ clicked: msg.origin === location.origin && socialSignIn(msg.provider, msg.account) });
        return false;
      case "bg:context":
        contextAction(msg.action, msg.password);
        sendResponse({});
        return false;
      case "bg:collectLogin":
        sendResponse(msg.origin === location.origin ? typedLogin() : { username: "", password: "" });
        return false;
    }
    return false;
  });

  // ───────────────────────────── sign-in bar, finish signing in, what's new ─────────────────────────────

  const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

  /** the login field the bar works with: the current password field, else a lone username field (first step of a login) */
  function loginAnchor(): HTMLInputElement | null {
    const pw = passwordFields().find((p) => isVisible(p) && !isNewPasswordField(p));
    if (pw) return pw;
    const u = standaloneUsername(document);
    if (!u || !isVisible(u)) return null;
    const step = stepOf(u);
    return step === "yes" || (step === "maybe" && u.type === "email" && !!u.form && signInButton(u) !== null) ? u : null;
  }

  /** the button that signs in with this field's form (shared/signin.ts decides by the labels); null when none does */
  function signInButton(anchor: HTMLInputElement): HTMLElement | null {
    const form = anchor.form ?? anchor.closest("form");
    const label = (b: HTMLElement) => ((b as HTMLInputElement).value || b.textContent || b.getAttribute("aria-label") || "").trim().slice(0, 80);
    // an icon or a short label may be a passkey, fingerprint or badge button: its other names say so
    const also = (b: HTMLElement) => [b.getAttribute("aria-label"), b.title, b.id, b.querySelector("img")?.alt].filter(Boolean).join(" ").replace(/[-_]/g, " ").slice(0, 200);
    const buttons = [...(form ?? document).querySelectorAll<HTMLElement>('button, input[type="submit"], [role="button"]')].filter((b) => isVisible(b));
    // without a form, only a button that says what it does
    return buttons[pickSubmit(buttons.map((b) => ({ label: label(b), also: also(b), submit: !!form && (b as HTMLButtonElement).type === "submit" })))] ?? null;
  }

  const isEnabled = (b: HTMLElement | null) => !!b && !(b as HTMLButtonElement).disabled && b.getAttribute("aria-disabled") !== "true" && b.getAttribute("aria-busy") !== "true";

  /** clicks the page's own sign-in button, as a person would (frameworks that listen for clicks keep working) */
  async function submitFrom(anchor: HTMLInputElement, code = false) {
    const from = location.href;
    const since = filledAt;
    let enabled = false;
    // a page still loading may not handle its form yet: the browser would then send it as is, even in the address
    for (let i = 0; i < 40 && document.readyState !== "complete"; i++) await sleep(250);
    enabled = isEnabled(signInButton(anchor));
    // many sites go on by themselves once a one-time code is complete: give them the time to
    await sleep(code ? 900 : 250);
    // some buttons are only enabled once the page has noticed the filled fields
    for (let i = 0; i < 8; i++) {
      // gone, or the site went on by itself
      if (submittedAt >= since) return;
      if (!anchor.isConnected || !isVisible(anchor) || !anchor.value || location.href !== from) return;
      const pick = signInButton(anchor);
      if (!pick) break;
      if (isEnabled(pick)) return pick.click();
      if (code && enabled) return; // it was enabled before: the site is checking the code already
      await sleep(200);
    }
    if (!signInButton(anchor) && (anchor.form?.querySelectorAll('input[type="password"]').length ?? 0) === 1) anchor.form?.requestSubmit?.();
  }

  /** Sign in from the bar: fill, then submit. A first step (username only) remembers the login for the next page. */
  async function signInWith({ id: itemId, accountId }: { id: string; accountId?: string }, anchor: HTMLInputElement, submit = true) {
    try {
      const data = await send("cs:fill", { itemId, accountId });
      await doFill(data, anchor);
      await send("cs:bar", data.password && !findTarget(anchor).password ? { op: "finish-set", itemId, accountId } : { op: "finish-clear" }).catch(() => {});
      if (submit) await submitFrom(anchor);
    } catch (e) {
      ui.toast(e instanceof Error ? e.message : t("Couldn't fill"));
    }
  }

  /** "Open and fill": the popup opened this page for a login, so fill it as soon as its form is there */
  async function fillOpened(login: { id: string; accountId?: string }) {
    for (let i = 0; i < 20 && alive(); i++) {
      const anchor = loginAnchor();
      if (anchor) return signInWith(login, anchor, !!state?.autoSignIn);
      await sleep(600);
    }
  }

  async function showSignInBar(tries = 0) {
    if (!alive() || state?.hidden) return;
    const anchor = loginAnchor();
    if (!anchor) {
      if (tries < 6) setTimeout(() => void showSignInBar(tries + 1), 800); // single-page sites draw the form late
      return;
    }
    if ((await send("cs:bar", { op: "dismissed" }).catch(() => null))?.dismissed) return;
    const { items } = await send("cs:matches").catch(() => ({ items: [] as { id: string; accountId?: string; title: string; username: string }[] }));
    const [first, ...rest] = items;
    if (!first) return;
    const bar = ui.signInBar({
      title: first.title,
      username: first.username,
      bottom: state?.barPosition === "bottom",
      others: rest.slice(0, 8).map((i) => ({ id: i.id, title: i.title, username: i.username })),
      onSignIn: (id) => void signInWith(items.find((i) => i.id === id) ?? first, loginAnchor() ?? anchor),
      onClose: () => void send("cs:bar", { op: "dismiss" }).catch(() => {}),
    });
    // it goes with the form: signed in without a new page, or the page turned into something else (a sign-up, a code)
    let gone = 0;
    const watch = setInterval(() => {
      gone = alive() && loginAnchor() ? 0 : gone + 1;
      if (gone < 2) return;
      bar.close();
      clearInterval(watch);
    }, 700);
  }

  /** the second step of a sign-in started on an earlier page (or earlier on this one): offer to finish it */
  function watchFinish({ id: itemId, accountId }: { id: string; accountId?: string }) {
    const deadline = Date.now() + 120_000;
    let pill: { close: () => void } | null = null;
    const find = () => passwordFields().find((p) => isVisible(p) && !isNewPasswordField(p) && !p.value);
    const stop = () => {
      clearInterval(timer);
      obs.disconnect();
      look.stop();
      pill?.close();
      pill = null;
    };
    const finish = async (pw: HTMLInputElement) => {
      try {
        await doFill(await send("cs:fill", { itemId, accountId }), pw);
        await send("cs:bar", { op: "finish-clear" }).catch(() => {});
        await submitFrom(pw);
      } catch (e) {
        ui.toast(e instanceof Error ? e.message : t("Couldn't fill"));
      }
    };
    const check = () => {
      if (!alive() || Date.now() > deadline) return stop();
      const pw = find();
      if (pw && !pill) {
        pill = ui.finishPill(
          () => (stop(), void finish(pw)),
          () => (stop(), void send("cs:bar", { op: "finish-clear" }).catch(() => {})),
        );
      } else if (!pw && pill) {
        pill.close();
        pill = null;
      }
    };
    const look = throttled(check, 150);
    const obs = new MutationObserver(look);
    obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["style", "class", "hidden", "type"] });
    const timer = setInterval(look, 700);
    check();
  }

  /** a page that sets up an authenticator app: offer to save its key as the login's one-time password */
  function watchOtpSetup() {
    const deadline = Date.now() + 180_000;
    const offered = new Set<string>();
    const stop = () => {
      clearInterval(timer);
      obs.disconnect();
      look.stop();
    };
    const offer = async (value: string) => {
      offered.add(value);
      const { items } = await send("cs:otpItems").catch(() => ({ items: [] }));
      if (!items.length) return;
      stop();
      ui.otpCard({
        items,
        onClose: () => {},
        onSave: async (itemId) => {
          try {
            const { accountId } = items.find((i) => i.id === itemId) ?? {};
            const saved = await send("cs:otpSave", { itemId, accountId, value });
            ui.toast(t("One-time password saved to {title}", { title: saved.title }));
            // the site wants the first code to confirm: fill it
            const data = await send("cs:fill", { itemId, accountId });
            const boxes = otpFields().filter((f) => isVisible(f));
            if (data.otp && boxes.length) whileFilling(() => fillOtp(boxes, data.otp as string).forEach((f) => ui.flash(f)));
          } catch (e) {
            ui.toast(e instanceof Error ? e.message : t("Couldn't save"));
            throw e;
          }
        },
      });
    };
    const check = async () => {
      if (!alive() || Date.now() > deadline) return stop();
      if (!maybeSetupPage()) return;
      const found = otpInText() ?? (await otpInQr());
      if (found && !offered.has(found)) await offer(found);
    };
    const look = throttled(check, 800);
    const obs = new MutationObserver(look);
    obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["src", "style", "class", "hidden"] });
    const timer = setInterval(look, 2500);
    look();
  }

  /** a vendor's page that shows an API key it has just made: offer to save it (the background asks once per key) */
  function watchApiKeys() {
    let told = "";
    let toldAt = 0;
    const look = throttled(async () => {
      if (!alive()) return stop();
      if (!apiVendor(location.href) || state?.hidden) return;
      const found = apiKeysOnPage();
      const key = found.map((f) => f.key).join(" ");
      if (!key || (key === told && Date.now() - toldAt < 30_000)) return;
      [told, toldAt] = [key, Date.now()];
      const r = await send("cs:apiKeys", { found }).catch(() => null);
      if (r?.prompt) void showPrompt(r.prompt);
    }, 700);
    const obs = new MutationObserver(look);
    const timer = setInterval(look, 5000);
    const stop = () => {
      clearInterval(timer);
      obs.disconnect();
      look.stop();
    };
    obs.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
    look();
  }

  async function showAnnouncement() {
    const r = await send("cs:bar", { op: "announce" }).catch(() => null);
    if (!r?.announce) return;
    ui.announce({
      title: t("Sign in with one click"),
      body: t("OpenPassword now shows a bar at the top of login pages, and offers to finish a two-step sign-in on the next page. You can turn this off in the extension's settings."),
      primary: t("View settings"),
      onPrimary: () => void send("cs:openPopup").catch(() => {}),
    });
  }

  async function startSignInUi(st: ContentState, savePromptShown: boolean) {
    if (st.phase !== "unlocked") return;
    const finish = await send("cs:bar", { op: "finish-get" }).catch(() => null);
    if (finish?.itemId && finish.open) return fillOpened({ id: finish.itemId, accountId: finish.accountId });
    if (st.hidden) return;
    if (st.offerToSave) watchOtpSetup();
    if (savePromptShown) return;
    if (finish?.itemId && st.signInBar) return watchFinish({ id: finish.itemId, accountId: finish.accountId });
    if (st.signInBar) void showSignInBar();
    void showAnnouncement();
  }

  // a prompt from the previous page (most sign-ins navigate after submitting)
  const onReady = async () => {
    const st = await refreshState();
    if (!isTop || !st || st.isAppOrigin) return;
    // let the page render: whether it still shows a login UI decides a "Sign in with …" prompt
    await new Promise((r) => setTimeout(r, document.readyState === "complete" ? 600 : 1200));
    const r = await send("cs:pendingPrompt", { loginUi: loginUiVisible() }).catch(() => null);
    if (r?.prompt) void showPrompt(r.prompt);
    // (its sites are single-page apps: the page for keys may come later)
    if (st.offerToSaveApiKeys && st.phase !== "setup" && apiVendor(location.origin, true)) watchApiKeys();
    void startSignInUi(st, !!r?.prompt);
  };

  // ───────────────────────────── "Sign in with …" ─────────────────────────────

  const onProviderPage = providerPage();
  const socialIntent = (provider: string) => {
    if (!alive() || state?.isAppOrigin) return;
    void send("cs:socialIntent", { provider }).catch(() => {});
  };
  document.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted || !alive() || ui.owns(e.target)) return;
      const t = e.composedPath()[0] as Element;
      if (onProviderPage) {
        // the provider's own pages: its button inside a site (an iframe), or the account the person picks
        if (!isTop) socialIntent(onProviderPage.id);
        const a = accountFromClick(t);
        if (a) void send("cs:socialAccount", { account: a }).catch(() => {});
        return;
      }
      const p = providerOfClick(t);
      if (p) socialIntent(p.id);
    },
    true,
  );
  if (onProviderPage)
    document.addEventListener(
      "submit",
      (e) => {
        if (!e.isTrusted || !alive()) return;
        const a = accountFromForm(e.target as Element);
        if (a) void send("cs:socialAccount", { account: a }).catch(() => {});
      },
      true,
    );
  // a click into a provider's iframe (Google Identity Services) moves the focus into it
  window.addEventListener("blur", () => {
    setTimeout(() => {
      const a = document.activeElement;
      if (!(a instanceof HTMLIFrameElement) || !a.src) return;
      const p = providerFromHints({ frameSrc: a.src });
      if (p) socialIntent(p.id);
    }, 0);
  });

  // ───────────────────────────── context menu ─────────────────────────────

  let contextTarget: Element | null = null;
  document.addEventListener("contextmenu", (e) => e.isTrusted && (contextTarget = e.composedPath()[0] as Element), true);

  function contextAction(action: "fill-login" | "fill-card" | "fill-identity" | "generate", password?: string) {
    const el = contextTarget?.isConnected ? contextTarget : deepActive();
    if (el instanceof HTMLElement) el.focus({ preventScroll: true });
    if (action !== "generate") return void commandFill(action);
    if (!(el instanceof HTMLInputElement) || !password) return;
    if (el.type === "password") fillPassword(password, el);
    else {
      whileFilling(() => setValue(el, password));
      ui.flash(el);
    }
    // the generated password isn't saved anywhere yet: offer to save it right away
    capture(el);
  }

  /** what's typed into this frame's login form (for "Save login" in the popup) */
  function typedLogin(): { username: string; password: string } {
    const anchor = focusedField();
    const scope = anchor ? (anchor.form ?? document) : document;
    const pw = passwordFields(scope).find((p) => p.value) ?? passwordFields(document).find((p) => p.value);
    if (pw) return { username: usernameFor(pw)?.value ?? "", password: pw.value };
    return { username: standaloneUsername(document)?.value ?? "", password: "" };
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => void onReady(), { once: true });
  else void onReady();
}
