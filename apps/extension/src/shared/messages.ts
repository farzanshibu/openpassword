/** Message protocol between the popup / content scripts and the background service worker. */
import type { FileRef, Item, ItemUsageField, PasswordRules } from "@openpassword/core";
import type { ApiKeyFound } from "./apikeys.ts";
import type { CardData, FormKind, IdentityData } from "./formfields.ts";
import type { ItemDraft } from "./itemdraft.ts";
import type { LoginSummary } from "./match.ts";
import type { PrfOptionsJSON, PrfResultJSON } from "./prf.ts";
import { t, type Catalog, type Locale, type LocaleSetting } from "@openpassword/core/i18n/index";

export type Phase = "setup" | "locked" | "unlocked";

export interface Settings {
  /** minutes of system idle time before locking; 0 = never */
  autoLockMinutes: number;
  /** show the OpenPassword badge and inline menu in login fields */
  inlineMenu: boolean;
  /** offer to save new logins and updated passwords */
  offerToSave: boolean;
  /** offer to save new cards and addresses typed into forms (and update saved ones) */
  offerToSaveForms: boolean;
  /** offer to save API keys that their vendor's own site has just made */
  offerToSaveApiKeys: boolean;
  /** a bar at the top of login pages: sign in with one click, and finish two-step sign-ins */
  signInBar: boolean;
  /** where the sign-in bar goes */
  barPosition: "top" | "bottom";
  /** press the page's sign-in button after a login chosen in the menu or the popup was filled */
  autoSignIn: boolean;
  /** cards / addresses in the inline menu */
  suggestCards: boolean;
  suggestIdentities: boolean;
  /** saved usernames in email and username fields that aren't for signing in: sign-up forms, email fields elsewhere */
  suggestUsernames: boolean;
  /** save passkeys and sign in with them (off: the browser handles them) */
  passkeys: boolean;
  /** warn when a saved password is pasted into another website */
  pasteWarning: boolean;
  /** show suggested passwords as dots */
  hideGenerated: boolean;
  /** OpenPassword's own language; "system" follows the browser */
  language: LocaleSetting;
  /** where new items go, when I may create items there ("": the first vault that takes them) */
  defaultVaultId: string;
  /** look up passwords and websites in known data breaches (breaches.ts) */
  breachChecks: boolean;
  /** the account new logins, cards and passkeys are saved to ("": the first one) */
  defaultAccount: string;
  /** ask in a window of OpenPassword's own before anything is filled into a page */
  askLogins: boolean;
  askCards: boolean;
  askIdentities: boolean;
  /** offer logins when a site asks for one in the browser's own sign-in pop-up (HTTP authentication) */
  basicAuth: boolean;
}

export const DEFAULT_SETTINGS: Settings = { autoLockMinutes: 10, inlineMenu: true, offerToSave: true, offerToSaveForms: true, offerToSaveApiKeys: true, signInBar: true, barPosition: "top", autoSignIn: false, suggestCards: true, suggestIdentities: true, suggestUsernames: true, passkeys: true, pasteWarning: true, hideGenerated: false, language: "system", defaultVaultId: "", breachChecks: false, defaultAccount: "", askLogins: false, askCards: false, askIdentities: false, basicAuth: true };
export const DEFAULT_SERVER_URL = "http://localhost:3000";

/** One signed-in account, as the popup lists it. */
export interface AccountSummary {
  /** its id on this device: what requests name it by */
  id: string;
  /** "setup": its sign-in details are out of date, so it needs a new sign-in */
  phase: Phase;
  serverUrl: string;
  email: string | null;
  userName: string | null;
  accountName: string | null;
  sso: boolean;
  offline: boolean;
  reconnect: boolean;
  lastSyncedAt: number | null;
  syncError: string | null;
  lockReason: string | null;
  policyAutoLockMinutes: number | null;
  /** new items are saved here */
  isDefault: boolean;
}

/** The state of one account (`accountId`: the one asked for, else the current one), and the list of all of them. */
export interface PublicState {
  phase: Phase;
  accountId: string | null;
  accounts: AccountSummary[];
  /** unlocking with the desktop app: possible in this browser, and set up */
  desktop: { supported: boolean; connected: boolean };
  serverUrl: string;
  email: string | null;
  userName: string | null;
  accountName: string | null;
  mfaPending: boolean;
  /** what the pending two-factor challenge accepts, and how a Duo prompt is going */
  mfa: { totp: boolean; duo: boolean; duoWaiting: boolean; duoError: string | null } | null;
  /** single sign-on account: unlocking goes through the identity provider, not a password */
  sso: boolean;
  /** signed in with single sign-on, waiting for this browser to be approved */
  ssoWaiting: boolean;
  ssoError: string | null;
  settings: Settings;
  /** the account's auto-lock policy, which caps the local setting */
  policyAutoLockMinutes: number | null;
  lastSyncedAt: number | null;
  syncError: string | null;
  lockReason: string | null;
  /** unlocked from the offline copy on this device (the server can't be reached): read-only */
  offline: boolean;
  /** offline, and the server answers again, but reconnecting needs a new sign-in (unlock again) */
  reconnect: boolean;
}

export interface VaultSummary {
  id: string;
  name: string;
  type: string;
  /** my effective permissions in the vault (PERM bitmask, see @openpassword/core permissions.ts): use vaultCan() */
  permissions: number;
  /** the account it's in */
  accountId: string;
  accountName: string;
  serverUrl: string;
}

/**
 * What the popup gets instead of a concealed value (password, card number, one-time password secret, SSH key) in
 * vaults without "View and copy passwords": it can still fill them through the background, never show or copy them.
 */
export const HIDDEN_VALUE = "••••••••";

/** what a new browser shows while it waits to be approved (docs/device-linking.md) */
export type SsoLinkView =
  | { kind: "waiting"; failures: number }
  | { kind: "code"; round: number; failures: number; maxFailures: number; approver: { kind: "device" | "admin"; name: string } | null }
  | { kind: "verifying" }
  | { kind: "unlocked" }
  | { kind: "cancelled"; message: string };

export interface PendingSignIn {
  id: string;
  name: string;
  ip: string | null;
  createdAt: number;
}

export interface ApprovalCheck {
  result: "waiting" | "approved" | "mismatch" | "cancelled" | "expired";
  failures: number;
  maxFailures: number;
}

/** what the popup reports about item use (see reportUsage in session.ts) */
export type PopupUsage = "open" | "copy" | "reveal";

// ───────────── passkeys (WebAuthn options/credentials, binary values as base64url) ─────────────

export interface CredDescriptorJSON {
  id: string;
  type: string;
  transports?: string[];
}

export interface CreateOptionsJSON {
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: { type: string; alg: number }[];
  timeout?: number;
  excludeCredentials?: CredDescriptorJSON[];
  authenticatorSelection?: {
    authenticatorAttachment?: string;
    residentKey?: string;
    requireResidentKey?: boolean;
    userVerification?: string;
  };
  attestation?: string;
  extensions?: { credProps?: boolean; prf?: Pick<PrfOptionsJSON, "eval"> };
}

export interface GetOptionsJSON {
  challenge: string;
  rpId?: string;
  allowCredentials?: CredDescriptorJSON[];
  userVerification?: string;
  timeout?: number;
  extensions?: { prf?: PrfOptionsJSON };
}

/** RegistrationResponseJSON / AuthenticationResponseJSON (WebAuthn L3 §5.1.8) */
export interface CredentialJSON {
  id: string;
  rawId: string;
  type: "public-key";
  authenticatorAttachment: "platform";
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    attestationObject?: string;
    publicKey?: string;
    publicKeyAlgorithm?: number;
    transports?: string[];
    signature?: string;
    userHandle?: string;
  };
  /** `prf` (its results are secret: for the page that asked only) is there only when the page asked for it */
  clientExtensionResults: { credProps?: { rk: boolean }; prf?: PrfResultJSON };
}

export interface PasskeyCandidate {
  credentialId: string;
  userName: string;
  userDisplayName: string;
  itemTitle: string;
}

export type PasskeyCreateBegin =
  | { status: "ok"; requestId: string; rpId: string; rpName: string; userName: string; targetTitle: string | null; excluded: boolean }
  | { status: "locked" }
  /** OpenPassword is offline (read-only), so it can't save a passkey */
  | { status: "offline"; rpId: string; reconnect: boolean }
  | { status: "fallback" }
  | { status: "error"; name: string; message: string };

export type PasskeyGetBegin =
  | { status: "ok"; requestId: string; rpId: string; candidates: PasskeyCandidate[] }
  | { status: "locked"; known: boolean }
  | { status: "none" }
  | { status: "fallback" }
  | { status: "error"; name: string; message: string };

// ───────────── save / update prompts ─────────────

export interface PromptInfo {
  id: string;
  /** what is offered for saving (missing in prompts from older builds: a login) */
  type?: "login" | "card" | "identity" | "social" | "apiKey";
  kind: "save" | "update";
  host: string;
  username: string;
  itemTitle: string | null;
  /** cards, addresses and API keys: what will be saved (card numbers and keys masked) */
  rows?: { label: string; value: string }[];
  /** "Sign in with …": the provider, the account read from its page (if any) and accounts to choose from */
  provider?: { id: string; name: string };
  account?: string;
  accounts?: string[];
  /** OpenPassword is offline: saving won't work until it reconnects */
  offline: boolean;
  /** the account it's saved to (`accountName`: only when there are several) */
  accountId?: string;
  accountName?: string;
  /** typed while OpenPassword was locked: unlock first, then it offers to save */
  locked?: boolean;
}

/** A Credit Card or Identity item as the inline menu and popup list it (no card number, no CVC). */
export interface FormItemSummary {
  id: string;
  kind: FormKind;
  title: string;
  subtitle: string;
  accountId?: string;
}

/** A saved "Sign in with Google · me@gmail.com" for the current site (inline menu, popup). */
export interface SocialEntry {
  itemId: string;
  accountId?: string;
  fieldId: string;
  itemTitle: string;
  provider: string;
  providerName: string;
  account?: string;
}

// ───────────── OpenPassword's own UI in pages (an extension-origin iframe, see src/frame/frame.ts) ─────────────

export type UiRowKind = "login" | "passkey" | "generate" | "unlock" | "card" | "identity" | "social" | "sshKey";

export interface UiRow {
  id: number;
  kind: UiRowKind;
  title: string;
  subtitle?: string;
  /** domain for a logo from the server's icon service */
  iconDomain?: string | null;
  /** letter-tile colour (providers) */
  color?: string;
  /** what the letter tile takes its letter from, when the title doesn't start with it */
  letter?: string;
  /** a card / identity: filling it needs the frame verified visible, or a confirmation outside the page */
  itemId?: string;
  /** the item's account: the menu closes when that account locks */
  accountId?: string;
}

export interface UiChoice {
  id: string;
  title: string;
  sub?: string;
  /** a passkey (key icon) */
  key?: boolean;
}

export type UiSpec =
  | { type: "menu"; host: string; rows: UiRow[]; emptyText: string }
  | {
      type: "dialog";
      label: string;
      title: string;
      sub: string;
      closable: boolean;
      kv?: [label: string, value: string, mono?: boolean][];
      choicesLabel?: string;
      choices?: UiChoice[];
      selected?: string | null;
      /** a free-text field (shown while no choice, or the "" choice, is selected) */
      input?: { label: string; placeholder: string };
      note?: string;
      offline?: string;
      actions: [action: string, text: string, style?: "primary" | "link"][];
      error?: string;
      busy?: boolean;
      /** the account it's about: the dialog closes when that account locks */
      accountId?: string;
    }
  | { type: "done"; text: string };

/** what the person did in the frame */
export type UiResult = { row: number } | { action: string; choice?: string | null; input?: string } | { escape: true };

/** what a frame's forms can take */
export interface FormsFound {
  card: boolean;
  identity: boolean;
}

export type FormFillData = { kind: "card"; card: CardData } | { kind: "identity"; identity: IdentityData };

export interface FillData {
  username: string;
  password: string;
  otp: string | null;
}

export interface ContentState {
  phase: Phase;
  inlineMenu: boolean;
  offerToSave: boolean;
  /** the language OpenPassword speaks in the page */
  locale: Locale;
  /** pages of our own web app never get save prompts */
  isAppOrigin: boolean;
  offerToSaveForms: boolean;
  offerToSaveApiKeys: boolean;
  signInBar: boolean;
  barPosition: "top" | "bottom";
  autoSignIn: boolean;
  pasteWarning: boolean;
  hideGenerated: boolean;
  /** the person hid OpenPassword on this site: no badge, menu, bar or save prompts */
  hidden: boolean;
  /** how many cards / identities can be filled (0 while locked) */
  cards: number;
  identities: number;
  /** suggest saved usernames outside sign-in forms */
  usernames: boolean;
  /** signed-in accounts that are locked (others may be unlocked) */
  lockedAccounts: number;
}

/** what the confirmation window shows (frame.html?confirm=…) */
export interface ConfirmView {
  kind: "card" | "identity" | "login" | "signin";
  title: string;
  subtitle: string;
  host: string;
  /** the origins that get the data */
  origins: string[];
  /** why it asks */
  why: "covered" | "setting" | "signin";
  /** the browser's sign-in pop-up: which login to use */
  choices?: { id: string; title: string; sub: string }[];
}

/** connecting to the desktop app (frame.html?desktop=1) */
export type DesktopPairView = { step: "connecting" } | { step: "code"; code: string } | { step: "done" } | { step: "failed"; message: string };

/** request → response types, by message type */
export interface Api {
  // popup (extension pages only)
  state: { req: { accountId?: string }; res: PublicState };
  duoStart: { req: object; res: object };
  /** single sign-on: opens the identity provider in a tab (sso.ts) */
  ssoStart: { req: { serverUrl?: string; email?: string; accountId?: string }; res: object };
  ssoLinkPoll: { req: object; res: SsoLinkView };
  ssoLinkSubmit: { req: { code: string }; res: object };
  ssoCancel: { req: object; res: object };
  /** approving my other new devices from a trusted single sign-on browser */
  pendingDevices: { req: object; res: { devices: PendingSignIn[] } };
  approveStart: { req: { deviceId: string }; res: { code: string } };
  approveCheck: { req: object; res: ApprovalCheck };
  approveStop: { req: object; res: object };
  denyDevice: { req: { deviceId: string }; res: object };
  signIn: { req: { serverUrl: string; email: string; secretKey: string; password: string }; res: { mfa: boolean } };
  mfa: { req: { code: string }; res: object };
  cancelMfa: { req: object; res: object };
  unlock: { req: { password: string; accountId?: string }; res: { mfa: boolean; offline?: boolean } };
  /** one account, or without `accountId` all of them */
  lock: { req: { accountId?: string }; res: object };
  /** offline without a server session and the server is back: lock, so the next unlock signs in again */
  reconnect: { req: { accountId?: string }; res: object };
  signOut: { req: { accountId?: string }; res: object };
  items: { req: object; res: { items: Item[]; vaults: VaultSummary[]; serverUrl: string } };
  sync: { req: { accountId?: string }; res: PublicState };
  fillTab: { req: { tabId: number; itemId: string; accountId?: string }; res: { filled: number } };
  fillPassword: { req: { tabId: number; password: string }; res: { filled: number } };
  /** which kinds of forms the tab's page has (for the popup's card / identity suggestions) */
  detectForms: { req: { tabId: number }; res: FormsFound };
  icons: { req: { domains: string[] }; res: { icons: Record<string, string | null> } };
  /** the popup opened an item, or revealed / copied a field (ids and the field's kind only) */
  usage: { req: { itemId: string; accountId?: string; action: PopupUsage; field?: ItemUsageField }; res: object };
  /** "Sign in with …" entries for the tab's site */
  socialFor: { req: { tabId: number }; res: { entries: SocialEntry[] } };
  /** clicks the site's provider button for a saved sign-in method (or shows a reminder there) */
  socialSignIn: { req: { tabId: number; itemId: string; accountId?: string; fieldId: string }; res: { clicked: boolean } };
  /** saves the login typed into the tab's page (or updates the saved one); `fallback`: nothing typed, save the site anyway */
  saveLoginFromTab: { req: { tabId: number }; res: { title: string; itemId: string; updated: boolean } };
  /** the inline menu on the tab's site: hidden? */
  inlineMenuHidden: { req: { tabId: number }; res: { host: string | null; hidden: boolean } };
  setInlineMenuHidden: { req: { tabId: number; hidden: boolean }; res: { host: string | null; hidden: boolean } };
  /** on how many sites OpenPassword is hidden; `clear` shows it on all of them again */
  hiddenSites: { req: { clear?: boolean }; res: { count: number } };
  /** opens the login's website in a new tab and fills it there */
  openAndFill: { req: { itemId: string; accountId?: string }; res: object };
  saveSettings: { req: { settings: Partial<Settings> }; res: PublicState };
  clipboardCopied: { req: { hash: string }; res: object };
  /** a password for a page's field, following what the field and Apple's list say the site accepts; `id`: see cs:generatedUsed */
  generate: { req: { maxLength?: number; minLength?: number; passwordRules?: string }; res: { password: string; id: string } };

  // content scripts
  "cs:state": { req: object; res: ContentState };
  /** the translation catalog for that language (content scripts can't read it themselves) */
  "cs:messages": { req: object; res: { locale: Locale; messages: Catalog } };
  "cs:matches": { req: object; res: { phase: Phase; items: LoginSummary[]; social: SocialEntry[] } };
  "cs:fill": { req: { itemId: string; accountId?: string }; res: FillData };
  /** a password is about to be pasted: the website it's saved for, when that isn't this one */
  "cs:pasteCheck": { req: { password: string }; res: { savedFor: string | null } };
  /** a page shows a one-time-password setup: the logins for this site it could be saved to, and saving it */
  "cs:otpItems": { req: object; res: { items: { id: string; accountId?: string; title: string; username: string; hasOtp: boolean }[] } };
  "cs:otpSave": { req: { itemId: string; accountId?: string; value: string }; res: { title: string } };
  /** the sign-in bar and "finish signing in": what to remember between the steps of a login, and the one-time announcement */
  "cs:bar": {
    req: { op: "finish-set"; itemId: string; accountId?: string } | { op: "finish-get" } | { op: "finish-clear" } | { op: "dismissed" } | { op: "dismiss" } | { op: "announce" };
    res: { itemId?: string | null; accountId?: string; open?: boolean; dismissed?: boolean; announce?: string | null };
  };
  /** SSH Key items for the menu on a code host's key page (nothing of the keys but type and fingerprint) */
  "cs:sshKeys": { req: object; res: { keys: { itemId: string; accountId?: string; title: string; keyType: string; fingerprint: string }[] } };
  /** the public key of the one the person picked */
  "cs:sshPublicKey": { req: { itemId: string; accountId?: string }; res: { publicKey: string } };
  /** cards or identities for the inline menu */
  "cs:formItems": { req: { kind: FormKind }; res: { items: FormItemSummary[] } };
  /** fill a card / identity: the background sends it to this frame and the frames the frame policy allows */
  "cs:fillForm": { req: { itemId: string; accountId?: string }; res: { filled: number } };
  /** a card and/or address typed into a form that was just submitted */
  "cs:capturedForm": { req: { card: CardData | null; identity: IdentityData | null }; res: { prompt: PromptInfo | null } };
  /** new API keys their vendor's page shows (shared/apikeys.ts) */
  "cs:apiKeys": { req: { found: ApiKeyFound[] }; res: { prompt: PromptInfo | null } };
  "cs:captured": { req: { username: string; password: string; oldPassword?: string; usernameOnly?: boolean }; res: { prompt: PromptInfo | null } };
  /** a top-level page loaded; `loginUi`: it still shows a login form / provider sign-in buttons */
  "cs:pendingPrompt": { req: { loginUi?: boolean }; res: { prompt: PromptInfo | null } };
  "cs:promptAction": { req: { id: string; action: "save" | "update" | "dismiss" | "never" | "unlock"; account?: string }; res: { title?: string; next?: PromptInfo | null } };
  /** the person clicked a "Sign in with <provider>" button (or its Google Identity Services iframe) */
  "cs:socialIntent": { req: { provider: string }; res: object };
  /** on a provider's sign-in page: the account the person picked */
  "cs:socialAccount": { req: { account: string }; res: object };
  /** the inline menu's "Sign in with …" entry: OpenPassword clicks the site's provider button */
  "cs:socialUsed": { req: { itemId: string; accountId?: string }; res: object };
  /** show OpenPassword UI (menu / dialog) in an extension frame: returns the frame's session id */
  "cs:uiOpen": { req: { spec: UiSpec }; res: { sid: string; token: string } };
  "cs:uiUpdate": { req: { sid: string; spec: UiSpec }; res: object };
  "cs:uiClose": { req: { sid: string }; res: object };
  /** the frame (an extension page inside the page): its content, the person's choice, its size */
  "ui:get": { req: { sid: string }; res: { spec: UiSpec; token: string } };
  "ui:result": { req: { sid: string; result: UiResult; visible: boolean; verified: boolean }; res: object };
  "ui:size": { req: { sid: string; w: number; h: number }; res: object };
  /** the confirmation window (filling a card / identity the frame couldn't verify as visible) */
  "ui:confirmGet": { req: { cid: string }; res: ConfirmView };
  "ui:confirm": { req: { cid: string; ok: boolean; choice?: string }; res: object };
  "cs:openPopup": { req: object; res: object };
  "pk:create": { req: { options: CreateOptionsJSON }; res: PasskeyCreateBegin };
  "pk:createConfirm": { req: { requestId: string }; res: { credential: CredentialJSON } };
  "pk:get": { req: { options: GetOptionsJSON; conditional: boolean }; res: PasskeyGetBegin };
  "pk:getConfirm": { req: { requestId: string; credentialId: string }; res: { credential: CredentialJSON } };
  "pk:cancel": { req: { requestId: string }; res: object };

  // accounts
  /** the account the popup shows next */
  selectAccount: { req: { accountId: string }; res: PublicState };

  // the desktop app (background/desktop.ts); needs the optional nativeMessaging permission
  /** opens the window that connects this browser to the app */
  desktopConnect: { req: object; res: object };
  desktopDisconnect: { req: object; res: PublicState };
  /** asks the app for the account's key (Touch ID, or a question there) and unlocks with it */
  desktopUnlock: { req: { accountId?: string }; res: { mfa: boolean; offline?: boolean } };
  /** the connecting window: `start` (again), or how it's going */
  "ui:desktopPair": { req: { start?: boolean }; res: DesktopPairView };

  // creating and editing items in the popup (items.ts)
  /** saves a new or edited item; `overwrite`: also when it changed elsewhere since the draft was started (else code "conflict") */
  saveItem: { req: { draft: ItemDraft; overwrite?: boolean }; res: { itemId: string; title: string } };
  itemAction: { req: { itemId: string; action: ItemAction; accountId?: string }; res: object };
  /** unsaved drafts, newest first: in memory only (storage.session), gone when OpenPassword locks */
  drafts: { req: { op: "list" } | { op: "clear"; itemId: string } | { op: "set"; draft: ItemDraft }; res: { drafts: ItemDraft[] } };
  /** encrypts and uploads an attachment, sent in parts (messages have a size limit); the last one's answer has the file */
  attachFile: { req: AttachPart; res: { file: FileRef | null } };
  /** generated passwords that were copied or filled, newest first (in memory only, gone when OpenPassword locks) */
  generatorHistory: { req: { op: "list" | "clear" } | { op: "add"; password: string; host?: string }; res: { entries: GeneratedEntry[] } };
  /** a password from `generate` was put into the page */
  "cs:generatedUsed": { req: { id: string }; res: object };
  /** what a website accepts as a password: `url`'s rules, with those of the tab's password field when it's the same site */
  siteRules: { req: { url?: string; tabId?: number }; res: { host: string | null; rules: PasswordRules | null } };
  /** the item's password and websites in known breaches (null: not looked up) */
  breachCheck: { req: { itemId: string; accountId?: string }; res: BreachResult };
  /** items opened last in the popup, newest first */
  recentItems: { req: { opened?: string; accountId?: string }; res: { ids: string[] } };
}

export type ItemAction = "archive" | "trash" | "restore" | "favorite" | "unfavorite";

export interface AttachPart {
  uploadId: string;
  vaultId: string;
  itemId: string;
  accountId?: string;
  name: string;
  mime: string;
  part: number;
  parts: number;
  /** base64 */
  data: string;
}

export interface GeneratedEntry {
  password: string;
  at: number;
  /** the site it was made for */
  host?: string;
}

export interface BreachResult {
  /** how often the password appears in known breaches */
  pwned: number | null;
  /** a breach of one of its websites since the password was last changed */
  site: { title: string; date: string } | null;
}

export type MsgType = keyof Api;
export type Msg<K extends MsgType = MsgType> = { type: K } & Api[K]["req"];
export type Reply<T> = { ok: true; data: T } | { ok: false; error: string; code?: string };

export class ExtError extends Error {
  code?: string;
  constructor(message: string, code?: string) {
    super(message);
    this.code = code;
  }
}

export async function send<K extends MsgType>(type: K, req: Api[K]["req"] = {} as Api[K]["req"]): Promise<Api[K]["res"]> {
  const r = (await chrome.runtime.sendMessage({ ...req, type })) as Reply<Api[K]["res"]> | undefined;
  if (!r) throw new ExtError(t("OpenPassword didn't respond. Try again."));
  if (!r.ok) throw new ExtError(r.error, r.code);
  return r.data;
}

export type Command = "fill-login" | "fill-card" | "fill-identity";

/**
 * background → content script (chrome.tabs.sendMessage). `origin` is the origin the background checked for
 * that frame: the content script does nothing if its document has a different one (it navigated meanwhile;
 * browsers without documentId targeting, like Firefox, need this check).
 */
export type TabMsg =
  | { type: "bg:fill"; data: FillData; origin?: string; signIn?: boolean }
  | { type: "bg:fillPassword"; password: string }
  | { type: "bg:fillForm"; data: FormFillData; origin: string; chosen: boolean }
  | { type: "bg:detectForms" }
  /** does the page still show a login UI? (waits a few seconds for it to go away) */
  | { type: "bg:checkSignedIn"; waitMs: number }
  | { type: "bg:socialSignIn"; provider: string; account?: string; origin: string }
  /** context menu on the element the person right-clicked */
  | { type: "bg:context"; action: "fill-login" | "fill-card" | "fill-identity" | "generate"; password?: string }
  /** the username / password typed into this frame's login form */
  | { type: "bg:collectLogin"; origin: string }
  | { type: "bg:command"; command: Command }
  | { type: "bg:showPrompt"; prompt: PromptInfo }
  | { type: "bg:locked" }
  /** a prompt that no longer applies */
  | { type: "bg:hidePrompt"; id: string }
  | { type: "bg:uiResult"; sid: string; result: UiResult; confirmed: boolean }
  | { type: "bg:uiSize"; sid: string; w: number; h: number };

/** background → offscreen document */
export type OffscreenMsg = { target: "offscreen"; type: "clearClipboard"; hash: string };
