/**
 * IPC contract between the main process, the preload bridges and the pages.
 *
 *  - The app window shows the person's own OpenPassword server. Its preload exposes `window.openPasswordDesktop`
 *    (see DesktopBridge) to that origin only; apps/web/src/lib/desktop.ts mirrors this interface.
 *  - Quick Access and first run are the app's own local pages, each with its own narrow bridge.
 *
 * Every handler in the main process checks which window and frame sent the message (src/main/ipc-guard.ts).
 */

export const BRIDGE_VERSION = 1;

export type VaultPhase = "boot" | "signedOut" | "locked" | "unlocked";

/** What the vault page tells the main process about itself. Never contains secrets. */
export interface DesktopVaultState {
  phase: VaultPhase;
  userId: string | null;
  email: string | null;
  /** "password" accounts can use Touch ID; SSO accounts unlock through their identity provider */
  authMethod: "password" | "sso" | null;
  /** effective auto-lock in minutes (the smaller of the person's setting and the account policy); 0 = never */
  autoLockMinutes: number;
  /** how long copied secrets stay on the clipboard; 0 = until replaced */
  clipboardClearSeconds: number;
  /** showing the device's offline copy because the server can't be reached */
  offline: boolean;
  /** Travel Mode is on: vaults not marked safe for travel are hidden (and must disappear everywhere at once) */
  travelMode?: boolean;
  /** changes when SSH keys or their servers do (no names or addresses) */
  sshHosts?: string;
  /** changes when an item with a text snippet does (likewise) */
  snippets?: string;
}

export const LOCKED_STATE: DesktopVaultState = { phase: "boot", userId: null, email: null, authMethod: null, autoLockMinutes: 0, clipboardClearSeconds: 90, offline: false };

/** A field Quick Access can copy or type. Concealed values (passwords, card numbers…) are never part of search results. */
export interface QuickAccessField {
  /** the field's id in the item */
  id: string;
  label: string;
  kind: "username" | "password" | "otp" | "text" | "concealed";
  /** non-secret values only (e.g. a username or email address), for display */
  preview?: string;
  /** a concealed value whose vault doesn't allow "View and copy passwords": it can be filled, not copied or typed */
  fillOnly?: boolean;
}

/** "Sign in with Google · me@gmail.com" (packages/core/src/social-login.ts). */
export interface QuickAccessSignIn {
  /** provider id, e.g. "google" */
  provider: string;
  name: string;
  /** brand colour for the fallback badge (#rrggbb) */
  color: string;
  account?: string;
  /** where the provider's logo comes from (providerIconDomain) */
  iconDomain?: string | null;
  /** the item for the provider account, when it's in the vaults */
  ref?: string;
}

/** A Quick Access search result: what's shown in the list, nothing secret. */
export interface QuickAccessItem {
  id: string;
  title: string;
  subtitle: string;
  category: string;
  vault: string;
  host: string;
  favorite: boolean;
  hasWebsite: boolean;
  /** has a username and/or password to fill into a sign-in form */
  canFill: boolean;
  /** why it's listed before anything was typed: it fits the app in front, or was used last on this device */
  reason?: "front" | "recent";
  fields: QuickAccessField[];
  /** sign-in methods (the vault page adds them when it supports it; see README) */
  signIn?: QuickAccessSignIn[];
}

export interface NewLogin {
  title: string;
  url: string;
  username: string;
  password: string;
}

/** Requests the main process sends to the vault page (answered over `desktop:response`). */
export type PageRequest =
  | { type: "lock" }
  | { type: "activity" }
  | { type: "open-settings" }
  | { type: "open-item"; itemId: string }
  /** `front`: the app Quick Access was opened over, and in a browser the page's address (when that's turned on) */
  | { type: "search"; query: string; front?: { name?: string; url?: string } }
  | { type: "field"; itemId: string; fieldId: string; use?: "copy" | "type" }
  | { type: "fill"; itemId: string }
  | { type: "website"; itemId: string }
  | { type: "generate" }
  | { type: "save-login"; login: NewLogin }
  | { type: "unlock-password"; password: string }
  | { type: "unlock-biometric" }
  /** the AutoFill extension queued something (e.g. a new passkey) for the page to save */
  | { type: "autofill-pending" }
  /** SSH agent: the SSH Key items' public keys (SshKeyInfo) — needs the web app's support, see README */
  | { type: "ssh-keys" }
  /** SSH agent: one item's private key, for a signature the person just approved */
  | { type: "ssh-private-key"; itemId: string }
  /** SSH: every key's public half, also of keys the agent can't serve, to compare with the files in ~/.ssh */
  | { type: "ssh-public-keys" }
  /** SSH: the ssh:// addresses in items (shared/ssh-hosts.ts) */
  | { type: "ssh-hosts" }
  /** SSH: a key file the person chose to import in Desktop Settings */
  | { type: "save-ssh-key"; title: string; privateKey: string }
  /** items that expired or are about to; titles only when the person allowed them in notifications */
  | { type: "expiring"; titles?: boolean }
  /** text snippets: the shortcuts, without what they insert (shared/snippets.ts) */
  | { type: "snippets"; shared?: boolean }
  /** text snippets: what a shortcut that was just typed inserts */
  | { type: "snippet-text"; itemId: string; fieldId: string | null; shortcut: string }
  /** a one-time password link was opened: ask which login it's for */
  | { type: "add-code"; otp: string }
  /** the account key (base64) for an `opw signin` the person just approved (cli-unlock.ts) */
  | { type: "cli-unlock-key"; userId: string };

export interface SaveLoginResult {
  ok: boolean;
  itemId?: string;
  error?: string;
}

export interface FillCredentials {
  username: string;
  password: string;
}

export interface UnlockResult {
  ok: boolean;
  error?: string;
}

export interface BiometricStatus {
  /** this computer can prompt for Touch ID or Windows Hello right now */
  available: boolean;
  kind: "touchid" | "hello" | null;
  /** quick unlock is turned on for this account on this computer */
  enabled: boolean;
  /** why it isn't available (shown in settings) */
  reason?: string;
}

export interface AccessibilityStatus {
  /** true: filling can type into other apps; false: a permission or tool is missing; null: can't tell */
  ready: boolean | null;
  message?: string;
  /** macOS: System Settings can be opened at the right pane */
  canOpenSettings?: boolean;
}

/** Desktop settings the vault page shows (Settings → Security → Desktop app). */
export interface DesktopSettingsView {
  serverUrl: string | null;
  quickAccessShortcut: string;
  launchAtLogin: boolean;
  startInTray: boolean;
  fillPressEnter: boolean;
  /** launch at login is only registered with the OS for the installed app */
  launchAtLoginSupported: boolean;
  shortcutRegistered: boolean;
}

export type QuickAccessSearch =
  | { state: "unlocked"; items: QuickAccessItem[]; offline: boolean }
  | { state: "locked"; email: string | null; biometric: "touchid" | "hello" | null }
  | { state: "loading" }
  | { state: "unavailable"; message: string };

export interface QuickAccessActionResult {
  ok: boolean;
  error?: string;
  /** seconds until the clipboard is cleared */
  clearsIn?: number;
  /** filling needs a permission the person has to grant */
  needsPermission?: boolean;
}

export interface QuickAccessInfo {
  platform: NodeJS.Platform;
  shortcut: string;
  fillPressEnter: boolean;
}

export const CH = {
  // vault page → main
  state: "desktop:state",
  response: "desktop:response",
  bioStatus: "desktop:bio-status",
  bioEnable: "desktop:bio-enable",
  bioUnlock: "desktop:bio-unlock",
  bioDisable: "desktop:bio-disable",
  settingsGet: "desktop:settings-get",
  settingsSet: "desktop:settings-set",
  accessibility: "desktop:accessibility",
  accessibilityOpen: "desktop:accessibility-open",
  openQuickAccess: "desktop:open-quick-access",
  pageLang: "desktop:page-lang",
  openDesktopSettings: "desktop:open-desktop-settings",
  autofillStatus: "desktop:autofill-status",
  autofillRead: "desktop:autofill-read",
  autofillWrite: "desktop:autofill-write",
  autofillClear: "desktop:autofill-clear",
  autofillPending: "desktop:autofill-pending",
  autofillAck: "desktop:autofill-ack",
  autofillOpenSettings: "desktop:autofill-open-settings",
  copySecret: "desktop:copy-secret",
  // main → vault page
  request: "desktop:request",
  // Quick Access → main
  qaSearch: "qa:search",
  qaCopy: "qa:copy",
  qaType: "qa:type",
  qaFill: "qa:fill",
  qaOpenItem: "qa:open-item",
  qaGenerate: "qa:generate",
  qaSaveLogin: "qa:save-login",
  qaOpenWebsite: "qa:open-website",
  qaUnlockPassword: "qa:unlock-password",
  qaUnlockBiometric: "qa:unlock-biometric",
  qaOpenApp: "qa:open-app",
  qaHide: "qa:hide",
  qaInfo: "qa:info",
  qaOpenAccessibility: "qa:open-accessibility",
  qaIcons: "qa:icons",
  // main → Quick Access
  qaShown: "qa:shown",
  qaStateChanged: "qa:state-changed",
  // Desktop Settings window ↔ main
  prefsGet: "prefs:get",
  prefsSet: "prefs:set",
  prefsSshKeys: "prefs:ssh-keys",
  prefsSshActivity: "prefs:ssh-activity",
  prefsSshActivityClear: "prefs:ssh-activity-clear",
  prefsSshConfigCreate: "prefs:ssh-config-create",
  prefsSshConfigReveal: "prefs:ssh-config-reveal",
  prefsSshPublicKey: "prefs:ssh-public-key",
  prefsSshHosts: "prefs:ssh-hosts",
  prefsSshHostOpen: "prefs:ssh-host-open",
  prefsSshHostAllow: "prefs:ssh-host-allow",
  prefsSshInclude: "prefs:ssh-include",
  prefsSshDisk: "prefs:ssh-disk",
  prefsSshDiskImport: "prefs:ssh-disk-import",
  prefsCheckUpdates: "prefs:check-updates",
  prefsCopy: "prefs:copy",
  prefsOpenAccessibility: "prefs:open-accessibility",
  prefsChangeServer: "prefs:change-server",
  prefsChanged: "prefs:changed",
  prefsBrowserAdd: "prefs:browser-add",
  prefsBrowserRemove: "prefs:browser-remove",
  prefsBrowserAllow: "prefs:browser-allow",
  prefsBrowserDisallow: "prefs:browser-disallow",
  prefsBrowserForget: "prefs:browser-forget",
  prefsSnippetAppAdd: "prefs:snippet-app-add",
  prefsSnippetAppRemove: "prefs:snippet-app-remove",
  prefsSnippetOpen: "prefs:snippet-open",
  // first run → main
  setupInfo: "setup:info",
  setupUseServer: "setup:use-server",
  setupUseCode: "setup:use-code",
  setupReadClipboard: "setup:read-clipboard",
  setupCancel: "setup:cancel",
} as const;

export interface SetupInfo {
  currentServer: string | null;
  platform: NodeJS.Platform;
  /** a setup code that arrived as a deep link before the window opened (server and email only) */
  pending: { server: string; email: string } | null;
}

export type SetupResult = { ok: true } | { ok: false; error: string };

export type ClipboardSetup = { ok: true; source: "text" | "qr"; server: string; email: string } | { ok: false; error: string };
