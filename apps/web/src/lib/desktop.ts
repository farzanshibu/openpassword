"use client";
/**
 * The OpenPassword desktop app (apps/desktop) loads this web app in its window and adds a small bridge,
 * `window.openPasswordDesktop`, for this origin only. Everything desktop-specific in the web app starts from
 * desktopBridge(): in a normal browser it returns null and none of it runs.
 *
 * The types mirror apps/desktop/src/shared/protocol.ts (BRIDGE_VERSION 1).
 */

export type DesktopPhase = "boot" | "signedOut" | "locked" | "unlocked";

export interface DesktopVaultState {
  phase: DesktopPhase;
  userId: string | null;
  email: string | null;
  authMethod: "password" | "sso" | null;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  offline: boolean;
  /** Travel Mode is on: vaults not marked safe for travel are hidden (and must disappear everywhere at once) */
  travelMode?: boolean;
  /** changes when SSH keys or their servers do (no names or addresses) */
  sshHosts?: string;
  /** changes when an item with a text snippet does */
  snippets?: string;
}

/** A shortcut in an item (packages/core/src/snippets.ts), without the text it inserts. */
export interface DesktopSnippet {
  itemId: string;
  /** null: it types the notes */
  fieldId: string | null;
  shortcut: string;
  title: string;
  label: string;
  vault: string;
  /** why it doesn't work: in a shared vault (off unless allowed), nothing to type, only filling allowed, another one like it */
  problem?: "shared" | "empty" | "fill-only" | "clash";
}

export interface QuickAccessField {
  id: string;
  label: string;
  kind: "username" | "password" | "otp" | "text" | "concealed";
  preview?: string;
  /** a concealed value whose vault doesn't allow "View and copy passwords": it can be filled, not copied or typed */
  fillOnly?: boolean;
}

export interface QuickAccessItem {
  id: string;
  title: string;
  subtitle: string;
  category: string;
  vault: string;
  host: string;
  favorite: boolean;
  hasWebsite: boolean;
  canFill: boolean;
  /** why it's listed before anything was typed: it fits the app in front, or was used last on this device */
  reason?: "front" | "recent";
  fields: QuickAccessField[];
  /** "Sign in with Google · me@gmail.com" */
  signIn?: { provider: string; name: string; color: string; account?: string; iconDomain?: string | null; ref?: string }[];
}

export interface NewLogin {
  title: string;
  url: string;
  username: string;
  password: string;
}

export type DesktopRequest =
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
  | { type: "autofill-pending" }
  /** the SSH agent's key list (public keys only) */
  | { type: "ssh-keys" }
  /** one private key, for a signature the person just approved in the desktop app (never cached there) */
  | { type: "ssh-private-key"; itemId: string }
  /** public halves of all SSH keys, to compare with the key files on this computer */
  | { type: "ssh-public-keys" }
  /** the ssh:// addresses in items (Desktop Settings → SSH) */
  | { type: "ssh-hosts" }
  /** a key file the person chose to import in Desktop Settings */
  | { type: "save-ssh-key"; title: string; privateKey: string }
  /** items that expired or are about to; titles only when asked for */
  | { type: "expiring"; titles?: boolean }
  /** the text snippets; `shared`: also those in vaults other people can edit */
  | { type: "snippets"; shared?: boolean }
  /** what a shortcut inserts, when it was just typed */
  | { type: "snippet-text"; itemId: string; fieldId: string | null; shortcut: string }
  /** a one-time password link was opened: ask which login it's for */
  | { type: "add-code"; otp: string }
  /** the account key (base64), for an `opw signin` the person just approved in the desktop app */
  | { type: "cli-unlock-key"; userId: string };

export interface BiometricStatus {
  available: boolean;
  kind: "touchid" | "hello" | null;
  enabled: boolean;
  reason?: string;
}

export interface DesktopSettings {
  serverUrl: string | null;
  quickAccessShortcut: string;
  launchAtLogin: boolean;
  startInTray: boolean;
  fillPressEnter: boolean;
  launchAtLoginSupported: boolean;
  shortcutRegistered: boolean;
}

export interface AccessibilityStatus {
  ready: boolean | null;
  message?: string;
  canOpenSettings?: boolean;
}

export interface EncBlobJson {
  iv: string;
  ct: string;
}

/** The file shared with the macOS AutoFill extension (see apps/desktop/src/shared/autofill.ts). */
export interface AutofillHeader {
  version: 1;
  server: string;
  userId: string;
  email: string;
  secretKey: string;
  kdf: { salt: string; iterations: number };
  encSymKey: EncBlobJson;
  wrappedKey: EncBlobJson;
}

export interface AutofillStatus {
  supported: boolean;
  reason?: string;
  extensionPresent: boolean;
  enabledInSystem: boolean | null;
  hasIndex: boolean;
}

export interface DesktopBridge {
  readonly version: 1;
  readonly platform: string;
  reportState(state: DesktopVaultState): void;
  onRequest(handler: (req: DesktopRequest) => unknown): () => void;
  biometrics: {
    status(userId: string): Promise<BiometricStatus>;
    /** asks for Touch ID, then stores the account key (base64) protected by the OS */
    enable(userId: string, key: string): Promise<void>;
    /** asks for Touch ID; the account key (base64), or null when cancelled / not set up */
    unlock(userId: string): Promise<string | null>;
    disable(userId: string): Promise<void>;
  };
  settings: {
    get(): Promise<DesktopSettings>;
    set(patch: Partial<Pick<DesktopSettings, "quickAccessShortcut" | "launchAtLogin" | "startInTray" | "fillPressEnter">>): Promise<DesktopSettings>;
  };
  accessibility: {
    status(): Promise<AccessibilityStatus>;
    openSettings(): Promise<void>;
  };
  openQuickAccess(): void;
  /** the desktop app's own settings window (SSH agent, updates, start-up) */
  openDesktopSettings?(): void;
  /** this app can type text snippets (macOS) */
  readonly textSnippets?: boolean;
  /** this app opens one-time password links: macOS's "Set Up Codes In" */
  readonly codeLinks?: boolean;
  /** copies a secret from the main process, which clears it after `clearSeconds` even when no window has focus */
  clipboard?: {
    copySecret(text: string, clearSeconds: number): Promise<void>;
  };
  /** macOS AutoFill extension; ciphertext only */
  autofill?: {
    status(userId: string): Promise<AutofillStatus>;
    read(userId: string): Promise<(AutofillHeader & { updatedAt: number }) | null>;
    write(file: AutofillHeader & { index: EncBlobJson; updatedAt: number }): Promise<void>;
    clear(userId: string): Promise<void>;
    pending(): Promise<{ version: 1; id: string; createdAt: number; blob: EncBlobJson }[]>;
    ack(ids: string[]): Promise<void>;
    openSettings(): Promise<void>;
  };
}

/** The desktop app's bridge, or null in a normal browser. */
export function desktopBridge(): DesktopBridge | null {
  if (typeof window === "undefined") return null;
  const b = (window as unknown as { openPasswordDesktop?: DesktopBridge }).openPasswordDesktop;
  return b && b.version === 1 ? b : null;
}

/** Turns off Touch ID unlock for an account on this computer (sign-out, password change, account recovery). */
export function forgetDesktopUnlock(userId: string | null | undefined) {
  const b = desktopBridge();
  if (b && userId) void b.biometrics.disable(userId).catch(() => {});
}

/** Sign-out / account recovery: Touch ID unlock off and the AutoFill data for the account removed. */
export function forgetDesktopAccount(userId: string | null | undefined) {
  forgetDesktopUnlock(userId);
  const b = desktopBridge();
  if (b?.autofill && userId) void b.autofill.clear(userId).catch(() => {});
}

/** Starts the desktop integration (state reporting, Quick Access, lock requests) when running in the desktop app. */
export function startDesktop() {
  if (desktopBridge()) void import("@/components/desktop/integration").then((m) => m.startDesktopIntegration());
}
