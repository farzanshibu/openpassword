import { NativeModule, requireOptionalNativeModule } from "expo";

export interface AutofillStatus {
  platform: "ios" | "android";
  /** the OS has an autofill API this build can use */
  supported: boolean;
  /** OpenPassword is the selected autofill service (Android) / enabled in AutoFill & Passwords (iOS) */
  enabled: boolean;
  /** Android: the device has a secure lock screen (needed for the Keystore keys) */
  secureLockScreen: boolean;
  /** Android 14+: the Credential Manager passkey provider is available */
  passkeyProvider: boolean;
  osVersion: string;
}

declare class OpwAutofillModuleType extends NativeModule<Record<string, never>> {
  getStatus(): Promise<AutofillStatus>;
  /** The language chosen in the app (null: follow the device), for the native screens. */
  setLanguage(tag: string | null): Promise<void>;
  /** Encrypts and stores the autofill index for one account (see INDEX_FORMAT.md). */
  writeIndex(accountId: string, metaJson: string, secretsJson: string): Promise<void>;
  /** Deletes the index (and on iOS the QuickType identities) for one account, or all when null. */
  clearIndex(accountId: string | null): Promise<void>;
  /** Opens the system screen where OpenPassword is chosen as the autofill / passkey provider. */
  openSettings(): Promise<boolean>;
  /** Saves and passkeys queued by the autofill service / extension (JSON array, each with "_id"). Not removed until ackInbound. */
  takeInbound(): Promise<string>;
  ackInbound(ids: string[]): Promise<void>;
  /** iOS diagnostics: identity store state and counts */
  identityReport?(): Promise<string>;
  /** iOS: Keychain item behind Face ID / Touch ID (.biometryCurrentSet), read with one biometric prompt. */
  bioSet(key: string, value: string): Promise<void>;
  bioGet(key: string, prompt: string): Promise<string | null>;
  bioDelete(key: string): Promise<void>;
  /** Copies text; sensitive text is marked so the keyboard / clipboard previews hide it, and expires. */
  copy(text: string, sensitive: boolean, expireSeconds: number): Promise<void>;
}

const mod = requireOptionalNativeModule<OpwAutofillModuleType>("OpwAutofill");
export default mod;
