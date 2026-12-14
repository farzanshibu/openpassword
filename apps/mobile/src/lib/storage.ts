/**
 * Where OpenPassword keeps things on the device.
 *
 *  Keychain (iOS) / Android Keystore-backed EncryptedSharedPreferences (expo-secure-store),
 *  "this device only, when unlocked":
 *    sk.<accountId>    the Secret Key
 *    tok.<accountId>   the server session token (bearer)
 *  Behind biometrics (invalidated when the enrolled biometrics change), only when "Unlock with Face ID /
 *  fingerprint" is on — iOS: Keychain item with .biometryCurrentSet in the app's own access group, read through the
 *  OpwAutofill module with an LAContext that just passed Face ID / Touch ID; Android: expo-secure-store with
 *  requireAuthentication (Keystore key that needs BiometricPrompt):
 *    bio.<accountId>   the raw account symmetric key (opens the encrypted keyset → private key → vault keys)
 *  App sandbox files (no secrets in the clear):
 *    opw/accounts.json            server address, email, names of signed-in accounts (no keys)
 *    opw/settings.json            app preferences
 *    opw/<accountId>/offline.json OfflineCopy from @openpassword/core: the encrypted keyset + KDF salt, wrapped vault keys
 *                                  and encrypted items, exactly as the server stores them (ciphertext only)
 * The account password, the derived keys and decrypted items are only ever held in memory while unlocked.
 */
import { Directory, File, Paths } from "expo-file-system";
import * as SecureStore from "expo-secure-store";
import { Platform } from "react-native";
import Native from "../../modules/opw-autofill";

const root = () => {
  const d = new Directory(Paths.document, "opw");
  if (!d.exists) d.create({ intermediates: true });
  return d;
};

function fileAt(path: string): File {
  const parts = path.split("/");
  let dir = root();
  for (const p of parts.slice(0, -1)) {
    dir = new Directory(dir, p);
    if (!dir.exists) dir.create({ intermediates: true });
  }
  return new File(dir, parts[parts.length - 1]);
}

export async function readJSON<T>(path: string): Promise<T | null> {
  try {
    const f = fileAt(path);
    if (!f.exists) return null;
    return JSON.parse(await f.text()) as T;
  } catch {
    return null;
  }
}

export async function writeJSON(path: string, value: unknown): Promise<void> {
  const f = fileAt(path);
  const tmp = fileAt(path + ".tmp");
  if (tmp.exists) tmp.delete();
  tmp.create();
  await tmp.write(JSON.stringify(value));
  tmp.moveSync(f, { overwrite: true });
}

export function removePath(path: string) {
  try {
    const f = fileAt(path);
    if (f.exists) f.delete();
  } catch {
    /* already gone */
  }
}

export function removeDir(path: string) {
  try {
    const d = new Directory(root(), path);
    if (d.exists) d.delete();
  } catch {
    /* already gone */
  }
}

const opts: SecureStore.SecureStoreOptions = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };

export const secure = {
  get: (key: string) => SecureStore.getItemAsync(key, opts).catch(() => null),
  set: (key: string, value: string) => SecureStore.setItemAsync(key, value, opts),
  del: (key: string) => SecureStore.deleteItemAsync(key, opts).catch(() => {}),
};

/**
 * Items behind biometrics. Reading shows the Face ID / fingerprint prompt.
 *  - iOS: our module (Keychain, .biometryCurrentSet, read with an evaluated LAContext: one prompt).
 *  - Android: expo-secure-store (Keystore key with setUserAuthenticationRequired + BiometricPrompt CryptoObject).
 */
const iosBio = Platform.OS === "ios" && Native ? Native : null;
export const biometricStore = {
  available: () => SecureStore.canUseBiometricAuthentication(),
  set: (key: string, value: string, prompt: string) =>
    iosBio ? iosBio.bioSet(key, value) : SecureStore.setItemAsync(key, value, { ...opts, requireAuthentication: true, authenticationPrompt: prompt }),
  get: (key: string, prompt: string) =>
    iosBio ? iosBio.bioGet(key, prompt) : SecureStore.getItemAsync(key, { ...opts, requireAuthentication: true, authenticationPrompt: prompt }),
  del: (key: string) =>
    (iosBio ? iosBio.bioDelete(key) : SecureStore.deleteItemAsync(key, { ...opts, requireAuthentication: true })).catch(() => {}),
};
