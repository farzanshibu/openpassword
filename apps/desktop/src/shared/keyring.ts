/** Linux: is Electron's safeStorage backed by a real secret service? (no Electron here: unit-tested) */

/**
 * Without GNOME Keyring or KWallet, Chromium falls back to `basic_text`: values are "encrypted" with a password that's
 * built into every copy of Chromium, so anyone who can read the file can read them. `unknown` is treated the same.
 */
export const isWeakBackend = (platform: string, backend: string | null) => platform === "linux" && (!backend || backend === "basic_text" || backend === "unknown");
