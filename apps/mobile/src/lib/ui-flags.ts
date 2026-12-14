/** One-shot UI hints between screens (kept out of vault.ts so they never touch vault state). */
let skipBiometricOnce = false;

/** "Add Another Account": the unlock screen appears under the sign-in screen and must not ask for Face ID / fingerprint. */
export function skipNextAutoBiometrics() {
  skipBiometricOnce = true;
}

export function takeSkipAutoBiometrics(): boolean {
  const v = skipBiometricOnce;
  skipBiometricOnce = false;
  return v;
}
