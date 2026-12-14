/** Account names read from a provider's sign-in page ("Sign in with …"). */

/** an account name read from a provider's page: only something that looks like an email address */
export function cleanAccount(s: unknown): string | undefined {
  if (typeof s !== "string") return undefined;
  const t = s.trim();
  return /^[^\s@<>"']{1,64}@[^\s@<>"']{1,190}\.[a-z]{2,}$/i.test(t) ? t : undefined;
}
