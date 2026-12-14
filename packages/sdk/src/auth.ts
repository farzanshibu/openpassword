/**
 * Ways the SDK (and the CLI) sign in:
 *  - service account token: "opw_sa_" + base64url(JSON { v: 1, url, email, secretKey, password }), as created in
 *    the admin console (Developer → New service account). SRP sign-in, no two-factor.
 *  - a person's credentials, with a callback for the two-factor code.
 *  - the session `opw signin` created for this shell (OPENPASSWORD_SESSION_<shorthand>) or in the OS keychain.
 * Each returns an unlocked session: a server token and the account keys, held in memory only.
 */
import {
  ApiError,
  MfaRequiredError,
  ServerProofError,
  SsoRequiredError,
  fromB64,
  fromUtf8,
  login,
  unlockKeysetWithSymKey,
  type AccountInfo,
  type Keyset,
  type LoginResult,
  type OfflineCopy,
  type UnlockedKeyset,
  type UserInfo,
} from "@openpassword/core";
import { OpenPasswordError } from "./errors.ts";
import { newApi, toOpenPasswordError, type FetchOptions } from "./net.ts";

export interface ServiceToken {
  v: 1;
  url: string;
  email: string;
  secretKey: string;
  password: string;
}

export function parseServiceToken(token: string): ServiceToken {
  const bad = () =>
    new OpenPasswordError("auth", "That isn't a valid OpenPassword service account token.", { hint: "Tokens start with opw_sa_. Create one in the admin console under Developer.", serverCode: "bad_token" });
  const t0 = token.trim();
  if (!t0.startsWith("opw_sa_")) throw bad();
  let t: ServiceToken;
  try {
    t = JSON.parse(fromUtf8(fromB64(t0.slice("opw_sa_".length))));
  } catch {
    throw bad();
  }
  if (t?.v !== 1 || typeof t.url !== "string" || typeof t.email !== "string" || typeof t.secretKey !== "string" || typeof t.password !== "string") throw bad();
  return t;
}

export interface UnlockedSession {
  server: string;
  token: string | null;
  keys: UnlockedKeyset;
  keyset: Keyset;
  user: UserInfo;
  account: AccountInfo;
  kind: "service" | "user";
  /** the offline copy that came with a CLI session (encrypted records to start from) */
  copy?: OfflineCopy | null;
}

const asSession = (server: string, r: LoginResult, kind: "service" | "user"): UnlockedSession => ({ server, token: r.session.token, keys: r.keys, keyset: r.session.keyset, user: r.session.user, account: r.session.account, kind });

function signinFailure(e: unknown, server: string): OpenPasswordError {
  if (e instanceof OpenPasswordError) return e;
  if (e instanceof SsoRequiredError) return new OpenPasswordError("auth", "This account signs in with single sign-on, which isn't supported here.", { hint: "For automation, use a service account token." });
  if (e instanceof ServerProofError) return new OpenPasswordError("auth", e.message, { serverCode: "server_proof" });
  if (e instanceof ApiError && e.status === 401) return new OpenPasswordError("auth", e.message || "Incorrect email address, Secret Key or password.", { status: 401, serverCode: e.code });
  return toOpenPasswordError(e, server);
}

export async function signInWithToken(token: string, deviceName: string, fetchOptions: FetchOptions = {}): Promise<UnlockedSession> {
  const t = parseServiceToken(token);
  try {
    return asSession(t.url, await login(newApi(t.url, null, fetchOptions), { email: t.email, secretKey: t.secretKey, password: t.password }, deviceName), "service");
  } catch (e) {
    if (e instanceof MfaRequiredError) throw new OpenPasswordError("auth", "This service account asks for two-factor authentication, which service accounts can't use.");
    if (e instanceof ApiError && e.status === 401) throw new OpenPasswordError("auth", "The service account token was rejected: the service account may have been deleted, or its token rotated or expired.", { status: 401, serverCode: "bad_token" });
    throw signinFailure(e, t.url);
  }
}

export interface Credentials {
  server: string;
  email: string;
  secretKey: string;
  password: string;
  /** asked for a two-factor code (or a recovery code) when the account has two-factor authentication */
  twoFactor?: () => string | Promise<string>;
}

export async function signInWithCredentials(c: Credentials, deviceName: string, fetchOptions: FetchOptions = {}): Promise<UnlockedSession> {
  const server = c.server.replace(/\/+$/, "");
  const api = newApi(server, null, fetchOptions);
  try {
    try {
      return asSession(server, await login(api, { email: c.email, secretKey: c.secretKey, password: c.password }, deviceName), "user");
    } catch (e) {
      if (!(e instanceof MfaRequiredError)) throw e;
      if (!c.twoFactor) throw new OpenPasswordError("auth", "This account uses two-factor authentication: pass a twoFactor callback that returns the code.");
      const code = String(await c.twoFactor()).trim();
      const r = await e.complete(/^\d[\d\s]{5,7}$/.test(code) ? { code: code.replace(/\s/g, "") } : { recoveryCode: code });
      return asSession(server, r, "user");
    }
  } catch (e) {
    throw signinFailure(e, server);
  }
}

/**
 * The session `opw signin` created. Needs OPENPASSWORD_SESSION_<shorthand> in the environment (or the session in the OS
 * keychain with `opw signin --keychain`); honours the session's idle timeout and counts as using it.
 */
export async function openCliSession(o: { account?: string } = {}): Promise<UnlockedSession> {
  const s = await import("./cli-session.ts");
  const cfg = s.loadConfig();
  const acct = s.pickAccount(cfg, o.account);
  if (!acct) throw new OpenPasswordError("auth", "No opw account is signed in on this computer.", { hint: "Run: eval $(opw signin)" });
  const file = s.readSession(acct.userId);
  const sec = s.sessionSecret(acct);
  const hint = `Run: eval $(opw signin --account ${acct.shorthand})`;
  if (!file?.unlocked || !sec) throw new OpenPasswordError("auth", `There's no opw session for ${s.accountLabel(acct)} here (${s.sessionEnvVar(acct)} isn't set).`, { hint });
  if (s.sessionExpiry(file)) throw new OpenPasswordError("auth", "The opw session expired.", { hint });
  let payload;
  try {
    payload = await s.openSession(sec.secret, file);
  } catch {
    throw new OpenPasswordError("auth", "The opw session is no longer valid.", { hint });
  }
  if (!payload.token) throw new OpenPasswordError("offline", "This opw session was opened offline; sign in again when the server can be reached.", { hint });
  const copy = s.readCopy(acct);
  const keyset = copy?.keyset ?? acct.keyset;
  const keys = await unlockKeysetWithSymKey(fromB64(payload.symKey), keyset);
  file.lastUsedAt = Date.now();
  s.writeSession(file);
  return {
    server: acct.server,
    token: payload.token,
    keys,
    keyset,
    user: copy?.user ?? ({ id: acct.userId, accountId: acct.accountId, email: acct.email, name: acct.userName } as UserInfo),
    account: copy?.account ?? ({ id: acct.accountId, name: acct.accountName } as AccountInfo),
    kind: "user",
    copy,
  };
}
