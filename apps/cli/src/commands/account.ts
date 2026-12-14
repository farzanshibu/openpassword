/** signin, signout, whoami, account list|add|forget */
import {
  ApiError,
  CredentialsChangedError,
  MfaRequiredError,
  OfflinePasswordError,
  ServerProofError,
  SsoRequiredError,
  deriveKeys,
  formatSecretKey,
  isValidSecretKey,
  login,
  newId,
  normalizeServerUrl,
  parseSetupCode,
  rawSymKey,
  toB64,
  unlockKeyset,
  unlockKeysetWithSymKey,
  fromB64,
  unlockOfflineCopy,
  type AccountInfo,
  type ApiClient,
  type Keyset,
  type LoginResult,
  type Policies,
  type SetupCode,
  type UnlockedKeyset,
  type UserInfo,
} from "@openpassword/core";
import type { Invocation } from "../args.ts";
import { desktopAvailable, desktopSessionSecret, openAnySession, requestDesktopUnlock, revokeDesktopGrant, type DesktopSessionFile } from "../desktop.ts";
import { duoFactor } from "../duo.ts";
import { formatDuration, parseDuration } from "../duration.ts";
import { CliError, authError, offlineError, usageError } from "../errors.ts";
import { keychain, keychainAccount } from "../keychain.ts";
import { apiFailure, deviceName, newApi, unreachable } from "../net.ts";
import { info, isJson, out, outJson, relTime, table, warn, details, dim } from "../output.ts";
import { askRequired, interactive } from "../prompt.ts";
import { Ctx, open, serviceToken, signoutService, parseServiceToken } from "../session.ts";
import {
  DEFAULT_IDLE_MS,
  MAX_SESSION_MS,
  accountLabel,
  forgetAccount,
  hostOf,
  loadConfig,
  newSessionSecret,
  openToken,
  pickAccount,
  readCopy,
  readSecretKey,
  readSession,
  removeCopy,
  removeSession,
  saveConfig,
  sealSession,
  sealToken,
  sessionEnvVar,
  sessionExpiry,
  sessionSecret,
  storeSecretKey,
  uniqueShorthand,
  writeSession,
  type AccountEntry,
  type SessionFile,
  type SessionPayload,
} from "../store.ts";
import { flagStr, globals } from "./common.ts";

// ───────────────────────────── signin ─────────────────────────────

interface AuthResult {
  token: string | null;
  keys: UnlockedKeyset;
  user: UserInfo;
  account: AccountInfo;
  policies: Policies | null;
  kdf: { salt: string; iterations: number };
  keyset: Keyset;
  offline: boolean;
  reused: boolean;
  mfaSetupRequired: boolean;
  /** credential stamp to keep with the account (see AccountEntry.credentialStamp) */
  stamp?: string;
}

/**
 * The details saved on this computer are out of date (the Secret Key was replaced, the account recovered, or this device
 * was removed): delete everything kept for the account and say how to sign in again.
 */
function staleAccount(acct: AccountEntry | null, message: string, code: string): never {
  if (acct) {
    const cfg = loadConfig();
    const a = cfg.accounts.find((x) => x.userId === acct.userId);
    if (a) {
      forgetAccount(cfg, a);
      saveConfig(cfg);
    }
  }
  throw authError(message, `Sign in again with \`opw signin --email ${acct?.email ?? "<email>"}\` and the Secret Key from your new Emergency Kit.`, code);
}

function serverOrThrow(input: string): string {
  const s = normalizeServerUrl(input);
  if (!s) throw usageError(`"${input}" isn't a valid server address.`, "Use https://… (http:// only works for localhost).");
  return s;
}

/** A still-valid session for this account in this shell (or keychain), if there is one. */
async function currentSession(a: AccountEntry, allowExpired = false): Promise<{ secret: string; source: "env" | "keychain"; payload: SessionPayload; file: SessionFile } | null> {
  const s = readSession(a.userId);
  if (!s?.unlocked || (!allowExpired && sessionExpiry(s))) return null;
  const sec = sessionSecret(a);
  if (!sec) return null;
  try {
    return { ...sec, payload: await openAnySession(sec.secret, s), file: s };
  } catch {
    return null;
  }
}

async function twoFactor(err: MfaRequiredError): Promise<LoginResult> {
  let fromEnv = process.env.OPENPASSWORD_MFA_CODE?.trim();
  for (let attempt = 0; ; attempt++) {
    const code = fromEnv || (await askRequired("Two-factor code (or a recovery code): ", { what: "two-factor code" }));
    fromEnv = undefined;
    const c = code.trim();
    const isTotp = /^\d[\d\s]{5,7}$/.test(c);
    try {
      return await err.complete(isTotp ? { code: c.replace(/\s/g, "") } : { recoveryCode: c });
    } catch (e) {
      if (e instanceof ApiError && e.code === "mfa_expired") throw authError("This sign-in attempt expired. Start again.", undefined, "mfa_expired");
      if (e instanceof ApiError && e.status === 401) {
        if (interactive() && attempt < 2) {
          warn(e.message || "That code didn't work.");
          continue;
        }
        throw authError(e.message || "Incorrect two-factor code.", undefined, "bad_mfa_code");
      }
      throw e;
    }
  }
}

async function authenticate(o: { acct: AccountEntry | null; server: string; email: string; secretKey: string; password: string }): Promise<AuthResult> {
  const { acct, server, email, secretKey, password } = o;
  let localKeys: UnlockedKeyset | null = null;
  let keptToken: string | null = null;
  if (acct) {
    // 1. unlock on this device and reuse the server session we kept (encrypted) — no two-factor prompt
    try {
      const { encKey } = await deriveKeys(password, secretKey, email, acct.kdf.salt, acct.kdf.iterations);
      localKeys = await unlockKeyset(encKey, acct.keyset);
    } catch {
      localKeys = null; // wrong password, or it was changed on another device: the server decides below
    }
    const s = readSession(acct.userId);
    if (localKeys && s?.lockedToken) {
      try {
        keptToken = await openToken(localKeys.symKey, acct.userId, s.lockedToken);
      } catch {
        keptToken = null;
      }
    }
    if (localKeys && keptToken) {
      const api = newApi(server, keptToken);
      try {
        const me = await api.me();
        return { token: keptToken, keys: localKeys, user: me.user, account: me.account, policies: me.policies, kdf: acct.kdf, keyset: me.keyset, offline: false, reused: true, mfaSetupRequired: me.mfaSetupRequired };
      } catch (e) {
        if (unreachable(e)) return offlineUnlock(acct, password, secretKey, keptToken, e);
        if (!(e instanceof ApiError && e.status === 401)) throw apiFailure(e, server);
        // this device was removed from the account, or its Secret Key replaced elsewhere: forget it here
        const d = (e.data ?? {}) as { reason?: string; wipe?: boolean };
        if (e.code === "session_revoked" && (d.wipe || d.reason === "secret_key_changed" || d.reason === "recovered")) staleAccount(acct, e.message, d.reason ?? "session_revoked");
        keptToken = null; // the server ended it: sign in again
      }
    }
  }
  // 2. full sign-in: SRP, then two-factor if the account has it
  const api: ApiClient = newApi(server);
  let r: LoginResult;
  try {
    try {
      r = await login(api, { email, secretKey, password, stamp: acct?.credentialStamp }, deviceName());
    } catch (e) {
      if (e instanceof MfaRequiredError) r = e.methods.duo ? await duoFactor(api, e) : await twoFactor(e);
      else throw e;
    }
  } catch (e) {
    if (e instanceof CliError) throw e;
    if (unreachable(e) && acct) return offlineUnlock(acct, password, secretKey, keptToken, e);
    if (e instanceof SsoRequiredError) throw authError("This account signs in with single sign-on, which the command-line tool doesn't support yet.", "For automation, ask an administrator for a service account token.", "sso");
    if (e instanceof ServerProofError) throw authError(e.message, undefined, "server_proof");
    if (e instanceof CredentialsChangedError) {
      if (e.kind !== "password") staleAccount(acct, e.message, e.kind === "recovery" ? "account_recovered" : "secret_key_changed");
      throw authError(e.message, undefined, "password_changed");
    }
    if (e instanceof ApiError && e.code === "session_revoked" && (e.data as { wipe?: boolean } | undefined)?.wipe) staleAccount(acct, e.message, "device_removed");
    if (e instanceof ApiError && e.status === 401) throw authError(e.message || "Incorrect email address, Secret Key or password.", undefined, e.code);
    if (e instanceof ApiError && e.status === 429) throw new CliError(e.message || "Too many attempts. Wait a minute, then try again.", { code: "rate_limited" });
    throw apiFailure(e, server);
  }
  let me: Awaited<ReturnType<ApiClient["me"]>> | null = null;
  try {
    me = await api.me();
  } catch {
    me = null;
  }
  return {
    token: r.session.token,
    keys: r.keys,
    user: me?.user ?? r.session.user,
    account: me?.account ?? r.session.account,
    policies: me?.policies ?? null,
    kdf: r.kdf,
    keyset: me?.keyset ?? r.session.keyset,
    offline: false,
    reused: false,
    mfaSetupRequired: !!me?.mfaSetupRequired,
    stamp: r.session.credentialStamp,
  };
}

/** The server can't be reached: open the offline copy with the password (read-only until back online). */
async function offlineUnlock(acct: AccountEntry, password: string, secretKey: string, keptToken: string | null, cause: unknown): Promise<AuthResult> {
  const copy = readCopy(acct);
  if (!copy) throw offlineError(`${apiFailure(cause, acct.server).message} There's no offline copy of this account on this computer yet, so it can't be unlocked offline.`);
  let opened;
  try {
    opened = await unlockOfflineCopy(copy, password, secretKey);
  } catch (e) {
    if (e instanceof OfflinePasswordError) throw authError("Incorrect password.", undefined, "bad_password");
    throw e;
  }
  return { token: keptToken, keys: opened.keys, user: copy.user, account: copy.account, policies: copy.policies, kdf: copy.kdf, keyset: copy.keyset, offline: true, reused: !!keptToken, mfaSetupRequired: false };
}

/**
 * Signing in with the desktop app's approval instead of the password: only for an account signed in here before, whose
 * server session is kept (encrypted with the account key). null: ask for the password as usual.
 */
async function desktopAuthenticate(inv: Invocation, acct: AccountEntry): Promise<(AuthResult & { grant: { id: string; secret: string } }) | null> {
  const asked = inv.flags.desktop as boolean | undefined;
  // by default only for a person at a terminal: a script that pipes its password shouldn't raise prompts
  if (asked === false || (asked === undefined && (!interactive() || process.env.OPENPASSWORD_PASSWORD !== undefined))) return null;
  const sealed = readSession(acct.userId)?.lockedToken;
  if (!desktopAvailable() || !sealed) {
    if (asked) warn(sealed ? "The OpenPassword desktop app isn't offering to unlock opw (see Desktop Settings → Command line)." : "Sign in with your password once first: there's no server session to reuse on this computer.");
    return null;
  }
  info("Approve this sign-in in the OpenPassword desktop app…");
  const approval = await requestDesktopUnlock(acct);
  if ("refused" in approval) {
    warn(approval.refused);
    return null;
  }
  const { grant } = approval;
  const raw = fromB64(approval.symKey);
  const fallBack = async (message: string) => {
    await revokeDesktopGrant(grant.id);
    warn(message);
    return null;
  };
  let keys: UnlockedKeyset;
  let token: string;
  try {
    keys = await unlockKeysetWithSymKey(raw, readCopy(acct)?.keyset ?? acct.keyset);
    token = await openToken(keys.symKey, acct.userId, sealed);
  } catch {
    return fallBack("What the desktop app sent doesn't open this account here: sign in with your password.");
  } finally {
    raw.fill(0);
  }
  try {
    const me = await newApi(acct.server, token).me();
    return { token, keys, user: me.user, account: me.account, policies: me.policies, kdf: acct.kdf, keyset: me.keyset, offline: false, reused: true, mfaSetupRequired: me.mfaSetupRequired, grant };
  } catch (e) {
    if (unreachable(e)) {
      const copy = readCopy(acct);
      if (!copy) return fallBack("The server can't be reached and there's no offline copy of this account here yet.");
      return { token, keys, user: copy.user, account: copy.account, policies: copy.policies, kdf: copy.kdf, keyset: copy.keyset, offline: true, reused: true, mfaSetupRequired: false, grant };
    }
    if (!(e instanceof ApiError && e.status === 401)) {
      await revokeDesktopGrant(grant.id);
      throw apiFailure(e, acct.server);
    }
    const d = (e.data ?? {}) as { reason?: string; wipe?: boolean };
    if (e.code === "session_revoked" && (d.wipe || d.reason === "secret_key_changed" || d.reason === "recovered")) {
      await revokeDesktopGrant(grant.id);
      staleAccount(acct, e.message, d.reason ?? "session_revoked");
    }
    return fallBack("The server session ended, so this time your password is needed.");
  }
}

function shellOf(inv: Invocation): string {
  const f = flagStr(inv, "shell");
  if (f) return f;
  if (process.platform === "win32" && !process.env.SHELL) return "powershell";
  const sh = (process.env.SHELL ?? "").split(/[\\/]/).pop() ?? "";
  return sh === "fish" ? "fish" : "sh";
}

function emitSession(inv: Invocation, a: AccountEntry, secret: string, store: "env" | "keychain", s: SessionFile, again: boolean) {
  const envVar = sessionEnvVar(a);
  if (isJson()) {
    outJson({
      account: a.shorthand,
      email: a.email,
      server: a.server,
      userId: a.userId,
      accountName: a.accountName,
      sessionStore: store,
      envVar: store === "env" ? envVar : null,
      session: store === "env" ? secret : null,
      idleTimeout: formatDuration(s.idleMs),
      expiresAt: new Date(Math.min(s.lastUsedAt + s.idleMs, s.createdAt + s.maxMs)).toISOString(),
      offline: s.offline,
    });
    return;
  }
  const what = again ? "Already signed in to" : "Signed in to";
  const offline = s.offline ? " (offline: read-only until you sign in again online)" : "";
  if (store === "keychain") {
    info(`${what} ${a.accountName} as ${a.email}${offline}. The session is in the ${keychain()?.name ?? "keychain"} and expires after ${formatDuration(s.idleMs)} of inactivity.`);
    return;
  }
  if (inv.flags.raw) {
    out(secret);
    return;
  }
  const shell = shellOf(inv);
  out(shell === "fish" ? `set -gx ${envVar} "${secret}"` : shell === "powershell" ? `$env:${envVar}="${secret}"` : `export ${envVar}="${secret}"`);
  if (process.stdout.isTTY) {
    out(`# This command is meant to be used with your shell's eval function.`);
    out(shell === "powershell" ? `# Run 'Invoke-Expression $(opw signin)' to sign in.` : `# Run 'eval $(opw signin)' to sign in to your OpenPassword account.`);
  } else info(`${what} ${a.accountName} as ${a.email}${offline}.`);
}

export async function signinCmd(inv: Invocation) {
  const g = globals(inv);
  const force = !!inv.flags.force;
  const adding = inv.path === "account add";
  if (serviceToken() && !g.account && !adding && inv.flags["setup-code"] === undefined && !inv.flags.server) {
    parseServiceToken(serviceToken()!);
    info("OPENPASSWORD_SERVICE_ACCOUNT_TOKEN is set: every command uses the service account, so there's nothing to sign in to.");
    return;
  }
  const cfg = loadConfig();

  let setup: SetupCode | null = null;
  const sc = inv.flags["setup-code"];
  if (sc !== undefined) {
    const text = typeof sc === "string" && sc ? sc : process.env.OPENPASSWORD_SETUP_CODE || (await askRequired("Setup code (openpassword://setup?…): ", { hidden: true, what: "setup code" }));
    setup = parseSetupCode(text);
    if (!setup) throw usageError("That isn't a valid setup code.", "Find it in the web app: Settings → Devices → Set up another device.");
    if (typeof sc === "string" && sc && interactive()) warn("Setup codes hold your Secret Key: passing one as an argument leaves it in your shell history. Next time, use --setup-code without a value to paste it.");
  } else if (process.env.OPENPASSWORD_SETUP_CODE) {
    setup = parseSetupCode(process.env.OPENPASSWORD_SETUP_CODE);
    if (!setup) throw usageError("OPENPASSWORD_SETUP_CODE isn't a valid setup code.");
  }

  const fServer = flagStr(inv, "server");
  const fEmail = flagStr(inv, "email")?.trim().toLowerCase();
  let acct: AccountEntry | null = null;
  if (setup) acct = cfg.accounts.find((a) => a.server === setup!.server && a.email === setup!.email) ?? null;
  else if (fServer || fEmail) {
    const s = fServer ? serverOrThrow(fServer) : null;
    acct = cfg.accounts.find((a) => (!s || a.server === s) && (!fEmail || a.email === fEmail)) ?? null;
  } else if (!adding) acct = pickAccount(cfg, g.account);

  // already signed in: hand out the same session again (cheap to put in a shell profile). A session that was
  // opened offline is renewed instead, so signing in again online reconnects it.
  if (acct && !force) {
    const cur = await currentSession(acct);
    if (cur && !cur.file.offline) {
      cur.file.lastUsedAt = Date.now();
      writeSession(cur.file);
      emitSession(inv, acct, cur.secret, cur.source, cur.file, true);
      return;
    }
  }

  // approved in the desktop app: no password (or Secret Key) to type
  const approved = acct && !force && !setup ? await desktopAuthenticate(inv, acct) : null;

  let server: string;
  let email: string;
  let secretKey = "";
  if (approved) {
    server = acct!.server;
    email = acct!.email;
  } else if (acct) {
    server = acct.server;
    email = acct.email;
    secretKey = setup?.secretKey ?? readSecretKey(acct) ?? (await askRequired(`Secret Key for ${email}: `, { hidden: true, what: "Secret Key" }));
  } else {
    let s = setup?.server ?? (fServer ? serverOrThrow(fServer) : null);
    if (!s) {
      const a = await askRequired("Server address (or paste a setup code): ", { what: "server address" });
      const pasted = parseSetupCode(a);
      if (pasted) setup = pasted;
      s = pasted?.server ?? serverOrThrow(a);
    }
    server = s;
    email = (setup?.email ?? fEmail ?? (await askRequired("Email address: ", { what: "email address" }))).trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw usageError(`"${email}" isn't a valid email address.`);
    secretKey = setup?.secretKey ?? process.env.OPENPASSWORD_SECRET_KEY ?? (await askRequired("Secret Key: ", { hidden: true, what: "Secret Key" }));
    acct = cfg.accounts.find((a) => a.server === server && a.email === email) ?? null;
  }
  if (!approved) {
    if (!isValidSecretKey(secretKey)) throw usageError("That doesn't look like a valid Secret Key.", "It starts with K2- and has 7 groups; it's in your Emergency Kit.");
    secretKey = formatSecretKey(secretKey);
  }

  // an existing session to end when forcing a fresh sign-in
  const previous = acct && force ? await currentSession(acct, true) : null;

  const r = approved ?? (await authenticate({ acct, server, email, secretKey, password: process.env.OPENPASSWORD_PASSWORD ?? (await askRequired(`Password for ${email} on ${hostOf(server)}: `, { hidden: true, what: "password" })) }));
  if (previous?.payload.token && previous.payload.token !== r.token) await newApi(server, previous.payload.token).signout().catch(() => {});

  // remember the account
  const now = Date.now();
  const existing = cfg.accounts.find((a) => a.userId === r.user.id);
  const wantKeychain = inv.flags.keychain as boolean | undefined;
  const store: "env" | "keychain" = wantKeychain === undefined ? (existing?.sessionStore ?? "env") : wantKeychain ? "keychain" : "env";
  if (store === "keychain" && !keychain()) throw usageError("There's no usable OS keychain here (or OPENPASSWORD_KEYCHAIN=0).", "Sign in without --keychain to use an environment variable instead.");
  const entry: AccountEntry = {
    shorthand: uniqueShorthand(cfg, email, r.user.id, flagStr(inv, "shorthand")),
    server,
    email,
    userId: r.user.id,
    userName: r.user.name,
    accountId: r.account.id,
    accountName: r.account.name,
    secretKeyStore: existing?.secretKeyStore ?? "file",
    secretKey: existing?.secretKey,
    sessionStore: store,
    kdf: r.kdf,
    keyset: r.keyset,
    addedAt: existing?.addedAt ?? now,
    lastSigninAt: now,
    credentialStamp: r.stamp ?? existing?.credentialStamp,
  };
  if (!approved && (!existing || readSecretKey(existing) !== secretKey)) storeSecretKey(entry, secretKey);
  cfg.accounts = [...cfg.accounts.filter((a) => a.userId !== entry.userId), entry];
  cfg.latest = entry.userId;
  saveConfig(cfg);

  // sync and keep the offline copy
  const copy = readCopy(entry);
  const ctx = new Ctx({ kind: "user", acct: entry, server, api: r.token && !r.offline ? newApi(server, r.token) : null, keys: r.keys, user: r.user, accountInfo: r.account, policies: r.policies, keyset: r.keyset, kdf: r.kdf });
  if (copy) ctx.records = { serverTime: copy.serverTime, vaults: copy.vaults, items: copy.items, travelMode: copy.travelMode };
  if (!r.offline) {
    await ctx.sync(!copy);
    ctx.saveCopy(); // account details and policies may have changed even when the records didn't
  }

  // the session
  let idleMs = DEFAULT_IDLE_MS;
  const fIdle = flagStr(inv, "idle-timeout") ?? process.env.OPENPASSWORD_IDLE_TIMEOUT;
  if (fIdle) idleMs = parseDuration(fIdle);
  const policyMin = r.policies?.autoLockMinutes ?? 0;
  if (policyMin > 0 && idleMs > policyMin * 60_000) {
    if (fIdle) warn(`Your account's auto-lock policy limits sessions to ${policyMin} minutes of inactivity.`);
    idleMs = policyMin * 60_000;
  }
  const secret = newSessionSecret();
  const old = readSession(entry.userId);
  const s: DesktopSessionFile = {
    v: 1,
    userId: entry.userId,
    id: newId(),
    createdAt: now,
    lastUsedAt: now,
    idleMs,
    maxMs: MAX_SESSION_MS,
    store,
    unlocked: null,
    lockedToken: r.token ? await sealToken(r.keys.symKey, entry.userId, r.token) : (old?.lockedToken ?? null),
    offline: r.offline,
    ...(approved ? { desktop: { grant: approved.grant.id } } : {}),
  };
  s.unlocked = await sealSession(approved ? desktopSessionSecret(secret, approved.grant.secret) : secret, s, { symKey: toB64(await rawSymKey(r.keys)), token: r.offline ? null : r.token });
  if (old && (old as DesktopSessionFile).desktop) await revokeDesktopGrant((old as DesktopSessionFile).desktop!.grant);
  writeSession(s);
  if (store === "keychain") keychain()!.set(keychainAccount.session(entry.userId), secret);
  else keychain()?.delete(keychainAccount.session(entry.userId));

  if (r.offline) warn(`Can't reach ${server}: signed in from the offline copy. You can read items; changes need you to sign in again when you're back online.`);
  if (r.mfaSetupRequired) warn("Your administrator requires two-factor authentication. Turn it on in the web app (Settings → Security) before using your vaults.");
  if (approved) info("Approved in the desktop app: this session also ends when the app locks.");
  emitSession(inv, entry, secret, store, s, false);
}

// ───────────────────────────── signout ─────────────────────────────

async function endServerSession(a: AccountEntry): Promise<boolean> {
  const cur = await currentSession(a, true);
  if (!cur?.payload.token) return false;
  await newApi(a.server, cur.payload.token).signout().catch(() => {});
  return true;
}

export async function signoutCmd(inv: Invocation) {
  const g = globals(inv);
  const all = !!inv.flags.all;
  const forget = !!inv.flags.forget;
  const sa = serviceToken();
  if (sa && !g.account && !all) {
    const ended = await signoutService(sa);
    if (isJson()) outJson({ serviceAccount: true, ended });
    else info(ended ? "Ended the cached service account session." : "There was no cached service account session.");
    return;
  }
  const cfg = loadConfig();
  const list = all ? [...cfg.accounts] : [pickAccount(cfg, g.account)].filter((a): a is AccountEntry => !!a);
  if (!list.length) {
    if (isJson()) outJson({ signedOut: [] });
    else info("You're not signed in.");
    return;
  }
  const done: { account: string; serverSessionEnded: boolean; forgotten: boolean }[] = [];
  for (const a of list) {
    const ended = await endServerSession(a);
    const grant = (readSession(a.userId) as DesktopSessionFile | null)?.desktop?.grant;
    if (grant) await revokeDesktopGrant(grant);
    removeSession(a.userId);
    removeCopy(a.userId);
    keychain()?.delete(keychainAccount.session(a.userId));
    if (forget) forgetAccount(cfg, a);
    done.push({ account: a.shorthand, serverSessionEnded: ended, forgotten: forget });
    info(`Signed out of ${accountLabel(a)}${forget ? " and removed it from this computer" : ""}.`);
  }
  if (forget) saveConfig(cfg);
  if (isJson()) outJson({ signedOut: done });
}

// ───────────────────────────── whoami ─────────────────────────────

export async function whoamiCmd(inv: Invocation) {
  const ctx = await open(globals(inv), { decrypt: false });
  const s = ctx.session;
  const expiresAt = s ? Math.min(s.lastUsedAt + s.idleMs, s.createdAt + s.maxMs) : null;
  const data = {
    kind: ctx.kind,
    account: ctx.acct?.shorthand ?? null,
    server: ctx.server,
    accountName: ctx.accountInfo.name,
    accountId: ctx.accountInfo.id,
    accountType: ctx.accountInfo.type,
    userId: ctx.user.id,
    email: ctx.user.email,
    name: ctx.user.name,
    role: ctx.user.role,
    session: ctx.kind === "service" ? "service account token" : ctx.sessionSource,
    idleTimeout: s ? formatDuration(s.idleMs) : null,
    expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
    offline: ctx.offline,
    lastSyncedAt: ctx.lastSyncedAt ? new Date(ctx.lastSyncedAt).toISOString() : null,
  };
  if (isJson()) return outJson(data);
  out(
    details([
      ["Server", ctx.server],
      ["Account", `${ctx.accountInfo.name} (${ctx.accountInfo.type})`],
      ["Signed in as", ctx.kind === "service" ? `${ctx.user.name} — service account (${ctx.user.email})` : `${ctx.user.name} <${ctx.user.email}>`],
      ["User ID", ctx.user.id],
      ...(ctx.acct ? ([["Shorthand", ctx.acct.shorthand]] as [string, string][]) : []),
      ["Session", ctx.kind === "service" ? "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN" : `${ctx.sessionSource === "keychain" ? "OS keychain" : sessionEnvVar(ctx.acct!)}, expires after ${formatDuration(s!.idleMs)} idle (${relTime(expiresAt).replace(/^in /, "in ")})`],
      ["Status", ctx.offline ? `offline (last synced ${relTime(ctx.lastSyncedAt)})` : "online"],
    ]),
  );
}

// ───────────────────────────── account list / forget ─────────────────────────────

async function statusOf(a: AccountEntry): Promise<string> {
  const s = readSession(a.userId);
  if (!s) return "signed out";
  if (!s.unlocked) return s.lockedToken ? "locked" : "signed out";
  if (sessionExpiry(s)) return "expired";
  if (!sessionSecret(a)) return "signed in (other shell)";
  return (await currentSession(a)) ? `signed in${s.offline ? " (offline)" : ""}` : "invalid session";
}

export async function accountListCmd() {
  const cfg = loadConfig();
  const rows = [];
  for (const a of cfg.accounts) rows.push({ a, status: await statusOf(a) });
  if (isJson())
    return outJson(
      rows.map(({ a, status }) => ({
        shorthand: a.shorthand,
        email: a.email,
        server: a.server,
        accountName: a.accountName,
        userId: a.userId,
        status,
        sessionStore: a.sessionStore,
        secretKeyStore: a.secretKeyStore,
        latest: cfg.latest === a.userId,
        lastSigninAt: new Date(a.lastSigninAt).toISOString(),
      })),
    );
  if (!rows.length) {
    info("No accounts on this computer yet. Sign in with: eval $(opw signin)");
    return;
  }
  out(table(["SHORTHAND", "EMAIL", "SERVER", "ACCOUNT", "STATUS"], rows.map(({ a, status }) => [a.shorthand + (cfg.latest === a.userId && cfg.accounts.length > 1 ? dim(" *") : ""), a.email, hostOf(a.server), a.accountName, status])));
}

export async function accountForgetCmd(inv: Invocation) {
  const cfg = loadConfig();
  const all = !!inv.flags.all;
  if (!all && !inv.args[0] && !inv.flags.account) throw usageError("Name the account to forget, or use --all.", 'See "opw account list".');
  const list = all ? [...cfg.accounts] : [pickAccount(cfg, inv.args[0] ?? (inv.flags.account as string))!];
  for (const a of list) {
    await endServerSession(a);
    forgetAccount(cfg, a);
    info(`Removed ${accountLabel(a)} from this computer.`);
  }
  saveConfig(cfg);
  if (isJson()) outJson({ forgotten: list.map((a) => a.shorthand) });
}

