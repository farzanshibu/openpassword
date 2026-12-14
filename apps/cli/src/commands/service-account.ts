/**
 * `opw service-account rotate`: the token holder replaces their own token. The account keeps its keys (so vault
 * access, shared vaults and everyone's pinned public key stay as they are) and gets a new Secret Key and password;
 * the old token and every session made with it stop working at once. New keys need an administrator: see
 * docs/service-accounts.md.
 */
import {
  ApiError,
  DEFAULT_GENERATOR,
  generatePassword,
  generateSecretKey,
  login,
  passwordMaterial,
  rewrapSymKey,
  srpAuthenticate,
  toB64Url,
  utf8,
  type Credentials,
} from "@openpassword/core";
import { parseServiceToken } from "@openpassword/sdk/auth";
import { timedFetch } from "@openpassword/sdk/net";
import fs from "node:fs";
import path from "node:path";
import type { Invocation } from "../args.ts";
import { CliError, EXIT, authError, offlineError, usageError } from "../errors.ts";
import { apiFailure, deviceName, newApi, unreachable } from "../net.ts";
import { info, isJson, out, outJson, warn } from "../output.ts";
import { confirm, interactive } from "../prompt.ts";
import { serviceToken, signoutService } from "../session.ts";
import { VERSION } from "../version.ts";
import { flagBool, flagStr, globals } from "./common.ts";

async function post<T>(url: string, token: string, body: unknown): Promise<T> {
  const res = await timedFetch({ userAgent: `opw-cli/${VERSION}` })(url, {
    method: "POST",
    headers: { "content-type": "application/json", "x-opw-client": "1", authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string; code?: string };
  if (!res.ok) throw new ApiError(res.status, data.code ?? "error", data.error ?? res.statusText, data);
  return data as T;
}

/** Signs in with these credentials and out again: true when the server accepts them. */
async function works(url: string, c: Credentials): Promise<boolean> {
  const api = newApi(url);
  try {
    await login(api, c, deviceName(true));
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return false;
    throw e;
  }
  await api.signout().catch(() => {});
  return true;
}

export async function serviceAccountRotateCmd(inv: Invocation): Promise<void> {
  const old = serviceToken();
  if (!old) throw authError("Set OPENPASSWORD_SERVICE_ACCOUNT_TOKEN to the token you want to replace.", "Only the holder of a token can rotate it this way; an administrator can rotate it under Admin console → Developer.");
  const g = globals(inv);
  if (g.account) throw usageError("--account doesn't apply here: this command rotates the token in OPENPASSWORD_SERVICE_ACCOUNT_TOKEN.");
  if (g.offline) throw offlineError("Rotating a token needs the server.");
  const parsed = parseServiceToken(old);
  const url = process.env.OPENPASSWORD_SERVER?.replace(/\/+$/, "") || parsed.url;

  // Everything that can fail on this computer is checked before the old token is given up.
  const outFile = flagStr(inv, "out-file");
  const staged = outFile ? `${outFile}.opw-new` : null;
  if (outFile && fs.existsSync(outFile) && !flagBool(inv, "force")) throw usageError(`"${outFile}" already exists.`, "Add --force to overwrite it.");
  if (!flagBool(inv, "yes")) {
    if (!interactive()) throw usageError("Rotating replaces the token: the old one stops working immediately.", "Add --yes to confirm.");
    if (!(await confirm("Replace this service account token? The old one stops working immediately."))) throw new CliError("Canceled.", { exit: EXIT.CANCELED, code: "canceled" });
  }

  const creds: Credentials = { email: parsed.email, secretKey: parsed.secretKey, password: parsed.password };
  const api = newApi(url);
  const secretKey = generateSecretKey();
  const password = generatePassword({ ...DEFAULT_GENERATOR, mode: "random", length: 40, digits: true, symbols: true });
  const next: Credentials = { email: parsed.email, secretKey, password };
  const token = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: parsed.url, ...next })));
  let session: string;
  let body: unknown;
  try {
    const signedIn = await login(api, creds, deviceName(true));
    session = signedIn.session.token;
    const fresh = await passwordMaterial(parsed.email, password, secretKey);
    const encSymKey = await rewrapSymKey(signedIn.encKey, fresh.encKey, signedIn.session.keyset);
    // a second proof of the current token, so a stolen session alone can't replace it
    const a = await srpAuthenticate(api, creds);
    body = { proof: a.proof, salt: fresh.salt, iterations: fresh.iterations, verifier: fresh.verifier, encSymKey };
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) throw authError("The service account token was rejected: it may have been rotated already, or the service account deleted.", undefined, "bad_token");
    throw apiFailure(e, url);
  }

  if (staged) {
    try {
      fs.writeFileSync(staged, token + "\n", { mode: 0o600, flag: "w" });
      fs.chmodSync(staged, 0o600);
    } catch (e) {
      await api.signout().catch(() => {});
      throw usageError(`Couldn't write ${path.resolve(staged)}: ${(e as Error).message}. The token was not changed.`);
    }
  }
  const forgetStaged = () => staged && fs.rmSync(staged, { force: true });

  let expiresAt: number | null = null;
  try {
    ({ expiresAt } = await post<{ expiresAt: number | null }>(`${url}/api/me/service-account/rotate`, session, body));
  } catch (e) {
    if (!unreachable(e)) {
      forgetStaged();
      await api.signout().catch(() => {});
      throw apiFailure(e, url);
    }
    // No answer: the server may or may not have switched. Find out before saying which token is good.
    let switched: boolean | null = null;
    try {
      switched = await works(url, next);
    } catch {
      /* still unreachable */
    }
    if (switched === false) {
      forgetStaged();
      throw apiFailure(e, url);
    }
    if (switched === null) warn("The server stopped answering, so the rotation may or may not have happened. Keep BOTH tokens until you've tried the new one.");
  }
  // the old token's cached session is gone on the server; forget it here too
  await signoutService(old).catch(() => {});

  if (outFile && staged) {
    try {
      fs.renameSync(staged, outFile);
    } catch (e) {
      warn(`Couldn't move the new token to ${path.resolve(outFile)} (${(e as Error).message}). It is in ${path.resolve(staged)}.`);
    }
    if (isJson()) outJson({ file: path.resolve(outFile), expiresAt });
  } else if (isJson()) outJson({ token, expiresAt });
  else out(token);
  info(`${outFile ? `New token written to ${path.resolve(outFile)}.` : "This is the only time the new token is shown: store it now."} The old token no longer works.`);
  if (expiresAt) info(`It expires on ${new Date(expiresAt).toISOString()} (rotating doesn't move that date).`);
}
