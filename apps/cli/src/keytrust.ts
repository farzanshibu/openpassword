/**
 * Public key verification on the command line (packages/core/src/key-trust.ts). Pins are kept next to the rest of the
 * CLI's state, encrypted with the account key. A key that changed since it was last seen is never used silently: it
 * has to be confirmed at the terminal, or with --accept-changed-key in scripts.
 */
import { KeyTrust, importPublicKey, pinSubject, type PublicKeyJwk, type UnlockedKeyset } from "@openpassword/core";
import type { Invocation } from "./args.ts";
import { CliError, EXIT } from "./errors.ts";
import { configPath, readJson, writeJson } from "./files.ts";
import { confirm, interactive } from "./prompt.ts";
import type { Ctx } from "./session.ts";

export function keyTrustFor(userId: string, keys: Pick<UnlockedKeyset, "symKey">): KeyTrust {
  const file = configPath("keypins", `${userId.replace(/[^A-Za-z0-9_-]/g, "_")}.json`);
  return new KeyTrust(
    {
      read: () => readJson<{ pins: string }>(file)?.pins ?? null,
      write: (pins) => writeJson(file, { pins }),
    },
    keys.symKey,
    userId,
  );
}

/** The key to wrap to for `subject` (core's `pinSubject`), after checking it against what was seen before. */
export async function trustedKey(ctx: Ctx, inv: Invocation, subject: string, name: string, publicKey: PublicKeyJwk): Promise<CryptoKey> {
  await keyTrustFor(ctx.user.id, ctx.keys).require(subject, name, publicKey, async (change) => {
    if (inv.flags["accept-changed-key"]) return true;
    const what = `The public key of ${change.name} changed (now ${change.fingerprint}, before ${change.previous.fingerprint}).`;
    if (!interactive()) {
      throw new CliError(`${what} Nothing was shared.`, { exit: EXIT.CANCELED, code: "key_changed", hint: "This happens when their account was reset, or a service account token was rotated from the admin console. Compare the new fingerprint with them, then run again with --accept-changed-key." });
    }
    process.stderr.write(`${what}\nKeys change after an account recovery or reset, but a dishonest server could also do this.\n`);
    return confirm("Did you compare the new fingerprint with them, and does it match?");
  });
  return importPublicKey(publicKey);
}

/** The account's recovery key, pinned like anyone's: a new one means every vault key would go to it. */
export const trustedRecoveryKey = (ctx: Ctx, inv: Invocation): Promise<CryptoKey> | null =>
  ctx.recoveryPublicKey ? trustedKey(ctx, inv, pinSubject.recovery(ctx.accountInfo.id), "the account's recovery key", ctx.recoveryPublicKey) : null;
