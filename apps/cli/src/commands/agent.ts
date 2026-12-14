/** opw agent hook — guards for Claude Code and Cursor (docs/ai-agents.md). */
import { environmentVariables, type Item } from "@openpassword/core";
import { findEnvironment, readableVariables } from "@openpassword/sdk/environments";
import type { Invocation } from "../args.ts";
import { toCliError, usageError } from "../errors.ts";
import { readStdin } from "../files.ts";
import { findVault } from "../lookup.ts";
import { runHook } from "../mcp/hook/guard.ts";
import type { ProjectEnvironment } from "../mcp/hook/project.ts";
import { drainStdout, outRaw } from "../output.ts";
import { open, type Ctx } from "../session.ts";
import { globals } from "./common.ts";

/** a hook holds up the agent: give up (and block) rather than hang */
const ACCOUNT_TIMEOUT_MS = 15_000;

/** Checks the environments a project declares without a mount, against the account (offline copy when there is one). */
function accountCheck(inv: Invocation) {
  let ctx: Promise<Ctx> | null = null;
  return async (e: ProjectEnvironment): Promise<string | null> => {
    let timer: NodeJS.Timeout | undefined;
    try {
      // a hook running isn't the user using their session: don't keep it from locking
      ctx ??= open(globals(inv), { sync: false, touch: false });
      const data = await Promise.race([
        ctx,
        new Promise<never>((_r, reject) => (timer = setTimeout(() => reject(new Error("timed out reaching OpenPassword")), ACCOUNT_TIMEOUT_MS))),
      ]);
      const item: Item = findEnvironment(data, e.environment!, e.vault ? findVault(data, e.vault) : null);
      readableVariables(data, item);
      const have = new Set(environmentVariables(item).filter((v) => v.value !== "").map((v) => v.name));
      const missing = (e.variables ?? []).filter((v) => !have.has(v));
      return missing.length ? `without a value: ${missing.join(", ")}. The user adds them in OpenPassword.` : null;
    } catch (err) {
      const known = toCliError(err) ?? (err as Error);
      return `${known.message}${(known as { hint?: string }).hint ? ` (${(known as { hint?: string }).hint})` : ""}`;
    } finally {
      clearTimeout(timer);
    }
  };
}

export async function agentHookCmd(inv: Invocation): Promise<number> {
  if (process.stdin.isTTY) throw usageError("opw agent hook is run by an agent's hooks, with the hook's JSON on stdin.", "See docs/ai-agents.md to set it up for Claude Code or Cursor.");
  const result = await runHook((await readStdin()).toString("utf8"), { env: process.env, account: accountCheck(inv) });
  if (result.stderr) process.stderr.write(result.stderr);
  if (result.stdout) await outRaw(result.stdout);
  await drainStdout();
  return result.code;
}
