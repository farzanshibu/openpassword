/** opw mcp serve — a Model Context Protocol server for AI agents (docs/ai-agents.md). */
import type { Invocation } from "../args.ts";
import { toCliError, usageError } from "../errors.ts";
import { Mounts } from "../mcp/mount.ts";
import { McpServer, serveStdio } from "../mcp/protocol.ts";
import { checkEndpoint, checkSite, DEFAULT_CDP_ENDPOINT, type SignInSettings } from "../mcp/signin/policy.ts";
import { SIGN_IN_NOTE } from "../mcp/signin/tool.ts";
import { buildTools, INSTRUCTIONS } from "../mcp/tools.ts";
import { VERSION } from "../version.ts";
import { flagList, flagStr, globals, openCtx } from "./common.ts";

/** --allow-sign-in and its options: decided by whoever writes the MCP configuration, never by the agent. */
export function signInSettings(inv: Invocation): SignInSettings | null {
  const sites = flagList(inv, "sign-in-site");
  const endpoint = flagStr(inv, "cdp-endpoint");
  const showUsername = !!inv.flags["sign-in-show-username"];
  if (!inv.flags["allow-sign-in"]) {
    if (sites.length || endpoint || showUsername) throw usageError("--sign-in-site, --cdp-endpoint and --sign-in-show-username need --allow-sign-in.");
    return null;
  }
  const settings = { endpoint: endpoint ?? DEFAULT_CDP_ENDPOINT, approvedSites: sites, showUsername };
  try {
    checkEndpoint(settings.endpoint);
    sites.forEach(checkSite);
  } catch (e) {
    throw usageError((e as Error).message);
  }
  if (typeof WebSocket === "undefined") throw usageError("--allow-sign-in needs Node.js 22 or newer (it uses the built-in WebSocket).");
  return settings;
}

/** What the model is told when a tool fails: the CLI's message and hint. */
export function toolErrorText(e: unknown): string {
  const err = toCliError(e) ?? e;
  if (!(err instanceof Error)) return String(err);
  const hint = (err as { hint?: string }).hint;
  const signedOut = (err as { exitCode?: number }).exitCode === 3;
  return [err.message, hint, signedOut ? "Ask the user to sign in (opw signin --keychain) or to set OPENPASSWORD_SERVICE_ACCOUNT_TOKEN for this server; don't sign in for them." : ""]
    .filter(Boolean)
    .join("\n");
}

export async function mcpServeCmd(inv: Invocation) {
  if (process.stdin.isTTY) {
    throw usageError("opw mcp serve talks to an AI agent over stdin and stdout: add it to the agent's MCP configuration instead of running it by hand.", 'Example: { "command": "opw", "args": ["mcp", "serve"] } — see docs/ai-agents.md.');
  }
  const limits = { vaults: flagList(inv, "vault"), environments: flagList(inv, "environment") };
  const allowMount = !!inv.flags["allow-mount"];
  if (allowMount && process.platform === "win32") throw usageError("--allow-mount needs Unix named pipes, which Windows doesn't have.");
  const mounts = allowMount ? new Mounts() : null;
  const signIn = signInSettings(inv);
  const account = flagStr(inv, "account");
  const g = globals(inv);
  const tools = buildTools({
    open: () => openCtx(inv),
    limits,
    readOnly: !!inv.flags["read-only"],
    allowRun: !!inv.flags["allow-run"],
    mounts,
    globalArgs: [...(account ? ["--account", account] : []), ...(g.offline ? ["--offline"] : [])],
    signIn,
  });
  const instructions = signIn ? `${INSTRUCTIONS}\n${SIGN_IN_NOTE}` : INSTRUCTIONS;
  const server = new McpServer({ name: "openpassword", version: VERSION, instructions, tools, errorText: toolErrorText });
  const stop = () => {
    void (mounts?.unmountAll() ?? Promise.resolve()).finally(() => process.exit(0));
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    await serveStdio(server);
  } finally {
    await mounts?.unmountAll();
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
  }
}
