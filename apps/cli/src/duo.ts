/**
 * Duo Universal Prompt from the command line: the prompt is a web page, so print its address (and try to open it),
 * then wait until the server says it's finished.
 */
import { spawn } from "node:child_process";
import { ApiError, type ApiClient, type LoginResult, type MfaRequiredError } from "@openpassword/core";
import { authError } from "./errors.ts";
import { info } from "./output.ts";

const POLL_MS = 2000;

/** Best effort; OPENPASSWORD_NO_BROWSER=1 only prints the address. */
function openBrowser(url: string) {
  if (process.env.OPENPASSWORD_NO_BROWSER || !/^https?:\/\//.test(url)) return;
  const [cmd, args] = process.platform === "darwin" ? ["open", [url]] : process.platform === "win32" ? ["rundll32", ["url.dll,FileProtocolHandler", url]] : ["xdg-open", [url]];
  try {
    const child = spawn(cmd as string, args as string[], { stdio: "ignore", detached: true });
    child.on("error", () => {});
    child.unref();
  } catch {
    /* the address is printed */
  }
}

export async function duoFactor(api: ApiClient, err: MfaRequiredError): Promise<LoginResult> {
  const { url, duoTx } = await api.duoStart(err.mfaToken);
  info(`Confirm this sign-in with Duo. Open this address in your browser:\n\n  ${url}\n\nWaiting for Duo…`);
  openBrowser(url);
  const until = Date.now() + 5 * 60_000;
  while (Date.now() < until) {
    await new Promise((r) => setTimeout(r, POLL_MS));
    try {
      return await err.complete({ duo: duoTx });
    } catch (e) {
      if (e instanceof ApiError && e.code === "duo_pending") continue;
      if (e instanceof ApiError && e.code === "mfa_expired") break;
      if (e instanceof ApiError && e.status === 401) throw authError(e.message, undefined, "duo_denied");
      throw e;
    }
  }
  throw authError("The Duo prompt wasn't finished in time. Start again.", undefined, "mfa_expired");
}
