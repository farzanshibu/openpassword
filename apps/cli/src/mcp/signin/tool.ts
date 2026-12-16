/**
 * `sign_in_to_website` (opw mcp serve --allow-sign-in): an agent driving a browser asks OpenPassword to sign in on
 * one of its tabs. OpenPassword fills the username, password and one-time code itself, through the DevTools
 * protocol, and tells the agent only how it went. See docs/ai-agents.md for what this does and doesn't protect.
 */
import { getOtpField, getPassword, getUsername, parseOtp, totp, type Item } from "@openpassword/core";
import { findItem, findVault, type Data } from "@openpassword/sdk/lookup";
import type { Ctx } from "../../session.ts";
import { clean, forbidden, vaultName } from "../exposure.ts";
import { findProject } from "../hook/project.ts";
import type { JsonSchema, Tool } from "../protocol.ts";
import { CdpError } from "./cdp.ts";
import { signIn, type SignInOutcome, type Timing } from "./flow.ts";
import { approvalSite, approveHint, checkEndpoint, displayHost, itemMatch, itemProblem, matchingLogins, pageProblem, preApproved, projectProblem, type SignInSettings } from "./policy.ts";

export interface SignInToolOptions {
  load: () => Promise<{ ctx: Ctx; data: Data }>;
  settings: SignInSettings;
  /** where to look for .openpassword/agent.json (the server's directory) */
  cwd: string;
  timing?: Partial<Timing>;
}

export const SIGN_IN_NOTE =
  "- To sign in to a website open in the browser, open its sign-in page and call sign_in_to_website with the tab's URL. Never ask the user for a password or one-time code, and don't read the filled fields.";

const REF = "opw://";

/** item and vault from "title", "id" or an opw:// reference (opw://vault/item[/…]) */
export function itemQuery(raw: string): { item: string; vault?: string } {
  if (!raw.startsWith(REF)) return { item: raw };
  const segs = raw.slice(REF.length).split(/[?#]/)[0].split("/");
  let parts: string[];
  try {
    parts = segs.map((s) => decodeURIComponent(s).trim());
  } catch {
    throw forbidden(`"${clean(raw, 120)}" isn't a valid reference`);
  }
  if (parts.length < 2 || !parts[0] || !parts[1]) throw forbidden(`"${clean(raw, 120)}" isn't an item reference`, "Use opw://<vault>/<item>.");
  return { vault: parts[0], item: parts[1] };
}

const describe = (d: Data, i: Item) => `${i.id}  ${clean(i.title, 80)} (${clean(vaultName(d, i.vaultId), 60)})`;

/** The login to use: the one named, or the only login saved for the page. */
function pickItem(d: Data, args: Record<string, unknown>, pageUrl: string): Item {
  const named = typeof args.item === "string" && args.item.trim() ? args.item.trim() : null;
  const vaultArg = typeof args.vault === "string" && args.vault.trim() ? args.vault.trim() : undefined;
  if (named) {
    const q = itemQuery(named);
    const v = q.vault ?? vaultArg;
    return findItem(d, q.item, { vault: v ? findVault(d, v) : null, includeArchived: false });
  }
  const vault = vaultArg ? findVault(d, vaultArg) : null;
  const all = matchingLogins(Object.values(d.items).filter((i) => !vault || i.vaultId === vault.id), pageUrl);
  const host = displayHost(pageUrl);
  if (!all.length) throw forbidden(`No login in the vaults you can use is saved for ${host}.`, "The user can save one in OpenPassword (with this website), then you can try again.");
  const best = itemMatch(all[0], pageUrl);
  const top = all.filter((i) => itemMatch(i, pageUrl) === best);
  if (top.length > 1) throw forbidden(`${top.length} logins are saved for ${host}: say which one with "item".`, top.slice(0, 10).map((i) => describe(d, i)).join("\n"));
  return top[0];
}

/** what the human sees when asked; not shown to the model */
function question(site: string, item: Item, vault: string, username: string, hasOtp: boolean) {
  const who = username ? ` as ${clean(username, 120)}` : "";
  const what = hasOtp ? "password and one-time code" : "password";
  return `An AI agent wants to sign in to ${site}${who} in your browser, with the login "${clean(item.title, 120)}" (vault ${clean(vault, 80)}). OpenPassword fills the ${what} itself; the agent is told only whether it worked. Allow it?`;
}

function messageFor(o: SignInOutcome, username: string | null) {
  const as = username ? ` as ${username}` : "";
  if (o.status === "signed_in") return `Signed in to ${o.host}${as}.`;
  if (o.status === "submitted") return `Submitted the sign-in on ${o.host}${as}, but it may not have worked. ${o.detail ?? ""}`.trim();
  return o.detail ?? `Stopped on ${o.host}.`;
}

/** A value that must never be in a result; replaced by a refusal if it somehow is. */
function withoutSecrets<T extends object>(result: T, secrets: string[]): T | { status: "stopped"; message: string } {
  const text = JSON.stringify(result);
  if (secrets.some((s) => s.length >= 4 && text.includes(s))) return { status: "stopped", message: "Signed in or not: the result was withheld because it would have shown a secret value." };
  return result;
}

export function signInTool(o: SignInToolOptions): Tool {
  const endpoint = checkEndpoint(o.settings.endpoint);
  /** "itemId site" pairs the human allowed for as long as this server runs */
  const remembered = new Set<string>();
  let tail: Promise<unknown> = Promise.resolve();
  const oneAtATime = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = tail.then(fn, fn);
    tail = next.catch(() => {});
    return next;
  };
  const str = (description: string, maxLength = 500): JsonSchema => ({ type: "string", description, maxLength });

  return {
    name: "sign_in_to_website",
    title: "Sign in to a website",
    description:
      "Sign in on a browser tab with a login from OpenPassword. OpenPassword fills the username, password and one-time code into the page itself and clicks the site's sign-in button; you get only whether it worked, never the values. Open the site's sign-in page first. The page must be one of the login's websites, over HTTPS. The user may be asked to approve.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["tab_url"],
      properties: {
        tab_url: str("URL of the open tab with the sign-in page, as the browser shows it", 4000),
        item: str("Login to use: title, id or opw:// reference. Omit to use the login saved for the site, when there is only one."),
        vault: str("Vault name or id"),
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    heavy: true,
    run: (args, { signal, elicit }) => {
      const tabUrl = String(args.tab_url).trim();
      const bad = pageProblem(tabUrl);
      if (bad) return Promise.reject(forbidden(`Can't sign in there: ${bad}.`));
      // the questions come first: with a modern client the call ends at the question and starts over with the answer
      return (async () => {
        const { ctx, data } = await o.load();
        const item = pickItem(data, args, tabUrl);
        const vault = vaultName(data, item.vaultId);
        const host = displayHost(tabUrl);
        const why = itemProblem(item, tabUrl);
        if (why) throw forbidden(`Can't sign in to ${host} with "${clean(item.title)}": ${why}.`, "Use a login saved for this website (find_items), or ask the user to add the website to the login.");
        const project = findProject(o.cwd);
        if (project?.error) throw forbidden(`Signing in is blocked: ${project.error}.`);
        const notListed = projectProblem(project?.signIn, item, vault, tabUrl);
        if (notListed) throw forbidden(`Can't sign in to ${host}: ${notListed}.`);

        const username = getUsername(item);
        const password = getPassword(item);
        const otpField = getOtpField(item);
        if (!username && !password) throw forbidden(`"${clean(item.title)}" has no username or password to fill.`);
        const site = approvalSite(tabUrl);
        const allowed = (url: string) => preApproved(o.settings, url) || remembered.has(`${item.id} ${approvalSite(url)}`);
        let approvedSite: string | null = allowed(tabUrl) ? null : site;
        if (approvedSite) {
          if (!elicit) {
            throw forbidden(
              `Signing in to ${site} needs the user's approval, and this MCP client can't ask them.`,
              `Tell the user. To allow sign-ins to ${site} without asking, they add "${approveHint(tabUrl)}" to the arguments of "opw mcp serve" in the MCP configuration and restart it.`,
            );
          }
          const answer = await elicit("approve_sign_in", {
            message: question(site, item, vault, username, !!otpField),
            requestedSchema: {
              type: "object",
              properties: { remember: { type: "boolean", title: `Don't ask again for ${site} with this login while this server runs`, default: false } },
            },
          });
          if (answer.action !== "accept") throw forbidden(`The user didn't allow signing in to ${site}.`, "Don't try again unless they ask you to.");
          if (answer.content?.remember === true) {
            remembered.add(`${item.id} ${site}`);
            approvedSite = null;
          }
        }

        return oneAtATime(async () => {
          const outcome = await signIn({
            endpoint,
            tabUrl,
            signal,
            timing: o.timing,
            // every page the login goes into: still HTTPS, still one of its websites, still allowed and approved
            check: (url) =>
              pageProblem(url) ??
              (itemMatch(item, url) ? null : "it isn't one of this login's websites") ??
              projectProblem(findProject(o.cwd)?.signIn, item, vault, url) ??
              (approvedSite === approvalSite(url) || allowed(url) ? null : `the user approved ${site}, not ${approvalSite(url)}`),
            credentials: {
              username,
              password,
              otp: async () => {
                const p = otpField ? parseOtp(otpField.value) : null;
                return p ? (await totp(p)).code : null;
              },
            },
          }).catch((e) => {
            if (e instanceof CdpError) throw forbidden(e.message);
            throw e;
          });
          // item usage, as the extension reports a fill: ids and the kind of field only
          if (outcome.filled.includes("password") || outcome.filled.includes("username")) ctx.used(item, "fill", outcome.filled.includes("password") ? "password" : "username");
          if (outcome.filled.includes("otp")) ctx.used(item, "fill", "otp");
          const shown = o.settings.showUsername && username ? clean(username, 200) : null;
          const result = {
            status: outcome.status,
            message: messageFor(outcome, shown),
            site: outcome.host,
            item: { id: item.id, title: clean(item.title) },
            ...(shown ? { username: shown } : {}),
            filled: outcome.filled,
            note: "The values were filled in the browser by OpenPassword; they are not in this result. Don't read them from the page.",
          };
          return withoutSecrets(result, [password]);
        });
      })();
    },
  };
}
