/**
 * `change_website_password` (opw mcp serve --allow-password-change): an agent asks OpenPassword to change a login's
 * password on its website, in the browser at the DevTools endpoint the person configured. The person approves every
 * change (MCP elicitation; a client that can't ask gets a refusal). OpenPassword generates the password, keeps it in
 * the item, fills the site's form and tells the agent only how it went.
 */
import { findItem, findVault, type Data } from "@openpassword/sdk/lookup";
import { parseRef, resolveRef } from "@openpassword/sdk/refs";
import { clean, forbidden, vaultName } from "../mcp/exposure.ts";
import { findProject } from "../mcp/hook/project.ts";
import type { JsonSchema, Tool } from "../mcp/protocol.ts";
import { Cdp, CdpError } from "../mcp/signin/cdp.ts";
import { checkEndpoint, displayHost, projectProblem } from "../mcp/signin/policy.ts";
import { itemQuery } from "../mcp/signin/tool.ts";
import type { Ctx } from "../session.ts";
import { changePassword, type ChangeLimits, type ChangeTiming } from "./flow.ts";
import { assertNoSecrets, SecretLeakError } from "./outline.ts";
import { PendingChange } from "./pending.ts";
import type { ModelSpec, Prompt } from "./providers.ts";
import { changePolicy, changeProblem, changeStarts, changeWebsites, credentialsOf, firstRecipe, providerFor } from "./setup.ts";

/** What the person starting the server decided (flags on `opw mcp serve`). */
export interface PasswordChangeSettings {
  endpoint: string;
  /** null: rules only */
  model: ModelSpec | null;
}

export interface ChangeToolOptions {
  load: () => Promise<{ ctx: Ctx; data: Data }>;
  settings: PasswordChangeSettings;
  cwd: string;
  env?: NodeJS.ProcessEnv;
  timing?: Partial<ChangeTiming>;
  limits?: Partial<ChangeLimits>;
  onModelRequest?: (p: Prompt) => void;
}

export const CHANGE_NOTE =
  "- To change a website password, call change_website_password with the login. The user approves each change in their client; OpenPassword generates and fills the password itself. Never ask the user for a password.";

const str = (description: string, maxLength = 500): JsonSchema => ({ type: "string", description, maxLength });

export function changePasswordTool(o: ChangeToolOptions): Tool {
  const endpoint = checkEndpoint(o.settings.endpoint);
  let tail: Promise<unknown> = Promise.resolve();
  const oneAtATime = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = tail.then(fn, fn);
    tail = next.catch(() => {});
    return next;
  };
  const modelName = o.settings.model ? `${o.settings.model.provider}:${o.settings.model.model}` : null;

  return {
    name: "change_website_password",
    title: "Change a website password",
    description:
      "Change the password of a login from OpenPassword on its website, in the browser. OpenPassword opens the site's change-password page, signs in if the site asks, generates the new password, saves it in the item before submitting, fills the form and checks what the site says; you get only how it went, never a password. The user approves each change. A CAPTCHA, a second factor the login doesn't have or an email to confirm stops it (need_human): tell the user.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["item"],
      properties: {
        item: str("The login: title, id or opw:// reference"),
        vault: str("Vault name or id"),
        url: str("A page of the site to start from, when its change-password page isn't found on its own", 4000),
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    heavy: true,
    run: (args, { signal, elicit }) =>
      (async () => {
        const { ctx, data } = await o.load();
        const q = itemQuery(String(args.item).trim());
        const vq = q.vault ?? (typeof args.vault === "string" && args.vault.trim() ? args.vault.trim() : undefined);
        const item = findItem(data, q.item, { vault: vq ? findVault(data, vq) : null, includeArchived: false });
        const vault = data.vaults.find((v) => v.id === item.vaultId);
        const why = changeProblem(item, vault);
        if (why) throw forbidden(`Can't change the password of "${clean(item.title)}": ${why}.`, why.includes("unconfirmed") ? "Ask the user to check which password the site has, and settle it with opw item change-password --use-pending or --discard-pending." : undefined);
        const project = findProject(o.cwd);
        if (project?.error) throw forbidden(`Changing passwords is blocked: ${project.error}.`);
        const vName = vaultName(data, item.vaultId);
        const check = changePolicy(item, (url) => projectProblem(findProject(o.cwd)?.signIn, item, vName, url));
        const given = typeof args.url === "string" && args.url.trim() ? args.url.trim() : undefined;
        const site = displayHost(changeWebsites(item)[0]);
        if (given) {
          const p = check(given);
          if (p) throw forbidden(`Can't start at that page: ${p}.`);
        }
        const notListed = projectProblem(project?.signIn, item, vName, changeWebsites(item)[0]);
        if (notListed) throw forbidden(`Can't change the password on ${site}: ${notListed}.`);
        if (!elicit) {
          throw forbidden(`Changing the password on ${site} needs the user's approval, and this MCP client can't ask them.`, `Tell the user. They can change it themselves with: opw item change-password ${item.id}`);
        }
        const answer = await elicit("approve_password_change", {
          message:
            `An AI agent wants to change the password of "${clean(item.title, 120)}" (vault ${clean(vName, 80)}) on ${site}, in your browser. OpenPassword generates the new password, saves it in the item before submitting it, fills the site's form itself and keeps the old password in the item's history; the agent sees neither. ` +
            (modelName ? `Outlines of the pages (never a password or code) may be sent to ${modelName}. ` : "") +
            "Allow it?",
          requestedSchema: { type: "object", properties: {} },
        });
        if (answer.action !== "accept") throw forbidden(`The user didn't allow changing the password on ${site}.`, "Don't try again unless they ask you to.");

        return oneAtATime(async () => {
          ctx.requireOnline();
          const env = o.env ?? process.env;
          let model;
          try {
            model = await providerFor(o.settings.model, env, async (ref) => {
              const r = await resolveRef({ data: ctx, used: ctx.usedReference("fill") }, parseRef(ref));
              return typeof r.value === "string" ? r.value : "";
            });
          } catch (e) {
            throw forbidden(`The model for password changes isn't set up: ${(e as Error).message}`, "Tell the user: the key is set where the MCP server starts.");
          }
          const credentials = credentialsOf(item);
          const pending = new PendingChange({ update: (m) => ctx.updateItem(item.id, m) }, { site, userId: ctx.user.id, item: item.id });
          let cdp: Cdp;
          try {
            cdp = await Cdp.connect(endpoint, signal);
          } catch (e) {
            if (e instanceof CdpError) throw forbidden(e.message);
            throw e;
          }
          try {
            const outcome = await changePassword({
              cdp,
              starts: changeStarts(item, given),
              site,
              check,
              credentials,
              recipe: firstRecipe(item),
              pending,
              model,
              signal,
              used: (field) => ctx.used(item, "fill", field),
              onModelRequest: o.onModelRequest,
              timing: o.timing,
              limits: o.limits,
              closeTabOnSuccess: true,
            });
            const result = {
              status: outcome.status,
              message: outcome.message,
              site: outcome.site,
              item: { id: item.id, title: clean(item.title) },
              submitted: outcome.submitted,
              pending: outcome.pending,
              steps: outcome.steps,
              model_calls: outcome.modelCalls,
              note: "OpenPassword generated and filled the passwords itself; they are not in this result. Don't read them from the page.",
            };
            try {
              assertNoSecrets(JSON.stringify(result), { values: [credentials.password, ...pending.secrets] });
            } catch (e) {
              if (e instanceof SecretLeakError) return { status: outcome.status, message: "The result was withheld because it would have shown a secret value. Ask the user to check the item and the site." };
              throw e;
            }
            return result;
          } finally {
            cdp.close();
          }
        });
      })(),
  };
}
