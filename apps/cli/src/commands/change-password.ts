/** opw item change-password — change a login's password on its website, in a browser (docs/password-changer.md). */
import path from "node:path";
import type { Invocation } from "../args.ts";
import { changePassword, type ChangeOutcome } from "../changepw/flow.ts";
import { launchBrowser, findBrowser, type LaunchedBrowser } from "../changepw/browser.ts";
import { pendingOf, PendingChange, withChangedPassword, withoutPending } from "../changepw/pending.ts";
import { DEFAULT_MODELS, KEY_VARIABLES, parseModelSpec, type ModelSpec } from "../changepw/providers.ts";
import { changePolicy, changeProblem, changeStarts, changeWebsites, credentialsOf, firstRecipe, providerFor } from "../changepw/setup.ts";
import { CliError, EXIT, canceledError, usageError } from "../errors.ts";
import { Cdp, CdpError } from "../mcp/signin/cdp.ts";
import { checkEndpoint, displayHost } from "../mcp/signin/policy.ts";
import { bold, dim, info, isJson, outJson, warn } from "../output.ts";
import { ask, confirm, interactive } from "../prompt.ts";
import { parseRecipe } from "../recipe.ts";
import { parseRef, resolveRef } from "../refs.ts";
import type { Ctx } from "../session.ts";
import { flagStr, lookupItem, openCtx } from "./common.ts";

/** --model (or OPENPASSWORD_MODEL), "none" for rules only; --model-url (or OPENPASSWORD_MODEL_URL) for OpenAI-compatible endpoints. */
export function modelSpecOf(model: string | undefined, url: string | undefined): ModelSpec | null {
  if (!model || model.trim().toLowerCase() === "none") {
    if (url) throw usageError("--model-url needs --model openai:<model>.");
    return null;
  }
  try {
    return parseModelSpec(model, url);
  } catch (e) {
    throw usageError((e as Error).message, `Default models: gemini → ${DEFAULT_MODELS.gemini}, anthropic → ${DEFAULT_MODELS.anthropic}.`);
  }
}

/** --use-pending / --discard-pending: settle a change that wasn't confirmed. */
async function settlePending(ctx: Ctx, inv: Invocation, use: boolean) {
  const item = lookupItem(ctx, inv, inv.args[0]);
  const p = pendingOf(item);
  if (!p) {
    if (isJson()) return outJson({ id: item.id, title: item.title, pending: false });
    return info(`"${item.title}" has no pending password change.`);
  }
  ctx.requireOnline();
  const saved = await ctx.updateItem(item.id, (cur) => {
    const now = pendingOf(cur);
    if (!now) return cur;
    return use ? withChangedPassword(cur, now.password, ctx.user.id, now.recipe) : { ...withoutPending(cur), updatedAt: Date.now(), updatedBy: ctx.user.id };
  });
  if (isJson()) return outJson({ id: saved.id, title: saved.title, pending: false, kept: use ? "pending" : "current" });
  info(use ? `"${saved.title}" now has the pending password; the old one is in its history.` : `Removed the pending password from "${saved.title}"; its password is unchanged.`);
}

const resolveWith = (ctx: Ctx) => async (ref: string) => {
  const r = await resolveRef({ data: ctx, used: ctx.usedReference("fill") }, parseRef(ref));
  if (typeof r.value !== "string") throw new Error("The model's key must be text.");
  return r.value;
};

export async function itemChangePasswordCmd(inv: Invocation): Promise<number> {
  const use = !!inv.flags["use-pending"];
  const discard = !!inv.flags["discard-pending"];
  if (use && discard) throw usageError("Use either --use-pending or --discard-pending.");
  const spec = modelSpecOf(flagStr(inv, "model") ?? process.env.OPENPASSWORD_MODEL, flagStr(inv, "model-url") ?? process.env.OPENPASSWORD_MODEL_URL);
  const endpointRaw = flagStr(inv, "cdp-endpoint");
  let endpoint: URL | null = null;
  try {
    endpoint = endpointRaw ? checkEndpoint(endpointRaw) : null;
  } catch (e) {
    throw usageError((e as Error).message);
  }
  if (endpoint && (flagStr(inv, "browser") || flagStr(inv, "browser-profile") || inv.flags.headless)) throw usageError("--browser, --browser-profile and --headless are for the browser opw starts, not one at --cdp-endpoint.");
  const recipeRaw = flagStr(inv, "recipe");
  const recipe = recipeRaw ? parseRecipe(recipeRaw) : undefined;

  const ctx = await openCtx(inv);
  if (use || discard) {
    await settlePending(ctx, inv, use);
    return EXIT.OK;
  }
  const item = lookupItem(ctx, inv, inv.args[0]);
  const vault = ctx.vaults.find((v) => v.id === item.vaultId);
  const why = changeProblem(item, vault);
  if (why) {
    const pending = pendingOf(item);
    throw new CliError(`Can't change the password of "${item.title}": ${why}.`, {
      exit: pending ? EXIT.CONFLICT : EXIT.USAGE,
      code: pending ? "pending_change" : "cant_change",
      hint: pending ? `${pending.status}` : undefined,
    });
  }
  ctx.requireOnline();
  const check = changePolicy(item);
  const given = flagStr(inv, "url");
  if (given) {
    const p = check(given);
    if (p) throw usageError(`Can't start at ${given}: ${p}.`);
  }
  let model;
  try {
    model = await providerFor(spec, process.env, resolveWith(ctx));
  } catch (e) {
    throw usageError((e as Error).message, spec ? `The key comes from ${KEY_VARIABLES[spec.provider].join(" or ")} (a value or an opw:// reference).` : undefined);
  }
  const site = displayHost(changeWebsites(item)[0]);
  const credentials = credentialsOf(item);

  if (!isJson()) {
    info(`${bold(`Change the password of "${item.title}"`)}${credentials.username ? ` (${credentials.username})` : ""} on ${site}.`);
    info(
      dim(
        `OpenPassword opens ${endpoint ? `a tab in the browser at ${endpoint.host}` : "a browser window of its own"}, makes a new password, saves it in the item as pending, and changes it on the site. ` +
          (model ? `When its rules don't know the next step it asks ${model.label}, sending an outline of the page: never a password, a code${inv.flags["model-sees-username"] ? "" : " or your username"}.` : "It uses its built-in rules only (add --model to let a model help find the page)."),
      ),
    );
  }
  if (!inv.flags.yes) {
    if (!interactive()) throw usageError("Changing a password needs your confirmation: run this in a terminal, or add --yes.");
    if (!(await confirm("Change it now?"))) throw canceledError();
  }

  const ac = new AbortController();
  const onSignal = () => {
    if (ac.signal.aborted) process.exit(EXIT.CANCELED);
    warn("Stopping… (press Ctrl-C again to quit at once)");
    ac.abort();
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);
  let browser: LaunchedBrowser | null = null;
  let cdp: Cdp | null = null;
  let outcome: ChangeOutcome;
  try {
    try {
      if (endpoint) cdp = await Cdp.connect(endpoint, ac.signal);
      else {
        const executable = flagStr(inv, "browser") ?? findBrowser();
        if (!executable) throw new CliError("No Chrome, Chromium, Edge or Brave was found.", { hint: "Install one, or Playwright's Chromium (npx playwright install chromium), or give its path with --browser. Or use a browser you started with --cdp-endpoint." });
        const kept = flagStr(inv, "browser-profile");
        const profileDir = kept ? path.resolve(kept) : undefined;
        if (!isJson()) info(dim(`  Starting ${path.basename(executable)} in a sandbox (${profileDir ? `profile ${profileDir}` : "a new, empty profile, deleted afterwards"}; nothing else can connect to it)`));
        browser = await launchBrowser({ executable, profileDir, headless: !!inv.flags.headless, signal: ac.signal });
        cdp = browser.cdp;
      }
    } catch (e) {
      if (e instanceof CdpError) throw new CliError(e.message);
      throw e;
    }
    const pending = new PendingChange({ update: (m) => ctx.updateItem(item.id, m) }, { site, userId: ctx.user.id, item: item.id });
    outcome = await changePassword({
      cdp,
      starts: changeStarts(item, given),
      site,
      check,
      credentials,
      recipe: firstRecipe(item, recipe),
      pending,
      model,
      usernameToModel: !!inv.flags["model-sees-username"],
      signal: ac.signal,
      log: (line) => !isJson() && info(dim(`  ${line}`)),
      human:
        interactive() && !isJson()
          ? async (reason) => {
              info(`\n${bold("Your turn:")} ${reason}.`);
              try {
                const a = await ask("Do it in the browser window, then press Enter to continue (or type q and Enter to stop): ");
                return a.trim().toLowerCase() !== "q";
              } catch {
                // Ctrl-C at the prompt (raw mode: a keystroke, not a signal)
                ac.abort();
                return false;
              }
            }
          : undefined,
      used: (field) => ctx.used(item, "fill", field),
      closeTabOnSuccess: !browser,
    });
    if (!isJson() && browser && outcome.status !== "changed" && interactive() && !ac.signal.aborted) {
      await ask(dim("The browser stays open so you can look. Press Enter to close it. ")).catch(() => {});
    }
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    if (browser) await browser.close();
    else cdp?.close();
  }

  if (isJson()) outJson({ status: outcome.status, item: { id: item.id, title: item.title }, site: outcome.site, message: outcome.message, submitted: outcome.submitted, pending: outcome.pending, steps: outcome.steps, rulesSteps: outcome.rulesSteps, modelCalls: outcome.modelCalls, model: model?.label ?? null });
  else if (outcome.status === "changed") info(`✓ ${outcome.message}`);
  else warn(outcome.message);
  if (ac.signal.aborted) return EXIT.CANCELED;
  return outcome.status === "changed" ? EXIT.OK : outcome.status === "need_human" ? EXIT.CONFLICT : EXIT.ERROR;
}
