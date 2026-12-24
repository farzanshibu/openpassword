/** generate, totp, watchtower, sync */
import { WATCHTOWER_META, analyzeWatchtower, estimateBits, generatePassword, isTemplate, recipeEntropy, strengthFromBits, type Breach, type WatchtowerKind } from "@openpassword/core";
import type { Invocation } from "../args.ts";
import { usageError } from "../errors.ts";
import { findVault } from "../lookup.ts";
import { bold, dim, info, isJson, out, outJson, paint, plural, relTime, table } from "../output.ts";
import { describeRecipe, parseRecipe } from "../recipe.ts";
import { flagStr, lookupItem, openCtx } from "./common.ts";
import { printOtp } from "./item.ts";

export async function generateCmd(inv: Invocation) {
  const o = parseRecipe(flagStr(inv, "recipe") ?? null);
  if (inv.flags.memorable) o.mode = "memorable";
  if (inv.flags.pin) {
    o.mode = "pin";
    if (inv.flags.length === undefined && !flagStr(inv, "recipe")) o.length = 6;
  }
  if (inv.flags.length !== undefined) o.length = inv.flags.length as number;
  if (inv.flags.words !== undefined) o.words = inv.flags.words as number;
  if (inv.flags.digits !== undefined) o.digits = inv.flags.digits as boolean;
  if (inv.flags.symbols !== undefined) o.symbols = inv.flags.symbols as boolean;
  if (inv.flags.capitalize !== undefined) o.capitalize = inv.flags.capitalize as boolean;
  if (inv.flags.syllables) o.fullWords = false;
  const sep = flagStr(inv, "separator");
  if (sep) Object.assign(o, { separator: parseRecipe(`memorable,separator=${sep}`).separator });
  if (o.mode === "random" && (o.length < 8 || o.length > 100)) throw usageError("Random passwords have 8 to 100 characters.");
  if (o.mode === "pin" && (o.length < 3 || o.length > 12)) throw usageError("PINs have 3 to 12 digits.");
  if (o.mode === "memorable" && (o.words < 3 || o.words > 15)) throw usageError("Memorable passwords have 3 to 15 words.");
  const count = (inv.flags.count as number | undefined) ?? 1;
  if (!Number.isInteger(count) || count < 1 || count > 1000) throw usageError("--count must be between 1 and 1000.");
  const values = Array.from({ length: count }, () => generatePassword(o));
  const strength = strengthFromBits(recipeEntropy(o));
  if (isJson()) {
    const one = (v: string) => ({ password: v, recipe: describeRecipe(o), mode: o.mode, entropyBits: Math.round(strength.bits), strength: strength.label });
    return outJson(count === 1 ? one(values[0]) : values.map(one));
  }
  for (const v of values) out(v);
  info(dim(`${strength.label} · ~${Math.round(strength.bits)} bits · recipe ${describeRecipe(o)}`));
}

export async function totpCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const item = lookupItem(ctx, inv, inv.args[0]);
  await printOtp(item);
  ctx.used(item, "reveal", "otp");
}

const KINDS: WatchtowerKind[] = ["compromised", "vulnerable", "reused", "weak", "unsecured", "twoFactor", "expiring", "duplicate"];
const KIND_NAMES: Record<WatchtowerKind, string> = { compromised: "compromised", vulnerable: "vulnerable", reused: "reused", weak: "weak", unsecured: "unsecured", twoFactor: "2fa-missing", expiring: "expiring", duplicate: "duplicate" };

export async function watchtowerCmd(inv: Invocation) {
  const ctx = await openCtx(inv);
  const vq = flagStr(inv, "vault");
  const vault = vq ? findVault(ctx, vq) : null;
  let breaches: Breach[] | undefined;
  if (inv.flags.breaches) {
    // the public list of breached websites; nothing about your items is sent
    breaches = await ctx.call((api) => api.breaches());
  }
  const items = Object.values(ctx.items).filter((i) => !isTemplate(i) && (!vault || i.vaultId === vault.id));
  const r = analyzeWatchtower(items, { strengthOf: (pw) => strengthFromBits(estimateBits(pw)), breaches, checkTwoFactor: true, checkUnsecured: true });
  const only = (flagStr(inv, "only") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  for (const k of only) if (!Object.values(KIND_NAMES).includes(k)) throw usageError(`Unknown alert "${k}"`, `Use: ${Object.values(KIND_NAMES).join(", ")}`);
  const kinds = KINDS.filter((k) => (k !== "compromised" || breaches) && k !== "vulnerable" && (!only.length || only.includes(KIND_NAMES[k])));
  const vaultName = (id: string) => ctx.vaults.find((v) => v.id === id)?.name ?? id;
  if (isJson()) {
    return outJson({
      score: r.score,
      label: r.label,
      breakdown: r.breakdown,
      passwords: r.passwordCount,
      items: items.filter((i) => !i.trashedAt && !i.archivedAt).length,
      alerts: Object.fromEntries(
        kinds.map((k) => [
          KIND_NAMES[k],
          r.alerts[k].map((i) => ({ id: i.id, title: i.title, vault: { id: i.vaultId, name: vaultName(i.vaultId) }, ...(k === "compromised" && r.breachOf.get(i.id) ? { breach: r.breachOf.get(i.id) } : {}) })),
        ]),
      ),
    });
  }
  const color = r.score >= 850 ? "green" : r.score >= 550 ? "yellow" : "red";
  out(`${bold("Watchtower")}  ${paint(color, `${r.score}/1000 ${r.label}`)}  ${dim(`strength ${r.breakdown.strength}% · security ${r.breakdown.security}% · maintenance ${r.breakdown.maintenance}%`)}`);
  out(dim(`${plural(r.passwordCount, "password")} checked on this computer${breaches ? ", against the server's breach list" : ""}${vault ? ` in ${vault.name}` : ""}.`));
  let any = false;
  for (const k of kinds) {
    const list = r.alerts[k];
    if (!list.length) continue;
    any = true;
    const meta = WATCHTOWER_META[k];
    const sev = meta.severity === "high" ? "red" : meta.severity === "medium" ? "yellow" : "cyan";
    out();
    out(`${paint(sev, "●")} ${bold(meta.title)} (${list.length})  ${dim(meta.description)}`);
    out(table(["ID", "TITLE", "VAULT", "EDITED"], list.map((i) => [i.id, i.title, vaultName(i.vaultId), relTime(i.updatedAt)])).replace(/^/gm, "  "));
  }
  if (!any) out("\n" + paint("green", "No problems found."));
}

export async function syncCmd(inv: Invocation) {
  const ctx = await openCtx(inv, { sync: false });
  const res = await ctx.sync(!!inv.flags.full);
  await ctx.decrypt();
  const items = Object.values(ctx.items).filter((i) => !i.trashedAt && !isTemplate(i)).length;
  if (isJson()) return outJson({ status: res, vaults: ctx.vaults.length, items, lastSyncedAt: ctx.lastSyncedAt ? new Date(ctx.lastSyncedAt).toISOString() : null, offlineCopy: ctx.kind === "user" });
  if (res === "offline") return; // already warned
  info(`Synced ${plural(ctx.vaults.length, "vault")} and ${plural(items, "item")}${ctx.kind === "user" ? "; the offline copy is up to date" : ""}.`);
}
