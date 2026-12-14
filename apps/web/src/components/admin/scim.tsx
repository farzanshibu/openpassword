"use client";
import { useState } from "react";
import { Ban, Bot, KeyRound, Plus, Trash2, Users, RefreshCw } from "lucide-react";
import {
  DEFAULT_GENERATOR,
  createAccountMaterial,
  generatePassword,
  generateSecretKey,
  toB64Url,
  utf8,
  type ScimAdminInfo,
  type ScimBridgeInfo,
  type ScimSettings,
  type ScimTokenInfo,
  tn,
} from "@openpassword/core";
import { Button, IconButton, Input, SegmentedControl } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { fmtDate, fullTime, keyContext, relTime, useLoad, useMe, useNow } from "./data";
import { Badge, Callout, CopyField, Field, Panel, Pending, Select } from "./kit";
import { RotateToken } from "./service-accounts";
import { myGroupKey, shareGroupKey } from "./keys";
import { msg, t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { inSentence, formatNumber } from "@/lib/locale";

/**
 * Admin console → Integrations → SCIM provisioning: the tokens an identity provider uses, how deprovisioning and
 * guests work, and the bridge account that holds group keys and confirms people. Docs: docs/scim.md.
 */

const loadScim = () => api.scimInfo();

const EXPIRY: { value: string; label: string; days: number | null }[] = [
  { value: "90", label: msg("90 days"), days: 90 },
  { value: "365", label: msg("1 year"), days: 365 },
  { value: "730", label: msg("2 years"), days: 730 },
  { value: "never", label: msg("Never"), days: null },
];

/** Wrap the keys of SCIM groups I hold for the bridge, so it can add people to groups that existed before it. */
async function shareScimKeys(bridge: ScimBridgeInfo): Promise<{ shared: number; skipped: number }> {
  const ctx = keyContext();
  const groups = await ctx.api.groups();
  const info = await ctx.api.scimInfo();
  const out = { shared: 0, skipped: 0 };
  if (!info.stats.groups) return out;
  for (const g of groups) {
    if (!g.scimManaged || !g.publicKey || g.keyHolderIds.includes(bridge.id)) continue;
    if (!(await myGroupKey(ctx, g))) {
      out.skipped++;
      continue;
    }
    await shareGroupKey(ctx, g, [{ id: bridge.id, publicKey: bridge.publicKey }]);
    out.shared++;
  }
  return out;
}

export function ScimPanel() {
  const info = useLoad(loadScim);
  return (
    <Panel
      title={
        <div className="flex items-center gap-2 text-[14px] font-semibold">
          <Users size={16} className="text-fg2" /> {" "}{t("SCIM provisioning")}
        </div>
      }
      description={t("Let your identity provider (Okta, Microsoft Entra ID…) invite and suspend people and manage groups.")}
    >
      {!info.data ? <Pending error={info.error} onRetry={info.reload} what={t("SCIM settings")} /> : <ScimBody info={info.data} reload={info.reload} mutate={info.mutate} />}
    </Panel>
  );
}

function ScimBody({ info, reload, mutate }: { info: ScimAdminInfo; reload: () => void; mutate: (fn: (v: ScimAdminInfo) => ScimAdminInfo) => void }) {
  const me = useMe();
  const now = useNow();
  const base = typeof window === "undefined" ? "" : window.location.origin;
  const [expiry, setExpiry] = useState("365");
  const [token, setToken] = useState<{ title: string; hint: string; value: string } | null>(null);
  const [settings, setSettings] = useState<ScimSettings>(info.settings);
  const [busy, setBusy] = useState<"token" | "settings" | "bridge" | "keys" | null>(null);
  const [rotating, setRotating] = useState<ScimBridgeInfo | null>(null);
  const dirty = JSON.stringify(settings) !== JSON.stringify(info.settings);
  const activeTokens = info.tokens.filter((t_) => !t_.revokedAt && !(t_.expiresAt && t_.expiresAt <= now));

  const run = async (what: NonNullable<typeof busy>, fn: () => Promise<void>) => {
    setBusy(what);
    try {
      await fn();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(null);
    }
  };

  const createToken = () =>
    run("token", async () => {
      const t_ = await api.createScimToken({ expiresInDays: EXPIRY.find((e) => e.value === expiry)!.days });
      mutate((v) => ({ ...v, tokens: [t_, ...v.tokens] }));
      setToken({ title: t("SCIM token created"), hint: t("Paste it into your identity provider as the OAuth bearer token."), value: t_.token });
    });

  const revoke = async (t_: ScimTokenInfo) => {
    if (!(await confirmDialog({ title: t("Revoke this SCIM token?"), message: t("Your identity provider can't provision anyone with it from now on. This can't be undone."), confirmLabel: t("Revoke"), danger: true }))) return;
    await run("token", async () => {
      await api.revokeScimToken(t_.id);
      mutate((v) => ({ ...v, tokens: v.tokens.map((x) => (x.id === t_.id ? { ...x, revokedAt: Date.now() } : x)) }));
      toast(t("Token revoked"));
    });
  };

  const save = () =>
    run("settings", async () => {
      const s = await api.saveScimSettings(settings);
      setSettings(s);
      mutate((v) => ({ ...v, settings: s }));
      toast(t("SCIM settings saved"));
    });

  const createBridge = () =>
    run("bridge", async () => {
      const email = `svc-scim-bridge-${crypto.randomUUID().slice(0, 8)}@service.openpassword.local`;
      const secretKey = generateSecretKey();
      const password = generatePassword({ ...DEFAULT_GENERATOR, mode: "random", length: 40, digits: true, symbols: true });
      const m = await createAccountMaterial(email, password, secretKey);
      const created = await api.createServiceAccount({ name: "SCIM bridge", email, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset: m.keyset, role: "provisioner" });
      setToken({
        title: t("Bridge account created"),
        hint: t("Give this to the bridge as OPENPASSWORD_SERVICE_ACCOUNT_TOKEN. It holds the keys of your SCIM groups: keep it as safe as your identity provider's admin password."),
        value: "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: window.location.origin, email, secretKey, password }))),
      });
      await shareScimKeys({ id: created.id, name: created.name, email, publicKey: m.keyset.publicKey, createdAt: created.createdAt, lastAuthAt: null }).catch(toastError);
      reload();
    });

  const removeBridge = async (b: ScimBridgeInfo) => {
    if (!(await confirmDialog({ title: t("Delete {name}?", { name: b.name }), message: t("Its token stops working and nobody new is confirmed until you create another bridge."), confirmLabel: t("Delete"), danger: true }))) return;
    await run("bridge", async () => {
      await api.deleteServiceAccount(b.id);
      mutate((v) => ({ ...v, bridges: v.bridges.filter((x) => x.id !== b.id) }));
    });
  };

  const share = (b: ScimBridgeInfo) =>
    run("keys", async () => {
      const r = await shareScimKeys(b);
      toast(r.shared ? tn("Shared {count} group key with the bridge", "Shared {count} group keys with the bridge", r.shared) : r.skipped ? t("You don't hold the keys the bridge is missing. Ask another owner or administrator.") : t("The bridge isn't missing any group keys"));
    });

  return (
    <div className="space-y-5">
      <CopyField value={`${base}/scim/v2`} label={t("SCIM base URL")} />

      <section className="space-y-2">
        <h3 className="text-[12.5px] font-medium text-fg2">{t("Tokens")}</h3>
        {info.tokens.length > 0 && (
          <ul className="rounded-lg ring-1 ring-line">
            {info.tokens.map((t_) => {
              const state = t_.revokedAt ? msg("Revoked") : t_.expiresAt && t_.expiresAt <= now ? msg("Expired") : msg("Active");
              return (
                <li key={t_.id} className="flex flex-wrap items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                  <KeyRound size={14} className="text-fg2" />
                  <div className="min-w-0 flex-1 text-[12.5px] text-fg2">
                    <Badge tone={state === "Active" ? "success" : "neutral"}>{t(state)}</Badge> {t("created {date}", { date: fmtDate(t_.createdAt, now) })}
                    {t_.createdBy ? <> {t("by {name}", { name: t_.createdBy })}</> : null} · {t_.expiresAt ? t("expires {date}", { date: fmtDate(t_.expiresAt, now) }) : t("never expires")} ·{" "}
                    <span title={t_.lastUsedAt ? fullTime(t_.lastUsedAt) : undefined}>{t("last used {when}", { when: inSentence(relTime(t_.lastUsedAt, now)) })}</span>
                  </div>
                  {!t_.revokedAt && (
                    <Button size="sm" variant="ghost" className="text-danger" icon={<Ban size={13} />} onClick={() => revoke(t_)}>
                      {t("Revoke")}
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-32">
            <Select aria-label={t("Token expiry")} value={expiry} onChange={(e) => setExpiry(e.target.value)}>
              {EXPIRY.map((e) => (
                <option key={e.value} value={e.value}>
                  {t(e.label)}
                </option>
              ))}
            </Select>
          </div>
          <Button size="sm" variant={activeTokens.length ? "secondary" : "primary"} icon={<Plus size={13} />} loading={busy === "token"} onClick={createToken}>
            {t("New SCIM token")}
          </Button>
        </div>
      </section>

      <section className="space-y-2">
        <h3 className="text-[12.5px] font-medium text-fg2">{t("Bridge")}</h3>
        <p className="text-[12.5px] leading-relaxed text-fg2">
          {rich(t("OpenPassword is end-to-end encrypted, so the server can't confirm anyone. Run the bridge (<code>opw scim-bridge</code>) on a machine you trust: it confirms invited people and gives them the keys of their groups. Waiting for confirmation: {people}. Group memberships pending: {memberships}."), { code: (c) => <code className="font-mono">{c}</code> }, { people: formatNumber(info.stats.awaitingConfirmation), memberships: formatNumber(info.stats.pendingMemberships) })}
        </p>
        {info.bridges.map((b) => (
          <div key={b.id} className="flex flex-wrap items-center gap-3 rounded-lg px-3 py-2 ring-1 ring-line">
            <Bot size={15} className="text-fg2" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-medium">{b.name}</div>
              <div className="truncate text-[11.5px] text-fg3">{b.lastAuthAt ? t("signed in {when}", { when: inSentence(relTime(b.lastAuthAt, now)) }) : t("never signed in")}</div>
            </div>
            <Button size="sm" loading={busy === "keys"} onClick={() => share(b)}>
              {t("Share group keys")}
            </Button>
            {me.role === "owner" && (
              <IconButton label={t("Rotate {name}'s token", { name: b.name })} onClick={() => setRotating(b)}>
                <RefreshCw size={15} />
              </IconButton>
            )}
            <IconButton label={t("Delete {name}", { name: b.name })} onClick={() => removeBridge(b)} className="hover:text-danger">
              <Trash2 size={15} />
            </IconButton>
          </div>
        ))}
        {!info.bridges.length &&
          (me.role === "owner" ? (
            <Button size="sm" icon={<Plus size={13} />} loading={busy === "bridge"} onClick={createBridge}>
              {t("Create bridge account")}
            </Button>
          ) : (
            <Callout icon={Bot}>{t("An owner creates the bridge account.")}</Callout>
          ))}
      </section>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-[12.5px] font-medium text-fg2">{t("When the identity provider deletes a person")}</div>
            <div className="text-[12px] text-fg3">
              {settings.onDelete === "suspend" ? t("They're suspended and keep their data. Owners are never affected.") : t("They're removed with their Personal vault. This can't be undone. Owners are never affected.")}
            </div>
          </div>
          <SegmentedControl
            label={t("On delete")}
            value={settings.onDelete}
            onChange={(v) => setSettings((s) => ({ ...s, onDelete: v }))}
            options={[
              { value: "suspend", label: t("Suspend") },
              { value: "delete", label: t("Delete") },
            ]}
          />
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t("Guest user type")} htmlFor="scim-guest-type" hint={t("People with this SCIM userType are invited as guests (one vault, no groups). Empty: off.")}>
            <Input id="scim-guest-type" value={settings.guestUserType} maxLength={80} onChange={(e) => setSettings((s) => ({ ...s, guestUserType: e.target.value }))} />
          </Field>
          <Field label={t("Guest group")} htmlFor="scim-guest-group" hint={t("People added to the SCIM group with this name before they sign up become guests. Empty: off.")}>
            <Input id="scim-guest-group" value={settings.guestGroup} maxLength={80} onChange={(e) => setSettings((s) => ({ ...s, guestGroup: e.target.value }))} />
          </Field>
        </div>
        {dirty && (
          <Button size="sm" variant="primary" loading={busy === "settings"} onClick={save}>
            {t("Save")}
          </Button>
        )}
      </section>

      {rotating && <RotateToken sa={{ ...rotating, provisioner: true }} onClose={() => setRotating(null)} onRotated={() => reload()} />}

      {token && (
        <Modal
          open
          onClose={() => setToken(null)}
          dismissable={false}
          title={token.title}
          width={540}
          footer={
            <Button variant="primary" onClick={() => setToken(null)}>
              {t("Done")}
            </Button>
          }
        >
          <div className="space-y-3 p-5">
            <Callout tone="warn" icon={KeyRound}>
              {rich(t("<b>Copy the token now.</b> It isn't shown again."), { b: (c) => <b>{c}</b> })}
            </Callout>
            <CopyField value={token.value} label={t("token")} sensitive />
            <p className="text-[12.5px] leading-relaxed text-fg2">{token.hint}</p>
          </div>
        </Modal>
      )}
    </div>
  );
}
