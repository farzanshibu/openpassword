"use client";
import { useCallback, useState, type ReactNode } from "react";
import { Check, Copy, RefreshCw, ShieldAlert, Vault as VaultGlyph } from "lucide-react";
import {
  DEFAULT_GENERATOR,
  createAccountMaterial,
  describePermissions,
  generatePassword,
  generateSecretKey,
  msg,
  pinSubject,
  t,
  tn,
  toB64Url,
  utf8,
  wrapVaultKey,
} from "@openpassword/core";
import { Button, IconButton } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { KeyFingerprint } from "@/components/vault/key-fingerprint";
import { copyText } from "@/lib/clipboard";
import { keyTrust } from "@/lib/key-trust";
import { rich } from "@/lib/i18n-rich";
import { inSentence } from "@/lib/locale";
import { rotateServiceAccount, serviceAccountDetail, setServiceAccountExpiry } from "@/lib/service-account-api";
import type { ServiceAccount, ServiceAccountDetail } from "@/lib/service-account-types";
import { useVault } from "@/lib/vault";
import { ActivityLine, useActivityContext } from "./activity-text";
import { fmtDate, fullTime, keyContext, loadPeopleIndex, relTime, useLoad, useNow } from "./data";
import { Badge, Callout, Field, Pending, Select, errorMessage } from "./kit";
import { myGroupKey } from "./keys";
import { USAGE_LABEL } from "./reports";

const DAY = 864e5;

export const TOKEN_LIFETIMES: { value: string; label: string; days: number | null }[] = [
  { value: "never", label: msg("Never expires"), days: null },
  { value: "30", label: msg("30 days"), days: 30 },
  { value: "90", label: msg("90 days"), days: 90 },
  { value: "180", label: msg("180 days"), days: 180 },
  { value: "365", label: msg("1 year"), days: 365 },
];

export const expiryFor = (value: string): number | null => {
  const days = TOKEN_LIFETIMES.find((x) => x.value === value)?.days;
  return days ? Date.now() + days * DAY : null;
};

/** "Expired", or "Expires soon" within two weeks; nothing otherwise. */
export function ExpiryBadge({ at, now }: { at: number | null; now: number }) {
  if (!at || !now) return null;
  if (at <= now) return <Badge tone="danger">{t("Expired")}</Badge>;
  return at - now < 14 * DAY ? <Badge tone="warn">{t("Expires soon")}</Badge> : null;
}

/** A service account token: the url, address, Secret Key and password of the account, in one string. */
export const serviceToken = (email: string, secretKey: string, password: string) =>
  "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: window.location.origin, email, secretKey, password })));

export const newTokenSecrets = () => ({ secretKey: generateSecretKey(), password: generatePassword({ ...DEFAULT_GENERATOR, mode: "random", length: 40, digits: true, symbols: true }) });

/** Shows a new token once; closing without copying it asks first. */
export function TokenReveal({ title, intro, token, children, onClose }: { title: string; intro: ReactNode; token: string; children?: ReactNode; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    await copyText(token, t("Token copied"), { sensitive: true });
    setCopied(true);
  };
  const done = async () => {
    if (!copied) {
      const ok = await confirmDialog({
        title: t("Close without copying the token?"),
        message: t("You won't be able to see this token again. If you lose it, rotate the service account to get a new one."),
        confirmLabel: t("Close"),
        danger: true,
      });
      if (!ok) return;
    }
    onClose();
  };
  return (
    <Modal
      open
      onClose={done}
      dismissable={false}
      title={title}
      width={560}
      footer={
        <Button variant="primary" onClick={done}>
          {t("Done")}
        </Button>
      }
    >
      <div className="space-y-4 p-5">
        <p className="text-[13.5px] leading-relaxed text-fg2">{intro}</p>
        <div className="relative rounded-lg bg-input p-3 pr-12 ring-1 ring-line">
          <code className="block max-h-32 overflow-y-auto break-all font-mono text-[12px] leading-relaxed text-fg" data-testid="service-token">
            {token}
          </code>
          <IconButton label={t("Copy token")} className="absolute right-2 top-2" onClick={copy}>
            {copied ? <Check size={15} className="text-success" /> : <Copy size={15} />}
          </IconButton>
        </div>
        <Button variant="primary" className="w-full" icon={copied ? <Check size={14} /> : <Copy size={14} />} onClick={copy}>
          {copied ? t("Copied") : t("Copy token")}
        </Button>
        {children}
      </div>
    </Modal>
  );
}

/** A vault's name where this administrator can see it. */
function useVaultName() {
  const vaults = useVault((s) => s.vaults);
  return (id: string) => vaults.find((v) => v.id === id)?.name ?? null;
}

interface Plan {
  detail: ServiceAccountDetail;
  /** vaults and groups this administrator can't hand on, as shown names */
  blockedVaults: number;
  blockedNames: string[];
  blockedGroups: string[];
}

/** What rotating would need: every vault key and group key the account holds, openable here. */
async function planRotation(id: string): Promise<Plan> {
  const ctx = keyContext();
  const [detail, groups] = await Promise.all([serviceAccountDetail(id), ctx.api.groups()]);
  const names = useVault.getState().vaults;
  const blocked = detail.vaults.filter((v) => !v.rotatable || !ctx.vaultKeys?.has(v.vaultId));
  const blockedGroups: string[] = [];
  for (const g of detail.groups) {
    const info = groups.find((x) => x.id === g.groupId);
    if (!g.rotatable || !info || !(await myGroupKey(ctx, info))) blockedGroups.push(g.name);
  }
  return {
    detail,
    blockedVaults: blocked.length,
    blockedNames: blocked.map((v) => names.find((x) => x.id === v.vaultId)?.name).filter((n): n is string => !!n),
    blockedGroups,
  };
}

/** New keys and a new token for a service account, with its vault and group keys re-wrapped here. */
export function RotateToken({ sa, onClose, onRotated }: { sa: { id: string; name: string; email: string; provisioner?: boolean }; onClose: () => void; onRotated: (next: ServiceAccount) => void }) {
  const load = useCallback(() => planRotation(sa.id), [sa.id]);
  const { data: plan, error: loadError, reload } = useLoad(load);
  const now = useNow();
  const [lifetime, setLifetime] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [token, setToken] = useState<string | null>(null);

  const current = plan?.detail.account.expiresAt ?? null;
  const canKeep = !!current && current > now;
  const choice = lifetime ?? (canKeep ? "keep" : "never");
  const blocked = !!plan && (plan.blockedVaults > 0 || plan.blockedGroups.length > 0);

  const rotate = async () => {
    if (!plan || blocked || busy) return;
    setBusy(true);
    setError(null);
    try {
      // planned again right before, so access that changed while the dialog was open is included
      const fresh = await planRotation(sa.id);
      if (fresh.blockedVaults || fresh.blockedGroups.length) {
        reload();
        return;
      }
      const ctx = keyContext();
      const secrets = newTokenSecrets();
      const m = await createAccountMaterial(sa.email, secrets.password, secrets.secretKey);
      const groups = fresh.detail.groups.length ? await ctx.api.groups() : [];
      const vaultKeys = await Promise.all(fresh.detail.vaults.map(async (v) => ({ vaultId: v.vaultId, encVaultKey: await wrapVaultKey(ctx.vaultKeys!.get(v.vaultId)!, m.keys.publicKey) })));
      const groupKeys = await Promise.all(
        fresh.detail.groups.map(async (g) => ({ groupId: g.groupId, encGroupKey: await wrapVaultKey((await myGroupKey(ctx, groups.find((x) => x.id === g.groupId)!))!, m.keys.publicKey) })),
      );
      const next = await rotateServiceAccount(sa.id, {
        salt: m.salt,
        iterations: m.iterations,
        verifier: m.verifier,
        keyset: m.keyset,
        vaultKeys,
        groupKeys,
        ...(choice === "keep" ? {} : { expiresAt: expiryFor(choice) }),
      });
      // these keys were made here: remember them, so this browser doesn't warn about its own change
      await keyTrust({ userId: ctx.me.id, keys: ctx.keys }).set(pinSubject.user(sa.id), m.keyset.publicKey, true);
      setToken(serviceToken(sa.email, secrets.secretKey, secrets.password));
      onRotated(next);
    } catch (e) {
      setError(errorMessage(e));
      reload();
    } finally {
      setBusy(false);
    }
  };

  if (token) {
    return (
      <TokenReveal
        title={t("Save the new token")}
        intro={rich(t("<b>{name}</b> has a new token, and the old one no longer works. Put this one wherever the old one was stored."), { b: (c) => <b className="text-fg">{c}</b> }, { name: sa.name })}
        token={token}
        onClose={onClose}
      >
        <Callout tone="warn" icon={ShieldAlert}>
          {t("Its keys changed too. Anyone else who shares with this service account will be asked to confirm the new key fingerprint: you can find it in the account's details.")}
        </Callout>
      </TokenReveal>
    );
  }

  return (
    <Modal
      open
      onClose={onClose}
      dismissable={!busy}
      title={t("Rotate {name}'s token", { name: sa.name })}
      width={540}
      footer={
        <>
          <Button onClick={onClose} disabled={busy}>
            {t("Cancel")}
          </Button>
          <Button variant="primary" icon={<RefreshCw size={14} />} loading={busy} disabled={!plan || blocked} onClick={rotate}>
            {t("Rotate token")}
          </Button>
        </>
      }
    >
      <div className="space-y-4 p-5">
        {!plan ? (
          <Pending error={loadError} onRetry={reload} what={t("this service account")} />
        ) : blocked ? (
          <Callout tone="danger" icon={ShieldAlert}>
            <p>{t("You can't rotate this token: the service account has access that you don't, and its new keys need all of it. Nothing was changed.")}</p>
            {plan.blockedVaults > 0 && (
              <p className="mt-2">
                {tn("{count} vault is affected.", "{count} vaults are affected.", plan.blockedVaults)} {plan.blockedNames.length > 0 && plan.blockedNames.join(", ")}
              </p>
            )}
            {plan.blockedGroups.length > 0 && <p className="mt-2">{t("Group keys you don't hold: {names}.", { names: plan.blockedGroups.join(", ") })}</p>}
            <p className="mt-2">{t("Ask someone who has that access to rotate it, remove the access first, or have whoever holds the token run opw service-account rotate (which keeps the same keys).")}</p>
          </Callout>
        ) : (
          <>
            <p className="text-[13.5px] leading-relaxed text-fg2">
              {t("This makes new keys and a new token. The old token and its sessions stop working at once, so anything still using it will fail until you update it.")}
            </p>
            <p className="text-[12.5px] text-fg2">
              {tn("Its access to {count} vault carries over.", "Its access to {count} vaults carries over.", plan.detail.vaults.length)}
            </p>
            {plan.detail.account.provisioner && (
              <Callout tone="warn" icon={ShieldAlert}>
                {t("Restart the bridge with the new token. It forgets which public keys it has seen and trusts the current ones the next time it uses them.")}
              </Callout>
            )}
            <Field label={t("Token expiry")} htmlFor="sa-rotate-expiry">
              <Select id="sa-rotate-expiry" value={choice} onChange={(e) => setLifetime(e.target.value)} disabled={busy}>
                {canKeep && <option value="keep">{t("Keep the current date ({date})", { date: fmtDate(current!, now) })}</option>}
                {TOKEN_LIFETIMES.map((x) => (
                  <option key={x.value} value={x.value}>
                    {t(x.label)}
                  </option>
                ))}
              </Select>
            </Field>
          </>
        )}
        {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}
      </div>
    </Modal>
  );
}

function Section({ title, hint, children }: { title: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <section className="space-y-2">
      <h4 className="text-[13px] font-semibold">{title}</h4>
      {children}
      {hint && <p className="text-[12px] text-fg3">{hint}</p>}
    </section>
  );
}

const list = "divide-y divide-line overflow-hidden rounded-lg ring-1 ring-line";

/** One service account: expiry, access, sessions, what it did and which items apps reported for it. */
export function ServiceAccountDetails({ id, onClose, onChanged, onRotate }: { id: string; onClose: () => void; onChanged: (next: ServiceAccount) => void; onRotate: (sa: ServiceAccount) => void }) {
  const load = useCallback(() => serviceAccountDetail(id), [id]);
  const { data, error, reload, mutate } = useLoad(load);
  const index = useLoad(loadPeopleIndex);
  const vaults = useVault((s) => s.vaults);
  const items = useVault((s) => s.items);
  const activity = useActivityContext(index.data, vaults);
  const vaultName = useVaultName();
  const now = useNow();
  const [lifetime, setLifetime] = useState("");
  const [busy, setBusy] = useState(false);
  const sa = data?.account;

  const saveExpiry = async () => {
    if (!lifetime) return;
    setBusy(true);
    try {
      const next = await setServiceAccountExpiry(id, expiryFor(lifetime));
      mutate((d) => ({ ...d, account: next }));
      onChanged(next);
      setLifetime("");
      toast(t("Expiry date saved"));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };

  const facts: [string, ReactNode][] = sa
    ? [
        [t("Last sign-in"), sa.lastAuthAt ? fullTime(sa.lastAuthAt) : t("Never")],
        [t("Last used"), sa.lastUsedAt ? fullTime(sa.lastUsedAt) : t("Never")],
        [t("Created"), fullTime(sa.createdAt)],
        [t("Token rotated"), sa.rotatedAt ? fullTime(sa.rotatedAt) : t("Never")],
        [
          t("Token expires"),
          <span key="expires" className="inline-flex flex-wrap items-center gap-2">
            {sa.expiresAt ? fullTime(sa.expiresAt) : t("Never")}
            <ExpiryBadge at={sa.expiresAt} now={now} />
          </span>,
        ],
      ]
    : [];

  return (
    <Modal
      open
      onClose={onClose}
      title={sa?.name ?? t("Service account")}
      width={680}
      footer={
        sa && (
          <>
            <Button icon={<RefreshCw size={14} />} onClick={() => onRotate(sa)}>
              {t("Rotate token")}
            </Button>
            <Button variant="primary" onClick={onClose}>
              {t("Done")}
            </Button>
          </>
        )
      }
    >
      <div className="space-y-5 p-5">
        {!data || !sa ? (
          <Pending error={error} onRetry={reload} what={t("this service account")} />
        ) : (
          <>
            <dl className="grid gap-x-6 gap-y-2 text-[13px] sm:grid-cols-2">
              {facts.map(([label, value]) => (
                <div key={label} className="flex flex-col">
                  <dt className="text-[12px] text-fg3">{label}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
            </dl>

            <div className="flex flex-wrap items-end gap-2">
              <Field label={t("Change the expiry date")} htmlFor="sa-expiry">
                <div className="w-52">
                  <Select id="sa-expiry" value={lifetime} onChange={(e) => setLifetime(e.target.value)}>
                    <option value="">{t("Choose…")}</option>
                    {TOKEN_LIFETIMES.map((x) => (
                      <option key={x.value} value={x.value}>
                        {x.days ? t("{period} from now", { period: t(x.label) }) : t(x.label)}
                      </option>
                    ))}
                  </Select>
                </div>
              </Field>
              <Button size="sm" loading={busy} disabled={!lifetime} onClick={saveExpiry}>
                {t("Save")}
              </Button>
            </div>

            <KeyFingerprint publicKey={data.publicKey} subject={pinSubject.user(sa.id)} name={sa.name} />

            <Section title={t("Vaults")}>
              {data.vaults.length === 0 ? (
                <p className="text-[12.5px] text-fg2">{t("No vaults yet.")}</p>
              ) : (
                <ul className={list}>
                  {data.vaults.map((v) => (
                    <li key={v.vaultId} className="flex items-center gap-2.5 px-3 py-2 text-[13px]">
                      <VaultGlyph size={14} className="text-fg2" />
                      <span className={vaultName(v.vaultId) ? "min-w-0 flex-1 truncate" : "min-w-0 flex-1 truncate italic text-fg2"}>{vaultName(v.vaultId) ?? t("A vault you can't open")}</span>
                      <Badge>{describePermissions(v.permissions)}</Badge>
                    </li>
                  ))}
                </ul>
              )}
            </Section>

            <Section title={t("Active sessions")}>
              {data.sessions.length === 0 ? (
                <p className="text-[12.5px] text-fg2">{t("No active sessions.")}</p>
              ) : (
                <ul className={list}>
                  {data.sessions.map((s, i) => (
                    <li key={i} className="flex flex-wrap items-center gap-x-3 px-3 py-2 text-[13px]">
                      <span className="min-w-0 flex-1 truncate">{s.deviceName}</span>
                      {s.ip && <span className="font-mono text-[11.5px] text-fg3">{s.ip}</span>}
                      <span className="text-[12px] text-fg2" title={fullTime(s.lastSeenAt)}>
                        {t("last used {when}", { when: inSentence(relTime(s.lastSeenAt, now)) })}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Section>

            <Section title={t("Item usage")} hint={t("Only what apps report is listed here. The opw command-line tool and the SDK don't report which items they read; their sign-ins and changes are in the activity below.")}>
              {data.usage.length === 0 ? (
                <p className="text-[12.5px] text-fg2">{t("No item usage reported yet")}</p>
              ) : (
                <ul className={list}>
                  {data.usage.map((u, i) => {
                    const it = items[u.itemId];
                    const vn = vaultName(u.vaultId);
                    return (
                      <li key={i} className="flex items-center gap-2.5 px-3 py-2 text-[13px]">
                        <Badge>{t(USAGE_LABEL[u.action])}</Badge>
                        <span className={it ? "min-w-0 flex-1 truncate" : "min-w-0 flex-1 truncate italic text-fg2"}>
                          {it ? it.title || t("Untitled") : vn ? t("An item in {vn}", { vn }) : t("An item you can't open")}
                        </span>
                        <span className="text-[12px] text-fg2" title={fullTime(u.at)}>
                          {relTime(u.at, now)}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </Section>

            <Section title={t("Recent activity")}>
              {data.activity.length === 0 ? (
                <p className="text-[12.5px] text-fg2">{t("Nothing yet.")}</p>
              ) : (
                <ul className={list}>
                  {data.activity.map((e) => (
                    <ActivityLine key={e.id} entry={e} ctx={activity} showIp />
                  ))}
                </ul>
              )}
            </Section>
          </>
        )}
      </div>
    </Modal>
  );
}
