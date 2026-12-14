"use client";
import { useState } from "react";
import { Minus, Plus, ShieldAlert } from "lucide-react";
import type { Policies } from "@openpassword/core";
import { Button, IconButton, Toggle, cx } from "@/components/ui";
import { confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { refreshMe, useVault } from "@/lib/vault";
import { loadMembers, useLoad, useMe } from "./data";
import { Callout, PageHeader, Panel, Pending, Select, SettingRow } from "./kit";
import { t, tn } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { counts } from "@/lib/counts";

const loadPolicies = () => api.policies();

const AUTO_LOCK = [1, 2, 5, 10, 15, 30, 60, 120, 240, 480, 720, 1440];
const SHARE_DAYS = [1, 3, 7, 14, 30];

const minutesLabel = (m: number) => (m < 60 ? counts.minute(m) : m === 1440 ? counts.day(1) : counts.hour(m / 60));

export function PoliciesPage() {
  const { data, error, reload, mutate } = useLoad(loadPolicies);
  return (
    <>
      <PageHeader title={t("Policies")} description={t("Security and sharing rules that apply to everyone in your account.")} />
      {!data ? (
        <Panel>
          <Pending error={error} onRetry={reload} what={t("policies")} />
        </Panel>
      ) : (
        <PolicyForm initial={data} onSaved={(p) => mutate(() => p)} />
      )}
    </>
  );
}

function PolicyForm({ initial, onSaved }: { initial: Policies; onSaved: (p: Policies) => void }) {
  const me = useMe();
  const members = useLoad(loadMembers);
  const [draft, setDraft] = useState<Policies>(initial);
  const [saving, setSaving] = useState(false);
  const set = <K extends keyof Policies>(k: K, v: Policies[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const dirty = (Object.keys(initial) as (keyof Policies)[]).some((k) => initial[k] !== draft[k]);
  const meWithout2fa = me.authMethod === "password" && !me.mfaEnabled;
  // People who sign in with a password and haven't turned on two-factor authentication yet.
  const without2fa = (members.data ?? []).filter((m) => m.authMethod === "password" && !m.mfaEnabled && m.state === "active");

  const save = async () => {
    if (draft.requireTwoFactor && !initial.requireTwoFactor && meWithout2fa) {
      const ok = await confirmDialog({
        title: t("You don't use two-factor authentication yet"),
        message: t("Once this policy is saved, you'll have to turn on two-factor authentication before you can use your vaults or the admin console again."),
        confirmLabel: t("Save anyway"),
      });
      if (!ok) return;
    }
    setSaving(true);
    try {
      const next = await api.updatePolicies(draft);
      onSaved(next);
      setDraft(next);
      useVault.setState({ policies: next });
      if (next.requireTwoFactor !== initial.requireTwoFactor) void refreshMe();
      toast(t("Policies saved"));
    } catch (e) {
      toastError(e);
    } finally {
      setSaving(false);
    }
  };

  // Keep any value from the server selectable even if it isn't one of the presets.
  const lockOptions = AUTO_LOCK.includes(draft.autoLockMinutes) ? AUTO_LOCK : [...AUTO_LOCK, draft.autoLockMinutes].sort((a, b) => a - b);
  const shareOptions = SHARE_DAYS.includes(draft.maxShareDays) ? SHARE_DAYS : [...SHARE_DAYS, draft.maxShareDays].sort((a, b) => a - b);

  return (
    <div className="space-y-5">
      <Panel flush title={t("Sign-in and security")}>
        <SettingRow title={t("Minimum password length")} description={t("Applies when people create an account or change their account password. Between 8 and 64 characters.")}>
          <Stepper value={draft.minPasswordLength} min={8} max={64} onChange={(v) => set("minPasswordLength", v)} label={t("Minimum password length")} suffix={t("characters")} />
        </SettingRow>
        <SettingRow title={t("Lock after inactivity")} description={t("OpenPassword locks automatically when it hasn't been used for this long. People can choose a shorter time.")}>
          <Select value={draft.autoLockMinutes} onChange={(e) => set("autoLockMinutes", Number(e.target.value))} aria-label={t("Lock after inactivity")} className="w-40">
            {lockOptions.map((m) => (
              <option key={m} value={m}>
                {minutesLabel(m)}
              </option>
            ))}
          </Select>
        </SettingRow>
        <SettingRow
          title={t("Require two-factor authentication")}
          description={t("Everyone who signs in with an account password must turn on two-factor authentication before they can use their vaults. People who sign in with single sign-on are protected by your identity provider instead.")}
        >
          <Toggle checked={draft.requireTwoFactor} onChange={(v) => set("requireTwoFactor", v)} label={t("Require two-factor authentication")} />
        </SettingRow>
        {draft.requireTwoFactor && without2fa.length > 0 && (
          <div className="border-b border-line px-4 py-3 last:border-b-0">
            <Callout tone="warn" icon={ShieldAlert}>
              {rich(
                without2fa.some((m) => m.id === me.id)
                  ? without2fa.length > 1
                    ? tn("<b>You and {count} other person don't use two-factor authentication yet.</b>", "<b>You and {count} other people don't use two-factor authentication yet.</b>", without2fa.length - 1)
                    : t("<b>You don't use two-factor authentication yet.</b>")
                  : tn("<b>{count} person doesn't use two-factor authentication yet.</b>", "<b>{count} people don't use two-factor authentication yet.</b>", without2fa.length),
                { b: (c) => <b>{c}</b> },
              )}{" "}
              {draft.requireTwoFactor && !initial.requireTwoFactor ? t("Once you save, they'll be asked to turn it on the next time they unlock OpenPassword, and can't use their vaults until they do. You can see who in People.") : t("They'll be asked to turn it on the next time they unlock OpenPassword, and can't use their vaults until they do. You can see who in People.")}
            </Callout>
          </div>
        )}
      </Panel>

      <Panel flush title={t("Sharing")}>
        <SettingRow title={t("Allow sharing items with links")} description={t("People can create end-to-end encrypted links to share a copy of an item with anyone, including people outside the account.")}>
          <Toggle checked={draft.allowItemSharing} onChange={(v) => set("allowItemSharing", v)} label={t("Allow sharing items with links")} />
        </SettingRow>
        <SettingRow title={t("Longest a shared link can stay valid")} description={t("Links expire after this many days at most, between 1 and 30.")}>
          <Select
            value={draft.maxShareDays}
            disabled={!draft.allowItemSharing}
            onChange={(e) => set("maxShareDays", Number(e.target.value))}
            aria-label={t("Longest a shared link can stay valid")}
            className="w-40"
          >
            {shareOptions.map((d) => (
              <option key={d} value={d}>
                {counts.day(d)}
              </option>
            ))}
          </Select>
        </SettingRow>
      </Panel>

      <Panel flush title={t("Data")}>
        <SettingRow
          title={t("Passkey sign-in")}
          description={t("People can sign in and unlock with passkeys they add to their account, instead of their account password and Secret Key. Turning this off keeps existing passkeys from working.")}
        >
          <Toggle checked={draft.passkeySignIn !== false} onChange={(v) => set("passkeySignIn", v)} label={t("Passkey sign-in")} />
        </SettingRow>
        <SettingRow
          title={t("Emergency access")}
          description={t("People can appoint a trusted contact who can get into their account after a waiting period, unless they reject the request. In team accounts the contact must be in the team and can only view the person's Personal vault.")}
        >
          <Toggle checked={draft.emergencyAccess !== false} onChange={(v) => set("emergencyAccess", v)} label={t("Emergency access")} />
        </SettingRow>
        <SettingRow title={t("Allow exporting items")}description={t("People can export the items they have access to as an unencrypted file.")}>
          <Toggle checked={draft.allowExport} onChange={(v) => set("allowExport", v)} label={t("Allow exporting items")} />
        </SettingRow>
        <SettingRow
          title={t("Website icons")}
          description={t("Show website logos next to items. Logos are downloaded through this OpenPassword server, which then sees the websites' names (never the items themselves). People can still turn icons off for themselves.")}
        >
          <Toggle checked={draft.websiteIcons} onChange={(v) => set("websiteIcons", v)} label={t("Website icons")} />
        </SettingRow>
        <SettingRow
          title={t("Report item usage")}
          description={t("Apps report when someone opens, reveals, copies, fills, shares, exports or prints an item — which item, vault and person, never the item's contents. Shown in Reports and available to SIEM tools through the Events API. Reported by the apps, so a modified app could leave things out.")}
        >
          <Toggle checked={draft.itemUsageReporting} onChange={(v) => set("itemUsageReporting", v)} label={t("Report item usage")} />
        </SettingRow>
      </Panel>

      <div
        className={cx(
          "sticky bottom-4 flex items-center justify-end gap-2 rounded-xl px-4 py-3 transition-all",
          dirty ? "bg-elev shadow-pop ring-1 ring-line" : "pointer-events-none opacity-0",
        )}
        aria-hidden={!dirty}
      >
        <span className="mr-auto text-[13px] text-fg2">{t("You have unsaved changes")}</span>
        <Button onClick={() => setDraft(initial)} disabled={saving} tabIndex={dirty ? 0 : -1}>
          {t("Discard")}
        </Button>
        <Button variant="primary" onClick={save} loading={saving} tabIndex={dirty ? 0 : -1}>
          {t("Save changes")}
        </Button>
      </div>
    </div>
  );
}

function Stepper({ value, min, max, onChange, label, suffix }: { value: number; min: number; max: number; onChange: (v: number) => void; label: string; suffix?: string }) {
  const [text, setText] = useState(String(value));
  const [last, setLast] = useState(value);
  if (value !== last) {
    setLast(value);
    setText(String(value));
  }
  const clamp = (n: number) => Math.min(max, Math.max(min, Math.round(n)));
  const commit = () => {
    const n = Number(text);
    const v = Number.isFinite(n) && text.trim() ? clamp(n) : value;
    setText(String(v));
    if (v !== value) onChange(v);
  };
  return (
    <div className="flex items-center gap-2">
      <div className="inline-flex items-center rounded-md bg-input ring-1 ring-inset ring-line-strong/70">
        <IconButton label={t("Decrease")} size={32} disabled={value <= min} onClick={() => onChange(clamp(value - 1))}>
          <Minus size={14} />
        </IconButton>
        <input
          aria-label={label}
          inputMode="numeric"
          value={text}
          onChange={(e) => setText(e.target.value.replace(/[^\d]/g, ""))}
          onBlur={commit}
          onKeyDown={(e) => e.key === "Enter" && commit()}
          className="w-10 bg-transparent text-center text-[13.5px] tabular-nums outline-none"
        />
        <IconButton label={t("Increase")} size={32} disabled={value >= max} onClick={() => onChange(clamp(value + 1))}>
          <Plus size={14} />
        </IconButton>
      </div>
      {suffix && <span className="text-[12.5px] text-fg2">{suffix}</span>}
    </div>
  );
}
