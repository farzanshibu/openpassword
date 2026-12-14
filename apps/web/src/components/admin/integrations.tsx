"use client";
import { useState } from "react";
import { CircleCheck, Info, KeySquare, PlugZap, TriangleAlert, Webhook } from "lucide-react";
import { Button, Input, SegmentedControl, Toggle, cx } from "@/components/ui";
import { confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { useLoad, useMe } from "./data";
import { Badge, Callout, Checkbox, CopyField, Field, PageHeader, Panel, Pending, SettingRow, errorMessage, onEnter } from "./kit";
import { EventsApiPanel } from "./events-api";
import { DuoPanel } from "./duo";
import { ScimPanel } from "./scim";
import { msg, t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

const loadIntegrations = () => api.integrations();
const loadSso = () => api.sso();

type Sso = Awaited<ReturnType<typeof loadSso>>;

type Config = { webhookUrl: string; webhookEvents: string[] };

/** Event prefixes the server matches with `action.startsWith(prefix)`. */
const EVENTS: { prefix: string; label: string; examples: string }[] = [
  { prefix: "signin", label: msg("Sign-in attempts"), examples: "signin, signin.failed" },
  { prefix: "signout", label: msg("Sign-outs"), examples: "signout" },
  { prefix: "member.", label: msg("People"), examples: "member.invite, member.join, member.confirm, member.role, member.suspend…" },
  { prefix: "mfa.", label: msg("Two-factor authentication"), examples: "mfa.enable, mfa.disable, mfa.reset, mfa.recovery_code_used…" },
  { prefix: "recovery.", label: msg("Account recovery"), examples: "recovery.setup, recovery.start, recovery.keys_created, recovery.complete…" },
  { prefix: "device.", label: msg("SSO devices"), examples: "device.request, device.approve, device.approve_admin, device.remove" },
  { prefix: "travel.", label: msg("Travel Mode"), examples: "travel.on, travel.off" },
  { prefix: "vault.", label: msg("Vaults & vault access"), examples: "vault.create, vault.grant, vault.grant_group, vault.travel_safe, vault.delete…" },
  { prefix: "item.", label: msg("Items"), examples: "item.create, item.update, item.trash, item.share…" },
  { prefix: "share.", label: msg("Shared links"), examples: "share.view, share.revoke" },
  { prefix: "group.", label: msg("Groups"), examples: "group.create, group.update, group.keys, group.delete" },
  { prefix: "policy.", label: msg("Policies"), examples: "policy.update" },
  { prefix: "account.", label: msg("Account settings"), examples: "account.create, account.update" },
  { prefix: "integration.", label: msg("Integrations"), examples: "integration.update" },
  { prefix: "sso.", label: msg("Single sign-on settings"), examples: "sso.update" },
  { prefix: "passkey.", label: msg("Passkeys"), examples: "passkey.add, passkey.remove, passkey.clone_warning" },
  { prefix: "duo.", label: msg("Duo settings"), examples: "duo.update" },
  { prefix: "service_account.", label: msg("Service accounts"), examples: "service_account.create, service_account.rotate, service_account.delete" },
  { prefix: "user.", label: msg("Profile & password changes"), examples: "user.update, user.password_change" },
  { prefix: "session.", label: msg("Devices"), examples: "session.revoke" },
  { prefix: "file.", label: msg("Attachments"), examples: "file.upload" },
];

const SAMPLE = `POST <your webhook URL>
content-type: application/json
user-agent: OpenPassword-Webhook/1.0

{
  "id": "k3j9x0m2q8w1z5c7v4b6a1f2",
  "action": "vault.grant",
  "userId": "u8d2k4m6n1p3r5t7w9y0a2c4",
  "target": { "type": "vault", "id": "v1b3d5f7h9j2l4n6p8r0t2" },
  "details": { "userId": "q2w4e6r8t0y1u3i5o7p9a1", "permission": "edit" },
  "ip": "203.0.113.24",
  "createdAt": 1765612800000
}`;

export function IntegrationsPage() {
  const { data, error, reload, mutate } = useLoad(loadIntegrations);
  const sso = useLoad(loadSso);
  return (
    <>
      <PageHeader title={t("Integrations")} description={t("Connect OpenPassword to your identity provider and the other tools your team uses.")} />
      <div className="space-y-5">
        {!sso.data ? (
          <Panel title={t("Single sign-on")}>
            <Pending error={sso.error} onRetry={sso.reload} what={t("single sign-on settings")} />
          </Panel>
        ) : (
          <SsoForm initial={sso.data} onSaved={(c) => sso.mutate(() => c)} />
        )}
        <DuoPanel />
        {!data ? (
          <Panel>
            <Pending error={error} onRetry={reload} what={t("integrations")} />
          </Panel>
        ) : (
          <WebhookForm initial={data} onSaved={(c) => mutate(() => c)} />
        )}
        <ScimPanel />
        <EventsApiPanel />
      </div>
    </>
  );
}

type TestResult = { ok: true; issuer: string; authorizationEndpoint: string } | { ok: false; message: string };

function SsoForm({ initial, onSaved }: { initial: Sso; onSaved: (s: Sso) => void }) {
  const me = useMe();
  const canEdit = me.role === "owner";
  const [enabled, setEnabled] = useState(initial.enabled);
  const [issuer, setIssuer] = useState(initial.issuer);
  const [clientId, setClientId] = useState(initial.clientId);
  const [secret, setSecret] = useState("");
  const [buttonLabel, setButtonLabel] = useState(initial.buttonLabel);
  const [enforce, setEnforce] = useState(initial.enforce);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const issuerChanged = issuer.trim().replace(/\/$/, "") !== initial.issuer;
  const dirty = enabled !== initial.enabled || issuerChanged || clientId.trim() !== initial.clientId || !!secret || buttonLabel.trim() !== initial.buttonLabel || enforce !== initial.enforce;
  const issuerOk = !issuer.trim() || /^https?:\/\/\S+$/i.test(issuer.trim());

  const save = async () => {
    if (!canEdit || !dirty || saving) return;
    if (!issuerOk) return setError(t("Enter the issuer URL, starting with https://"));
    if (enabled && (!issuer.trim() || !clientId.trim())) return setError(t("Add the issuer URL and client ID before turning on single sign-on."));
    setSaving(true);
    setError(null);
    try {
      const next = await api.updateSso({ enabled, issuer: issuer.trim(), clientId: clientId.trim(), buttonLabel: buttonLabel.trim(), enforce, ...(secret ? { clientSecret: secret } : {}) });
      onSaved(next);
      setEnabled(next.enabled);
      setIssuer(next.issuer);
      setClientId(next.clientId);
      setButtonLabel(next.buttonLabel);
      setEnforce(next.enforce);
      setSecret("");
      if (issuerChanged) setTest(null);
      toast(t("Single sign-on settings saved"));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    try {
      const r = await api.testSso();
      setTest({ ok: true, issuer: r.issuer, authorizationEndpoint: r.authorizationEndpoint });
    } catch (err) {
      setTest({ ok: false, message: errorMessage(err) });
    } finally {
      setTesting(false);
    }
  };

  return (
    <Panel
      title={
        <h2 className="flex items-center gap-2 text-[14px] font-semibold">
          <KeySquare size={16} className="text-fg2" /> {" "}{t("Single sign-on (OpenID Connect)")}
        </h2>
      }
      description={t("Let people sign in with your identity provider instead of an account password.")}
      actions={initial.enabled ? <Badge tone="success">{t("On")}</Badge> : <Badge>{t("Off")}</Badge>}
    >
      <div className="space-y-5">
        <div className="-mx-4 -mt-4 border-b border-line">
          <SettingRow
            title={t("Turn on single sign-on")}
            description={t("Adds a “{label}” button to the sign-in page and lets people you invite join with SSO. Vaults stay end-to-end encrypted: each new device is approved from one the person already uses, or by an administrator with the recovery key.", { label: buttonLabel.trim() || t("Sign in with SSO") })}
          >
            <Toggle checked={enabled} disabled={!canEdit} onChange={setEnabled} label={t("Turn on single sign-on")} />
          </SettingRow>
          <SettingRow title={t("Require SSO for new members")} description={t("People you invite must join with single sign-on. They won't create an account password or Secret Key.")}>
            <Toggle checked={enforce} disabled={!canEdit} onChange={setEnforce} label={t("Require SSO for new members")} />
          </SettingRow>
        </div>

        {!canEdit && (
          <Callout tone="neutral" icon={Info}>
            {t("Only owners can change single sign-on. You can still copy the redirect URI and test the connection.")}
          </Callout>
        )}

        <Field label={t("Issuer URL")} htmlFor="sso-issuer" hint={t("Your identity provider's issuer. OpenPassword reads its settings from /.well-known/openid-configuration.")}>
          <Input
            id="sso-issuer"
            type="url"
            inputMode="url"
            placeholder="https://login.example.com"
            value={issuer}
            invalid={!issuerOk}
            disabled={!canEdit}
            onChange={(e) => setIssuer(e.target.value)}
            onKeyDown={onEnter(save)}
            className="font-mono text-[13px]"
          />
        </Field>

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("Client ID")} htmlFor="sso-client-id">
            <Input id="sso-client-id" value={clientId} disabled={!canEdit} onChange={(e) => setClientId(e.target.value)} onKeyDown={onEnter(save)} className="font-mono text-[13px]" autoComplete="off" />
          </Field>
          <Field
            label={
              <span className="flex items-center gap-1.5">
                {t("Client secret")}{" "} {initial.hasClientSecret && <Badge tone="success">{t("Saved")}</Badge>}
              </span>
            }
            htmlFor="sso-client-secret"
            hint={initial.hasClientSecret ? t("Stored encrypted and never shown again. Enter a new one to replace it.") : t("Stored encrypted and never shown again.")}
          >
            <Input
              id="sso-client-secret"
              type="password"
              value={secret}
              disabled={!canEdit}
              autoComplete="new-password"
              placeholder={initial.hasClientSecret ? "••••••••••••" : t("Client secret")}
              onChange={(e) => setSecret(e.target.value)}
              onKeyDown={onEnter(save)}
              className="font-mono text-[13px]"
            />
          </Field>
        </div>

        <Field label={t("Button label")} htmlFor="sso-label" hint={t("Shown on the sign-in page, for example “Sign in with Okta”.")}>
          <Input id="sso-label" maxLength={40} value={buttonLabel} disabled={!canEdit} placeholder={t("Sign in with SSO")} onChange={(e) => setButtonLabel(e.target.value)} onKeyDown={onEnter(save)} />
        </Field>

        <Field label={t("Redirect URI")} hint={t("Register this as a sign-in redirect (callback) URI for the OpenPassword app in your identity provider.")}>
          <CopyField value={initial.redirectUri} label={t("redirect URI")} />
        </Field>

        {test &&
          (test.ok ? (
            <Callout tone="success" icon={CircleCheck}>
              {rich(t("<b>Connected to {issuer}.</b> People will be sent to <span>{authorizationEndpoint}</span> to sign in."), { b: (c) => <b>{c}</b>, span: (c) => <span className="break-all font-mono text-[12px]">{c}</span> }, { issuer: test.issuer, authorizationEndpoint: test.authorizationEndpoint })}
            </Callout>
          ) : (
            <Callout tone="danger" icon={TriangleAlert}>
              <b>{t("Couldn't reach your identity provider.")}</b> {test.message}
            </Callout>
          ))}

        {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}

        <div className="flex flex-wrap items-center justify-end gap-2">
          <span className="mr-auto text-[12px] text-fg3">{issuerChanged && initial.issuer ? t("Save before testing the new issuer URL.") : null}</span>
          <Button
            type="button"
            icon={<PlugZap size={14} />}
            loading={testing}
            disabled={!initial.issuer || issuerChanged}
            title={!initial.issuer ? t("Save an issuer URL first") : undefined}
            onClick={runTest}
          >
            {t("Test connection")}
          </Button>
          {canEdit && (
            <Button variant="primary" loading={saving} disabled={!dirty} onClick={save}>
              {t("Save")}
            </Button>
          )}
        </div>
      </div>
    </Panel>
  );
}

function WebhookForm({ initial, onSaved }: { initial: Config; onSaved: (c: Config) => void }) {
  const [url, setUrl] = useState(initial.webhookUrl);
  const [mode, setMode] = useState<"all" | "some">(initial.webhookEvents.length ? "some" : "all");
  const [events, setEvents] = useState<string[]>(initial.webhookEvents);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const chosen = mode === "all" ? [] : events;
  const key = (l: string[]) => [...l].sort().join("|");
  const dirty = url.trim() !== initial.webhookUrl || key(chosen) !== key(initial.webhookEvents);
  const urlOk = !url.trim() || /^https?:\/\/\S+$/i.test(url.trim());
  const enabled = !!initial.webhookUrl;

  const save = async (next: Config) => {
    setSaving(true);
    setError(null);
    try {
      const saved = await api.updateIntegrations(next);
      onSaved(saved);
      setUrl(saved.webhookUrl);
      setEvents(saved.webhookEvents);
      setMode(saved.webhookEvents.length ? "some" : "all");
      toast(saved.webhookUrl ? t("Webhook saved") : t("Webhook turned off"));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      toastError(e);
    } finally {
      setSaving(false);
    }
  };

  const submit = () => {
    if (!dirty || saving) return;
    if (!urlOk) return setError(t("Enter a URL that starts with https:// or http://"));
    if (mode === "some" && !events.length) return setError(t("Choose at least one kind of event, or send all events."));
    void save({ webhookUrl: url.trim(), webhookEvents: chosen });
  };

  const turnOff = async () => {
    const ok = await confirmDialog({ title: t("Turn off the activity webhook?"), message: t("Activity will no longer be sent to this URL."), confirmLabel: t("Turn off"), danger: true });
    if (ok) void save({ webhookUrl: "", webhookEvents: [] });
  };

  const toggle = (prefix: string, on: boolean) => setEvents((list) => (on ? [...list, prefix] : list.filter((p) => p !== prefix)));

  return (
    <div className="space-y-5">
      <Panel
        title={
          <h2 className="flex items-center gap-2 text-[14px] font-semibold">
            <Webhook size={16} className="text-fg2" /> {" "}{t("Activity webhook")}
          </h2>
        }
        description={t("Stream your account's activity to a SIEM, chat bot or your own service as it happens.")}
        actions={enabled ? <Badge tone="success">{t("On")}</Badge> : <Badge>{t("Off")}</Badge>}
      >
        <div className="space-y-5">
          <Field label={t("Endpoint URL")} htmlFor="webhook-url" hint={t("OpenPassword sends a POST request with a JSON body for each matching event. Leave empty to turn the webhook off.")}>
            <Input
              id="webhook-url"
              type="url"
              inputMode="url"
              placeholder="https://example.com/hooks/openpassword"
              value={url}
              invalid={!urlOk}
              onChange={(e) => setUrl(e.target.value)}
              onKeyDown={onEnter(submit)}
              className="font-mono text-[13px]"
            />
          </Field>

          <div>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="text-[12.5px] font-medium text-fg2">{t("Events to send")}</span>
              <SegmentedControl
                value={mode}
                onChange={setMode}
                options={[
                  { value: "all", label: t("All events") },
                  { value: "some", label: t("Only selected") },
                ]}
              />
            </div>
            <div className={cx("grid gap-px overflow-hidden rounded-lg bg-line ring-1 ring-line sm:grid-cols-2", mode === "all" && "opacity-60")}>
              {EVENTS.map((ev) => {
                const on = mode === "all" || events.includes(ev.prefix);
                return (
                  <label key={ev.prefix} className={cx("flex items-start gap-3 bg-pane px-3 py-2.5", mode === "some" && "hover:bg-hover")}>
                    <span className="pt-0.5">
                      <Checkbox checked={on} disabled={mode === "all"} onChange={(v) => toggle(ev.prefix, v)} label={t(ev.label)} />
                    </span>
                    <span className="min-w-0">
                      <span className="block text-[13px] font-medium">{t(ev.label)}</span>
                      <span className="block truncate font-mono text-[11px] text-fg3" title={ev.examples}>
                        {ev.examples}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}

          <div className="flex flex-wrap items-center justify-end gap-2">
            {enabled && (
              <Button type="button" variant="ghost" className="mr-auto text-danger" onClick={turnOff} disabled={saving}>
                {t("Turn off webhook")}
              </Button>
            )}
            <Button variant="primary" loading={saving} disabled={!dirty} onClick={submit}>
              {t("Save")}
            </Button>
          </div>
        </div>
      </Panel>

      <Panel title={t("Payload")} description={t("Each event is delivered once, as it's logged.")}>
        <pre className="overflow-x-auto rounded-lg bg-input p-4 font-mono text-[12px] leading-relaxed text-fg ring-1 ring-line">{SAMPLE}</pre>
        <ul className="mt-4 list-disc space-y-1.5 pl-5 text-[13px] leading-relaxed text-fg2">
          <li>
            {rich(t("<code>action</code> is the event name (e.g. <code2>item.share</code2>, <code3>member.confirm</code3>). <code4>userId</code4> is who did it, or <code5>null</code5> for events like a shared link being viewed."), { code: (c) => <code className="font-mono text-[12px] text-fg">{c}</code>, code2: (c) => <code className="font-mono text-[12px] text-fg">{c}</code>, code3: (c) => <code className="font-mono text-[12px] text-fg">{c}</code>, code4: (c) => <code className="font-mono text-[12px] text-fg">{c}</code>, code5: (c) => <code className="font-mono text-[12px] text-fg">{c}</code> })}
          </li>
          <li>
            {rich(t("<code>details</code> varies by action — it never includes item contents or vault names, which stay end-to-end encrypted."), { code: (c) => <code className="font-mono text-[12px] text-fg">{c}</code> })}
          </li>
          <li>{t("Deliveries time out after 5 seconds and aren't retried. Use the activity log as the source of truth.")}</li>
          <li>{t("Requests aren't signed. Put a long, random secret in the URL path or query and check it on your server.")}</li>
        </ul>
      </Panel>

      <Callout tone="neutral" icon={Info}>
        {rich(t("Saving the webhook logs an <code>integration.update</code> event, which is delivered to the new URL if it matches your event selection — a quick way to test your endpoint."), { code: (c) => <code className="font-mono text-[12px]">{c}</code> })}
      </Callout>
    </div>
  );
}
