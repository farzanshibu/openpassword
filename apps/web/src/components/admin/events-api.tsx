"use client";
import { useState } from "react";
import { Activity, Ban, KeyRound, Plus } from "lucide-react";
import { API_SCOPE_LABEL, EVENT_STREAMS, USERS_API_SCOPES, type ApiTokenScope, type EventTokenInfo } from "@openpassword/core";
import { Button, Input } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { fmtDate, fullTime, relTime, useLoad, useNow } from "./data";
import { Badge, Callout, Checkbox, CopyField, EmptyState, Field, Panel, Pending, Select } from "./kit";
import { msg, t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { inSentence } from "@/lib/locale";

/**
 * Admin console → Integrations → Events and Users API: tokens for SIEM tools (Splunk, Elastic, Sentinel…) to read
 * sign-in attempts, item usage and the activity log, and for scripts that list, suspend and reactivate people. Each
 * token is limited to some scopes, expires (or not), can be revoked, and is shown once (the server stores its hash).
 * Docs: docs/events-api.md, docs/users-api.md.
 */

const loadTokens = () => api.eventTokens();

const scopeList = (scopes: ApiTokenScope[]) => scopes.map((s) => t(API_SCOPE_LABEL[s])).join(", ");
const isUsersScope = (s: ApiTokenScope) => (USERS_API_SCOPES as readonly string[]).includes(s);
const examplePath = (s: ApiTokenScope) => (isUsersScope(s) ? "/api/users" : `/api/events/${s}`);

const EXPIRY: { value: string; label: string; days: number | null }[] = [
  { value: "30", label: msg("30 days"), days: 30 },
  { value: "90", label: msg("90 days"), days: 90 },
  { value: "180", label: msg("180 days"), days: 180 },
  { value: "365", label: msg("1 year"), days: 365 },
  { value: "never", label: msg("Never"), days: null },
];

function status(t_: EventTokenInfo, now: number): { label: string; tone: "success" | "warn" | "danger" | "neutral" } {
  if (t_.revokedAt) return { label: t("Revoked"), tone: "neutral" };
  if (t_.expiresAt && t_.expiresAt <= now) return { label: t("Expired"), tone: "danger" };
  if (t_.expiresAt && t_.expiresAt - now < 14 * 864e5) return { label: t("Expires soon"), tone: "warn" };
  return { label: t("Active"), tone: "success" };
}

export function EventsApiPanel() {
  const tokens = useLoad(loadTokens);
  const now = useNow();
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<(EventTokenInfo & { token: string }) | null>(null);
  const base = typeof window === "undefined" ? "" : window.location.origin;

  const revoke = async (t_: EventTokenInfo) => {
    if (!(await confirmDialog({ title: t("Revoke “{name}”?", { name: t_.name }), message: t("Tools and scripts using this token stop working at once. This can't be undone."), confirmLabel: t("Revoke"), danger: true }))) return;
    try {
      await api.revokeEventToken(t_.id);
      tokens.mutate((l) => l.map((x) => (x.id === t_.id ? { ...x, revokedAt: Date.now() } : x)));
      toast(t("Token revoked"));
    } catch (e) {
      toastError(e);
    }
  };

  return (
    <Panel
      flush
      title={
        <div className="flex items-center gap-2 text-[14px] font-semibold">
          <Activity size={16} className="text-fg2" /> {" "}{t("Events and Users API")}
        </div>
      }
      description={t("Tokens for tools that read sign-in attempts, item usage and the activity log, and for scripts that manage users.")}
      actions={
        <Button size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setCreating(true)}>
          {t("New Token")}
        </Button>
      }
    >
      {!tokens.data ? (
        <Pending error={tokens.error} onRetry={tokens.reload} what={t("API tokens")} />
      ) : tokens.data.length === 0 ? (
        <EmptyState icon={KeyRound} title={t("No tokens yet")}>
          {t("Create a token for each tool or script, with only what it needs.")}
        </EmptyState>
      ) : (
        <ul>
          {tokens.data.map((t_) => {
            const st = status(t_, now);
            return (
              <li key={t_.id} className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-2.5 last:border-b-0">
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-card text-fg2 ring-1 ring-line">
                  <KeyRound size={14} />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 truncate text-[13px] font-medium">
                    {t_.name} <Badge tone={st.tone}>{t(st.label)}</Badge>
                  </div>
                  <div className="truncate text-[11.5px] text-fg2">
                    {scopeList(t_.scopes)} · {t_.createdBy ? t("created {date} by {name}", { date: fmtDate(t_.createdAt, now), name: t_.createdBy }) : t("created {date}", { date: fmtDate(t_.createdAt, now) })} ·{" "}
                      {t_.expiresAt ? (t_.expiresAt > now ? t("expires {date}", { date: fmtDate(t_.expiresAt, now) }) : t("expired {date}", { date: fmtDate(t_.expiresAt, now) })) : t("never expires")} ·{" "}
                      <span title={t_.lastUsedAt ? fullTime(t_.lastUsedAt) : undefined}>{t("last used {when}", { when: inSentence(relTime(t_.lastUsedAt, now)) })}</span>
                  </div>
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
      <div className="border-t border-line px-4 py-3 text-[12px] leading-relaxed text-fg2">
        {rich(t("<code>GET {base}/api/events/<stream></code> with <code2>Authorization: Bearer <token></code2>, where the stream is"), { code: (c) => <code className="font-mono">{c}</code>, code2: (c) => <code className="font-mono">{c}</code> }, { base })}{" "}
        {EVENT_STREAMS.map((s, i) => (
          <span key={s}>
            <code className="font-mono">{s}</code>
            {i < EVENT_STREAMS.length - 1 ? ", " : ""}
          </span>
        ))}
        {rich(t(". Responses are <code>{ items, cursor, has_more }</code>: pass <code2>?cursor=</code2> back to get newer events. Item titles and vault names are end-to-end encrypted, so events carry ids only."), { code: (c) => <code className="font-mono">{c}</code>, code2: (c) => <code className="font-mono">{c}</code> })}
        <p className="mt-1.5">
          {rich(t("Users API: <code>GET {base}/api/users</code> lists people, and <code2>POST {base}/api/users/<id>/suspend</code2> or <code3>/reactivate</code3> changes them. Owners are never affected."), { code: (c) => <code className="break-all font-mono">{c}</code>, code2: (c) => <code className="break-all font-mono">{c}</code>, code3: (c) => <code className="font-mono">{c}</code> }, { base })}
        </p>
      </div>
      {creating && (
        <CreateTokenModal
          onClose={() => setCreating(false)}
          onCreated={(t_) => {
            setCreating(false);
            setCreated(t_);
            tokens.mutate((l) => [t_, ...l]);
          }}
        />
      )}
      {created && (
        <Modal
          open
          onClose={() => setCreated(null)}
          title={t("Token created")}
          width={520}
          footer={
            <Button variant="primary" onClick={() => setCreated(null)}>
              {t("Done")}
            </Button>
          }
        >
          <div className="space-y-3 p-5">
            <Callout tone="warn" icon={KeyRound}>
              {rich(t("<b>Copy the token now.</b> It isn't shown again: OpenPassword only keeps a hash of it."), { b: (c) => <b>{c}</b> })}
            </Callout>
            <CopyField value={created.token} label={t("token")} sensitive />
            <p className="text-[12.5px] text-fg2">
              {created.expiresAt ? t("Allows: {list}. Expires {date}.", { list: scopeList(created.scopes), date: fullTime(created.expiresAt) }) : t("Allows: {list}. Doesn't expire.", { list: scopeList(created.scopes) })}
            </p>
            <CopyField value={`curl -H "Authorization: Bearer ${created.token}" ${base}${examplePath(created.scopes[0])}`} label={t("example request")} sensitive />
          </div>
        </Modal>
      )}
    </Panel>
  );
}

function CreateTokenModal({ onClose, onCreated }: { onClose: () => void; onCreated: (t_: EventTokenInfo & { token: string }) => void }) {
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiTokenScope[]>([]); // nothing until chosen: a token gets only what was asked for
  const [expiry, setExpiry] = useState("90");
  const [busy, setBusy] = useState(false);
  const create = async () => {
    setBusy(true);
    try {
      onCreated(await api.createEventToken({ name: name.trim(), scopes, expiresInDays: EXPIRY.find((e) => e.value === expiry)!.days }));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={t("New API token")}
      width={460}
      footer={
        <>
          <Button onClick={onClose}>{t("Cancel")}</Button>
          <Button variant="primary" loading={busy} disabled={!name.trim() || !scopes.length} onClick={create}>
            {t("Create Token")}
          </Button>
        </>
      }
    >
      <div className="space-y-4 p-5">
        <Field label={t("Name")} htmlFor="event-token-name" hint={t("Which tool uses it, e.g. “Splunk”.")}>
          <Input id="event-token-name" autoFocus value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
        </Field>
        {[
          { title: t("Events it can read"), group: EVENT_STREAMS as readonly ApiTokenScope[] },
          { title: t("Users it can manage"), group: USERS_API_SCOPES as readonly ApiTokenScope[] },
        ].map(({ title, group }) => (
          <fieldset key={title}>
            <legend className="mb-1.5 text-[12px] font-medium text-fg2">{title}</legend>
            <div className="space-y-2">
              {group.map((s) => (
                <label key={s} className="flex items-center gap-2.5 text-[13.5px]">
                  <Checkbox label={t(API_SCOPE_LABEL[s])} checked={scopes.includes(s)} onChange={(on) => setScopes((l) => (on ? [...l, s] : l.filter((x) => x !== s)))} />
                  {t(API_SCOPE_LABEL[s])}
                  <code className="font-mono text-[11.5px] text-fg3">{s}</code>
                </label>
              ))}
            </div>
          </fieldset>
        ))}
        <Field label={t("Expires after")} htmlFor="event-token-expiry">
          <Select id="event-token-expiry" value={expiry} onChange={(e) => setExpiry(e.target.value)}>
            {EXPIRY.map((e) => (
              <option key={e.value} value={e.value}>
                {t(e.label)}
              </option>
            ))}
          </Select>
        </Field>
      </div>
    </Modal>
  );
}
