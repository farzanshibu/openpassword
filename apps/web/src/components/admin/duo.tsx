"use client";
import { useState } from "react";
import { PlugZap, ShieldCheck } from "lucide-react";
import { Button, Input } from "@/components/ui";
import { confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { api } from "@/lib/client";
import { useLoad, useMe } from "./data";
import { Badge, CopyField, Field, Panel, Pending } from "./kit";
import { t } from "@openpassword/core";

const load = () => api.duoConfig();
type Duo = Awaited<ReturnType<typeof load>>;

/** Integrations: Duo Universal Prompt as everyone's second factor. */
export function DuoPanel() {
  const duo = useLoad(load);
  return (
    <Panel title="Duo">
      {duo.data ? <DuoForm cfg={duo.data} onSaved={(d) => duo.mutate(() => d)} /> : <Pending error={duo.error} onRetry={duo.reload} what={t("Duo settings")} />}
    </Panel>
  );
}

function DuoForm({ cfg, onSaved }: { cfg: Duo; onSaved: (d: Duo) => void }) {
  const owner = useMe().role === "owner";
  const [apiHost, setApiHost] = useState(cfg.apiHost);
  const [clientId, setClientId] = useState(cfg.clientId);
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const complete = !!apiHost.trim() && !!clientId.trim() && (!!secret.trim() || !!cfg.hasClientSecret);

  const save = async (enabled: boolean) => {
    if (enabled && !cfg.enabled) {
      const ok = await confirmDialog({
        title: t("Require Duo at sign-in?"),
        message: t("Everyone who signs in with an account password, including you, confirms with Duo. It replaces authenticator apps, security keys and two-factor recovery codes while it's on. Make sure your Duo usernames are people's email addresses."),
        confirmLabel: t("Turn On Duo"),
      });
      if (!ok) return;
    }
    setBusy(true);
    try {
      const next = await api.updateDuoConfig({ enabled, apiHost: apiHost.trim(), clientId: clientId.trim(), ...(secret.trim() ? { clientSecret: secret.trim() } : {}) });
      setSecret("");
      onSaved(next);
      toast(enabled !== cfg.enabled ? (enabled ? t("Duo is on") : t("Duo is off")) : t("Duo settings saved"));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  const test = async () => {
    setBusy(true);
    try {
      await api.testDuo();
      toast(t("Duo answered: the settings work"));
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-4">
        <p className="text-[12.5px] leading-relaxed text-fg2">{t("Two-factor authentication with Duo's Universal Prompt. In the Duo Admin Panel, protect a “Web SDK” application and copy its details here.")}</p>
        <Badge tone={cfg.enabled ? "success" : "neutral"}>{cfg.enabled ? t("On") : t("Off")}</Badge>
      </div>
      {cfg.redirectUri && (
        <Field label={t("Redirect address (Duo asks your browser to return here)")}>
          <CopyField value={cfg.redirectUri} label={t("redirect address")} />
        </Field>
      )}
      <Field label={t("API hostname")}>
        <Input value={apiHost} onChange={(e) => setApiHost(e.target.value)} placeholder="api-xxxxxxxx.duosecurity.com" disabled={!owner} />
      </Field>
      <Field label={t("Client ID")}>
        <Input value={clientId} onChange={(e) => setClientId(e.target.value)} autoComplete="off" disabled={!owner} />
      </Field>
      <Field label={t("Client secret")}>
        <Input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" placeholder={cfg.hasClientSecret ? t("Saved (enter a new one to replace it)") : ""} disabled={!owner} />
      </Field>
      {!owner && <p className="text-[12.5px] text-fg2">{t("Only owners can change Duo.")}</p>}
      <div className="flex flex-wrap items-center gap-2">
        {cfg.enabled ? (
          <>
            <Button variant="primary" loading={busy} disabled={!owner || !complete} onClick={() => save(true)}>
              {t("Save")}
            </Button>
            <Button disabled={!owner || busy} onClick={() => save(false)}>
              {t("Turn Off")}
            </Button>
          </>
        ) : (
          <>
            <Button variant="primary" icon={<ShieldCheck size={14} />} loading={busy} disabled={!owner || !complete} onClick={() => save(true)}>
              {t("Turn On Duo")}
            </Button>
            <Button disabled={!owner || busy} onClick={() => save(false)}>
              {t("Save")}
            </Button>
          </>
        )}
        {cfg.hasClientSecret && (
          <Button icon={<PlugZap size={14} />} disabled={busy} onClick={test}>
            {t("Test Connection")}
          </Button>
        )}
      </div>
    </div>
  );
}
