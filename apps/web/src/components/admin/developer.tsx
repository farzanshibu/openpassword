"use client";
import { useState } from "react";
import { Bot, Check, Copy, KeyRound, Plus, ShieldAlert, Trash2, Vault as VaultGlyph } from "lucide-react";
import {
  DEFAULT_GENERATOR,
  createAccountMaterial,
  generatePassword,
  generateSecretKey,
  randomInt,
  toB64Url,
  utf8,
  type ServiceAccountInfo,
  type VaultPermission,
  tn,
} from "@openpassword/core";
import { Button, IconButton, Input, SegmentedControl } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { VaultIcon } from "@/components/icons/vault-icon";
import { api } from "@/lib/client";
import { copyText } from "@/lib/clipboard";
import { grantVault, useVault } from "@/lib/vault";
import { fmtDate, fullTime, relTime, useLoad, useNow } from "./data";
import { Callout, Checkbox, EmptyState, Field, LinkButton, PageHeader, Panel, Pending, Table, Td, Th, Tr, errorMessage, onEnter } from "./kit";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

const loadServiceAccounts = () => api.serviceAccounts();

export function DeveloperPage() {
  const { data, error, reload, mutate } = useLoad(loadServiceAccounts);
  const now = useNow();
  const [creating, setCreating] = useState(false);

  const remove = async (sa: ServiceAccountInfo) => {
    const ok = await confirmDialog({
      title: t("Delete {name}?", { name: sa.name }),
      message: t("Its token stops working immediately and it loses access to every vault. Anything using the token will fail. This can't be undone."),
      confirmLabel: t("Delete service account"),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.deleteServiceAccount(sa.id);
      mutate((l) => l.filter((x) => x.id !== sa.id));
      toast(t("Deleted {name}", { name: sa.name }));
    } catch (e) {
      toastError(e);
    }
  };

  return (
    <>
      <PageHeader
        title={t("Developer")}
        description={t("Service accounts let scripts, CI pipelines and other automation read and write items in the vaults you choose, without using a person's account.")}
        actions={
          <Button variant="primary" icon={<Plus size={15} />} onClick={() => setCreating(true)}>
            {t("New service account")}
          </Button>
        }
      />

      <div className="space-y-5">
        <Panel flush title={t("Service accounts")}>
          {!data ? (
            <Pending error={error} onRetry={reload} what={t("service accounts")} />
          ) : data.length === 0 ? (
            <EmptyState icon={Bot} title={t("No service accounts yet")} action={<Button onClick={() => setCreating(true)}>{t("New service account")}</Button>}>
              {t("Create one for each tool or pipeline that needs secrets, and give it access to only the vaults it needs.")}
            </EmptyState>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>{t("Name")}</Th>
                  <Th align="right">{t("Vaults")}</Th>
                  <Th className="hidden sm:table-cell">{t("Created")}</Th>
                  <Th className="hidden md:table-cell">{t("Last used")}</Th>
                  <Th>
                    <span className="sr-only">{t("Actions")}</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {data.map((sa) => (
                  <Tr key={sa.id}>
                    <Td className="max-w-[340px]">
                      <div className="flex items-center gap-3">
                        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-card text-fg2 ring-1 ring-line">
                          <Bot size={16} />
                        </span>
                        <div className="min-w-0">
                          <div className="truncate font-medium">{sa.name}</div>
                          <div className="truncate font-mono text-[11.5px] text-fg3">{sa.email}</div>
                        </div>
                      </div>
                    </Td>
                    <Td align="right">{sa.vaults}</Td>
                    <Td className="hidden whitespace-nowrap text-fg2 sm:table-cell">
                      <span title={fullTime(sa.createdAt)}>{fmtDate(sa.createdAt, now)}</span>
                    </Td>
                    <Td className="hidden whitespace-nowrap text-fg2 md:table-cell">
                      <span title={sa.lastAuthAt ? fullTime(sa.lastAuthAt) : undefined}>{relTime(sa.lastAuthAt, now)}</span>
                    </Td>
                    <Td align="right" className="w-px">
                      <IconButton label={t("Delete {name}", { name: sa.name })} onClick={() => remove(sa)} className="hover:text-danger">
                        <Trash2 size={15} />
                      </IconButton>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </Panel>

        <Panel title={t("How service account tokens work")}>
          <ul className="list-disc space-y-1.5 pl-5 text-[13px] leading-relaxed text-fg2">
            <li>
              {t("The token holds this server's address and the service account's sign-in details, including its Secret Key and password. Treat it like a password and keep it in your CI's secret store or a secrets manager.")}
            </li>
            <li>{t("Its keys are created here in your browser. The server never sees the token, so it can't be shown again or recovered — only replaced.")}</li>
            <li>{t("A service account can only decrypt the vaults it's been given. Change its access from the vault's page in Vaults.")}</li>
            <li>{t("To rotate a token, create a new service account, switch your tools over, then delete the old one.")}</li>
            <li>
              {rich(t("With the <code>opw</code> command-line tool, put the token in the <code2>OPENPASSWORD_SERVICE_ACCOUNT_TOKEN</code2> environment variable; then <code3>opw read opw://Vault/Item/field</code3>, <code4>opw inject</code4> and <code5>opw run -- your-command</code5> work without signing in."), { code: (c) => <code className="font-mono text-[12px]">{c}</code>, code2: (c) => <code className="font-mono text-[12px]">{c}</code>, code3: (c) => <code className="font-mono text-[12px]">{c}</code>, code4: (c) => <code className="font-mono text-[12px]">{c}</code>, code5: (c) => <code className="font-mono text-[12px]">{c}</code> })}
            </li>
          </ul>
          <div className="mt-4">
            <LinkButton href="/admin/vaults" size="sm">
              <VaultGlyph size={14} /> {" "}{t("Manage vault access")}
            </LinkButton>
          </div>
        </Panel>
      </div>

      {creating && (
        <CreateServiceAccount
          onClose={() => setCreating(false)}
          onCreated={(sa) => mutate((l) => [sa, ...l.filter((x) => x.id !== sa.id)])}
        />
      )}
    </>
  );
}

const ALPHANUM = "abcdefghijklmnopqrstuvwxyz0123456789";

function serviceEmail(name: string) {
  const slug =
    name
      .toLowerCase()
      .normalize("NFKD")
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 24)
      .replace(/-+$/, "") || "account";
  const suffix = Array.from({ length: 6 }, () => ALPHANUM[randomInt(ALPHANUM.length)]).join("");
  return `svc-${slug}-${suffix}@service.openpassword.local`;
}

function CreateServiceAccount({ onClose, onCreated }: { onClose: () => void; onCreated: (sa: ServiceAccountInfo) => void }) {
  const vaults = useVault((s) => s.vaults).filter((v) => v.type !== "personal" && v.permission === "manage");
  const [name, setName] = useState("");
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [permission, setPermission] = useState<Extract<VaultPermission, "view" | "edit">>("view");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ name: string; token: string; failed: string[] } | null>(null);
  const [copied, setCopied] = useState(false);

  const toggle = (id: string, on: boolean) =>
    setPicked((s) => {
      const n = new Set(s);
      if (on) n.add(id);
      else n.delete(id);
      return n;
    });

  const submit = async () => {
    if (!name.trim() || picked.size === 0 || busy) return;
    setError(null);
    try {
      setBusy(t("Creating keys…"));
      const email = serviceEmail(name);
      const secretKey = generateSecretKey();
      const password = generatePassword({ ...DEFAULT_GENERATOR, mode: "random", length: 40, digits: true, symbols: true });
      // Same material as a sign-up: the server stores an SRP verifier, never anything it could sign in with.
      const m = await createAccountMaterial(email, password, secretKey);
      const keyset = m.keyset;

      setBusy(t("Creating service account…"));
      const created = await api.createServiceAccount({ name: name.trim(), email, salt: m.salt, iterations: m.iterations, verifier: m.verifier, keyset });

      setBusy(t("Sharing vaults…"));
      const failed: string[] = [];
      let granted = 0;
      for (const v of vaults.filter((x) => picked.has(x.id))) {
        try {
          await grantVault(v.id, { id: created.id, publicKey: keyset.publicKey }, permission);
          granted++;
        } catch {
          failed.push(v.name);
        }
      }
      const token = "opw_sa_" + toB64Url(utf8(JSON.stringify({ v: 1, url: window.location.origin, email, secretKey, password })));
      setResult({ name: created.name, token, failed });
      onCreated({ ...created, vaults: granted });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const copy = async () => {
    if (!result) return;
    await copyText(result.token, t("Token copied"), { sensitive: true });
    setCopied(true);
  };

  const done = async () => {
    if (!copied) {
      const ok = await confirmDialog({
        title: t("Close without copying the token?"),
        message: t("You won't be able to see this token again. If you lose it, delete the service account and create a new one."),
        confirmLabel: t("Close"),
        danger: true,
      });
      if (!ok) return;
    }
    onClose();
  };

  if (result) {
    return (
      <Modal
        open
        onClose={done}
        dismissable={false}
        title={t("Save your service account token")}
        width={560}
        footer={
          <Button variant="primary" onClick={done}>
            {t("Done")}
          </Button>
        }
      >
        <div className="space-y-4 p-5">
          <p className="text-[13.5px] leading-relaxed text-fg2">
            {rich(t("<b>{name}</b> is ready. Copy its token now and store it somewhere safe."), { b: (c) => <b className="text-fg">{c}</b> }, { name: result.name })}
          </p>
          <div className="relative rounded-lg bg-input p-3 pr-12 ring-1 ring-line">
            <code className="block max-h-32 overflow-y-auto break-all font-mono text-[12px] leading-relaxed text-fg">{result.token}</code>
            <IconButton label={t("Copy token")} className="absolute right-2 top-2" onClick={copy}>
              {copied ? <Check size={15} className="text-success" /> : <Copy size={15} />}
            </IconButton>
          </div>
          <Button variant="primary" className="w-full" icon={copied ? <Check size={14} /> : <Copy size={14} />} onClick={copy}>
            {copied ? t("Copied") : t("Copy token")}
          </Button>
          <p className="text-[12.5px] leading-relaxed text-fg2">
            {rich(t("To use it with the <code>opw</code> command-line tool, set it as <code2>OPENPASSWORD_SERVICE_ACCOUNT_TOKEN</code2> in your CI's secret store, then read secrets with <code3>opw read opw://Vault/Item/field</code3>."), { code: (c) => <code className="font-mono text-[12px]">{c}</code>, code2: (c) => <code className="font-mono text-[12px]">{c}</code>, code3: (c) => <code className="font-mono text-[12px]">{c}</code> })}
          </p>
          <Callout tone="danger" icon={ShieldAlert}>
            {rich(permission === "edit" ? t("<b>This is the only time the token is shown.</b> OpenPassword can't recover it. Anyone who has it can read and change the items in the vaults you chose.") : t("<b>This is the only time the token is shown.</b> OpenPassword can't recover it. Anyone who has it can read the items in the vaults you chose."), { b: (c) => <b>{c}</b> })}
          </Callout>
          {result.failed.length > 0 && (
            <Callout tone="warn" icon={VaultGlyph}>
              {t("Couldn't share these vaults with the service account: {names}. Add it from each vault's page in Vaults.", { names: result.failed.join(", ") })}
            </Callout>
          )}
        </div>
      </Modal>
    );
  }

  return (
    <Modal open onClose={onClose} dismissable={!busy} title={t("New service account")} width={540}>
      <div className="space-y-4 p-5">
        <Field label={t("Name")} htmlFor="sa-name" hint={t("Describe what will use it, like “Deploy pipeline” or “Backup script”.")}>
          <Input id="sa-name" autoFocus required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} onKeyDown={onEnter(submit)} placeholder={t("e.g. Deploy pipeline")} disabled={!!busy} />
        </Field>

        <div>
          <div className="mb-1.5 text-[12.5px] font-medium text-fg2">{t("Vaults it can access")}</div>
          {vaults.length === 0 ? (
            <div className="rounded-lg px-4 py-5 text-center text-[13px] text-fg2 ring-1 ring-line">
              {t("You don't manage any shared vaults yet.")}{" "}
              <LinkButton href="/admin/vaults" size="sm" className="ml-1">
                {t("Create a vault")}
              </LinkButton>
            </div>
          ) : (
            <ul className="max-h-56 overflow-y-auto rounded-lg ring-1 ring-line">
              {vaults.map((v) => (
                <li key={v.id}>
                  <label className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0 hover:bg-hover">
                    <Checkbox checked={picked.has(v.id)} onChange={(on) => toggle(v.id, on)} disabled={!!busy} label={v.name} />
                    <VaultIcon icon={v.icon} color={v.color} size={24} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] font-medium">{v.name}</span>
                      <span className="block text-[11.5px] text-fg3">{tn("{count} person with access", "{count} people with access", v.memberCount)}</span>
                    </span>
                  </label>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-1.5 text-[12px] text-fg3">{t("Only vaults you can manage are listed.")}</p>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-[12.5px] font-medium text-fg2">{t("Permissions")}</div>
            <div className="text-[12px] text-fg3">{permission === "view" ? t("Read items only.") : t("Read, create, edit and delete items.")}</div>
          </div>
          <SegmentedControl
            value={permission}
            onChange={setPermission}
            options={[
              { value: "view", label: t("Read only") },
              { value: "edit", label: t("Read & write") },
            ]}
          />
        </div>

        {error && <p className="rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">{error}</p>}

        <div className="flex items-center justify-end gap-2 pt-1">
          {busy && (
            <span className="mr-auto flex items-center gap-1.5 text-[12.5px] text-fg2">
              <KeyRound size={13} /> {busy}
            </span>
          )}
          <Button type="button" onClick={onClose} disabled={!!busy}>
            {t("Cancel")}
          </Button>
          <Button variant="primary" loading={!!busy} disabled={!name.trim() || picked.size === 0} onClick={submit}>
            {t("Create service account")}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
