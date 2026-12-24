"use client";
import { useState } from "react";
import { AlertTriangle, Download, FileJson, FileSpreadsheet, KeyRound, Lock } from "lucide-react";
import { ENCRYPTED_EXTENSION, createEncryptedExport, exportCsv, exportCxf, plainJsonExport, type ImportNote, tn } from "@openpassword/core";
import { Button, Input, Label, SelectMenu, cx } from "@/components/ui";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { promptDialog } from "@/components/ui/modal";
import { toast } from "@/components/ui/toast";
import { StrengthMeter } from "@/components/auth/strength-meter";
import { checkPassword, useVault } from "@/lib/vault";
import { gatherExport, itemsInScope, saveBytes, stamp, vaultsInScope } from "./data";
import { msg, t } from "@openpassword/core";

type Format = "openpassword" | "cxf" | "csv" | "json";

const FORMATS: { id: Format; name: string; icon: typeof Lock; encrypted: boolean; description: string }[] = [
  { id: "openpassword", name: msg("OpenPassword encrypted export"), icon: Lock, encrypted: true, description: msg("Everything — items, attachments and history — encrypted with a passphrase you choose. Import it into OpenPassword on any server.") },
  { id: "cxf", name: "Credential Exchange (CXF)", icon: KeyRound, encrypted: false, description: msg("The FIDO standard other password managers import: logins, passkeys, one-time passwords, cards, notes and more. No attachments.") },
  { id: "csv", name: "CSV", icon: FileSpreadsheet, encrypted: false, description: msg("Logins and notes, for apps and spreadsheets that read CSV.") },
  { id: "json", name: "JSON", icon: FileJson, encrypted: false, description: msg("Every item with all its fields and history, no attachments. Can be imported back into OpenPassword.") },
];

const MIN_PASSPHRASE = 10;

export function ExportPanel() {
  const vaults = useVault((s) => s.vaults);
  const policies = useVault((s) => s.policies);
  const me = useVault((s) => s.me);
  const [format, setFormat] = useState<Format>("openpassword");
  const [scope, setScope] = useState("all");
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [notes, setNotes] = useState<ImportNote[]>([]);
  if (!policies.allowExport) return <p className="text-[13.5px] text-fg2">{t("Your administrator has turned off exporting data for this account.")}</p>;
  const def = FORMATS.find((f) => f.id === format)!;
  const count = itemsInScope(scope).length;
  const passOk = pass.length >= MIN_PASSPHRASE && pass === pass2;

  const run = async () => {
    setNotes([]);
    const pw = await promptDialog({
      title: t("Enter your account password to export"),
      message: def.encrypted ? t("The export will be encrypted with the passphrase you chose.") : t("This export isn't encrypted. Anyone with the file can read your passwords."),
      inputType: "password",
      confirmLabel: t("Export"),
    });
    if (!pw) return;
    setBusy(t("Checking your password…"));
    try {
      if (!(await checkPassword(pw))) return void toast(t("Incorrect password"), { icon: "error" });
      const name = `OpenPassword-export-${stamp()}`;
      if (format === "openpassword") {
        const { data, missing } = await gatherExport(scope, (d, t_) => t_ && setBusy(t("Downloading attachments… {done} of {total}", { done: d, total: t_ })));
        setBusy(t("Encrypting…"));
        const bytes = await createEncryptedExport(data, pass, { onProgress: (f) => setBusy(t("Encrypting… {percent}%", { percent: Math.round(f * 100) })) });
        saveBytes(bytes, name + ENCRYPTED_EXTENSION, "application/octet-stream");
        if (missing.length) setNotes(missing.map((m) => ({ title: m, message: t("This attachment couldn't be downloaded and isn't in the export.") })));
        toast(tn("Exported {count} item", "Exported {count} items", data.items.length), { description: tn("{count} attachment, encrypted", "{count} attachments, encrypted", data.files?.size ?? 0) });
        setPass("");
        setPass2("");
      } else if (format === "cxf") {
        const items = itemsInScope(scope).filter((i) => !i.template); // other apps would read a template as an item
        const { header, warnings } = await exportCxf(items, { account: { id: me?.id ?? "account", name: me?.name ?? "", email: me?.email ?? "" }, vaults: vaultsInScope(scope) });
        saveBytes(JSON.stringify(header, null, 2), `${name}.cxf.json`, "application/json");
        setNotes(warnings);
        toast(t("Exported {count} items", { count: items.length }));
      } else if (format === "csv") {
        const items = itemsInScope(scope).filter((i) => !i.template); // other apps would read a template as an item
        saveBytes(exportCsv(items), `${name}.csv`, "text/csv");
        toast(t("Exported {count} items", { count: items.length }));
      } else {
        const items = itemsInScope(scope);
        saveBytes(plainJsonExport({ account: me ? { name: me.name, email: me.email } : undefined, vaults: vaultsInScope(scope), items }), `${name}.json`, "application/json");
        toast(t("Exported {count} items", { count: items.length }));
      }
    } catch (e) {
      toast(e instanceof Error ? e.message : t("The export failed"), { icon: "error" });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div>
      <div className="space-y-2" role="radiogroup" aria-label={t("Format")}>
        {FORMATS.map((f) => (
          <button
            key={f.id}
            type="button"
            role="radio"
            aria-checked={format === f.id}
            data-format={f.id}
            onClick={() => setFormat(f.id)}
            className={cx("flex w-full items-start gap-3 rounded-xl bg-card px-4 py-3 text-left ring-1 transition-colors", format === f.id ? "ring-2 ring-accent" : "ring-line hover:bg-hover")}
          >
            <f.icon size={17} className={cx("mt-0.5 shrink-0", format === f.id ? "text-link" : "text-fg2")} />
            <span className="min-w-0 flex-1">
              <span className="flex items-center gap-2 text-[13.5px] font-medium">
                {t(f.name)}
                {f.encrypted ? <Badge variant="success">{t("Encrypted")}</Badge> : <Badge variant="warning">{t("Not encrypted")}</Badge>}
              </span>
              <span className="mt-0.5 block text-[12.5px] leading-relaxed text-fg2">{t(f.description)}</span>
            </span>
          </button>
        ))}
      </div>

      <div className="mt-4 flex items-center justify-between gap-4">
        <div>
          <div className="text-[14px]">{t("Vault")}</div>
          <div className="text-[12.5px] text-fg2">{t("{count} items (Recently Deleted isn't included)", { count })}</div>
        </div>
        <SelectMenu label={t("Vault")} value={scope} options={[{ value: "all", label: t("All vaults") }, ...vaults.map((v) => ({ value: v.id, label: v.name }))]} onChange={setScope} />
      </div>

      {def.encrypted ? (
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div>
            <Label htmlFor="export-pass">{t("Export passphrase")}</Label>
            <Input id="export-pass" type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
            <StrengthMeter password={pass} compact />
          </div>
          <div>
            <Label htmlFor="export-pass2">{t("Confirm passphrase")}</Label>
            <Input id="export-pass2" type="password" autoComplete="new-password" value={pass2} invalid={!!pass2 && pass !== pass2} onChange={(e) => setPass2(e.target.value)} />
            {pass2 && pass !== pass2 && <p className="mt-1 text-[11.5px] text-danger">{t("The passphrases don't match")}</p>}
          </div>
          <p className="text-[12px] text-fg2 sm:col-span-2">{t("At least {MIN_PASSPHRASE} characters. OpenPassword can't recover it: without the passphrase the export can't be opened.", { MIN_PASSPHRASE })}</p>
        </div>
      ) : (
        <Alert variant="warning" className="mt-4">
          <AlertTriangle />
          <AlertTitle>{t("This file won't be encrypted")}</AlertTitle>
          <AlertDescription>{t("Anyone who gets it can read your passwords. Import it right away, then delete it.")}</AlertDescription>
        </Alert>
      )}

      {notes.length > 0 && (
        <Alert className="mt-3">
          <AlertTriangle />
          <AlertTitle>{t("Some things weren't exported")}</AlertTitle>
          <AlertDescription>
            <ul className="max-h-36 space-y-1 overflow-y-auto text-[12.5px]">
              {notes.map((n, i) => (
                <li key={i}>
                  <span className="font-medium text-fg">{n.title}</span> — {n.message}
                </li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      )}

      <div className="mt-4 flex items-center justify-end gap-3">
        {busy && (
          <span className="text-[12.5px] text-fg2" role="status">
            {busy}
          </span>
        )}
        <Button type="button" variant="primary" icon={<Download size={14} />} loading={!!busy} disabled={!count || (def.encrypted && !passOk)} onClick={() => void run()}>
          {t("Export {count} Items…", { count })}
        </Button>
      </div>
    </div>
  );
}
