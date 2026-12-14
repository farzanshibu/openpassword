"use client";
/**
 * Environment items (packages/core/src/environments.ts): named variables that programs read. Each field is a
 * variable (the label is its name), and "concealed" fields are secrets. Secret values are hidden until asked for;
 * revealing and copying them follows "View and copy passwords", and downloading a .env file follows the vault's
 * export permission and the account's export policy, like any other secret.
 */
import { useRef, useState } from "react";
import { Copy, Download, Eye, EyeOff, FileUp, Lock, LockOpen, MinusCircle, Plus } from "lucide-react";
import {
  DotenvError,
  environmentVariables,
  formatDotenv,
  isEnvName,
  newId,
  parseDotenv,
  setEnvironmentVariables,
  t,
  tn,
  withHistory,
  type Field,
  type FieldType,
  type Item,
  type VariableInput,
} from "@openpassword/core";
import { Button, IconButton, cx } from "@/components/ui";
import { Modal, confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { copyText } from "@/lib/clipboard";
import { rich } from "@/lib/i18n-rich";
import { usePrefs } from "@/lib/prefs";
import { saveItem, useVault } from "@/lib/vault";
import { can, reportUsage, useCan } from "@/lib/vault-model";
import { DOTS, FieldShell } from "./field-view";
import { needs } from "./permissions";

/** Field types that aren't variables: files and the like that someone added to the item. */
const OTHER_TYPES = new Set<FieldType>(["file", "passkey", "reference", "address", "creditCardNumber", "creditCardType"]);
const PUBLIC_TYPES = new Set<FieldType>(["text", "url", "email", "phone", "menu", "date", "monthYear"]);

export const isVariableField = (f: Field) => !OTHER_TYPES.has(f.type);
const isSecret = (f: Field) => !PUBLIC_TYPES.has(f.type);
const isBlank = (f: Field) => isVariableField(f) && !f.label.trim() && !f.value;
const variableFields = (item: Pick<Item, "sections">) => item.sections.flatMap((s) => s.fields.filter(isVariableField));

export const variableField = (name = "", value = "", secret = true): Field => ({ id: newId(), type: secret ? "concealed" : "text", label: name, value });

/** "3 variables", for lists. */
export const variableCount = (item: Pick<Item, "sections">) => {
  const n = environmentVariables(item).length;
  return tn("{count} variable", "{count} variables", n);
};

/** What's wrong with each variable's name, by field id. Blank rows are ignored (they aren't saved). */
export function variableProblems(item: Pick<Item, "sections">): Map<string, "missing" | "invalid" | "duplicate"> {
  const out = new Map<string, "missing" | "invalid" | "duplicate">();
  const seen = new Set<string>();
  for (const f of variableFields(item)) {
    if (isBlank(f)) continue;
    const name = f.label.trim();
    if (!name) out.set(f.id, "missing");
    else if (!isEnvName(name)) out.set(f.id, "invalid");
    else if (seen.has(name)) out.set(f.id, "duplicate");
    else seen.add(name);
  }
  return out;
}

/** The item as it's saved: names trimmed, blank rows dropped. */
export function cleanVariables<T extends Item>(item: T): T {
  return {
    ...item,
    sections: item.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => !isBlank(f)).map((f) => (isVariableField(f) ? { ...f, label: f.label.trim() } : f)) })),
  };
}

export const envText = (item: Pick<Item, "sections">) => formatDotenv(environmentVariables(item));

export function copyDotenv(item: Item) {
  reportUsage(item, "copy", "other");
  return copyText(envText(item), t("Copied as .env"), { sensitive: true });
}

async function downloadDotenv(item: Item) {
  const ok = await confirmDialog({
    title: t("Download {name} as a .env file?", { name: item.title || t("Untitled") }),
    message: t("The file isn't encrypted: anyone who has it can read every value. Delete it when you're done."),
    confirmLabel: t("Download"),
  });
  // permissions or policy may have changed while the question was open
  if (!ok || !can(item.vaultId, "export_items") || !useVault.getState().policies.allowExport) return;
  const url = URL.createObjectURL(new Blob([envText(item)], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  // browsers drop a leading dot, so the name comes first
  a.download = `${(item.title || "environment").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "") || "environment"}.env`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  reportUsage(item, "export");
}

// ───────────────────────────── viewing ─────────────────────────────

/** The variables of an environment. `readOnly` (item history): only revealing and copying. */
export function EnvironmentVariables({ item, readOnly }: { item: Item; readOnly?: boolean }) {
  const always = usePrefs((p) => p.revealConcealed);
  const allowCopy = useCan(item.vaultId, "view_and_copy_passwords");
  const allowExport = useCan(item.vaultId, "export_items");
  const policyExport = useVault((s) => s.policies.allowExport);
  const editable = useCan(item.vaultId, "edit_items") && !item.trashedAt && !item.archivedAt && !readOnly;
  const me = useVault((s) => s.me);
  const [shown, setShown] = useState<ReadonlySet<string>>(new Set());
  const [all, setAll] = useState(always);
  const [importing, setImporting] = useState(false);
  const fields = variableFields(item).filter((f) => !isBlank(f));
  const problems = variableProblems(item);
  const anySecret = fields.some(isSecret);
  const visible = (f: Field) => !isSecret(f) || (allowCopy && (all || shown.has(f.id)));
  const canCopyAll = fields.length > 0 && (allowCopy || !anySecret);
  const canDownload = fields.length > 0 && allowCopy && allowExport && policyExport;

  const toggle = (f: Field) => {
    if (!visible(f)) reportUsage(item, "reveal", "other");
    setShown((s) => {
      const next = new Set(all ? fields.map((x) => x.id) : s);
      if (visible(f)) next.delete(f.id);
      else next.add(f.id);
      return next;
    });
    setAll(false);
  };
  const toggleAll = () => {
    if (!all) reportUsage(item, "reveal", "other");
    setAll(!all);
    setShown(new Set());
  };

  return (
    <section className="mt-4" aria-label={t("Variables")}>
      <div className="mb-1.5 flex flex-wrap items-center gap-1.5 px-1">
        <h3 className="mr-auto text-[12px] font-semibold uppercase tracking-wide text-fg2">{t("Variables")}</h3>
        {anySecret && allowCopy && (
          <Button size="sm" variant="ghost" icon={all ? <EyeOff size={13} /> : <Eye size={13} />} onClick={toggleAll}>
            {all ? t("Hide all") : t("Reveal all")}
          </Button>
        )}
        {editable && (
          <Button size="sm" variant="ghost" icon={<FileUp size={13} />} onClick={() => setImporting(true)}>
            {t("Import .env")}
          </Button>
        )}
        {!readOnly && (
          <>
            <Button size="sm" variant="ghost" icon={<Copy size={13} />} disabled={!canCopyAll} title={canCopyAll || !fields.length ? undefined : needs("view_and_copy_passwords")} onClick={() => copyDotenv(item)}>
              {t("Copy as .env")}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              icon={<Download size={13} />}
              disabled={!canDownload}
              title={canDownload || !fields.length ? undefined : !policyExport ? t("Your administrator has turned off exporting data for this account.") : needs(allowCopy ? "export_items" : "view_and_copy_passwords")}
              onClick={() => void downloadDotenv(item)}
            >
              {t("Download .env")}
            </Button>
          </>
        )}
      </div>
      <div className="divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">
        {fields.length === 0 && <p className="px-4 py-3 text-[13px] text-fg2">{t("No variables yet.")}</p>}
        {fields.map((f) => {
          const secret = isSecret(f);
          const problem = problems.get(f.id);
          return (
            <FieldShell
              key={f.id}
              label={
                <span className="flex flex-wrap items-center gap-1.5">
                  <span className="break-all font-mono text-[12.5px] font-medium text-label">{f.label}</span>
                  {secret && <Lock size={11} className="text-fg3" aria-label={t("Secret")} />}
                  {problem && <span className="rounded-full bg-warn/15 px-1.5 text-[11px] text-warn">{problem === "duplicate" ? t("Duplicate: only the first is used") : t("Not a valid name: ignored")}</span>}
                </span>
              }
              onCopy={!secret || allowCopy ? () => (reportUsage(item, "copy", "other"), copyText(f.value, t("{capital} copied", { capital: f.label }), { sensitive: secret })) : undefined}
              actions={
                secret && allowCopy ? (
                  <button type="button" onClick={() => toggle(f)} className="rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover">
                    {visible(f) ? t("Hide") : t("Reveal")}
                  </button>
                ) : undefined
              }
            >
              {!visible(f) ? (
                <span className="tracking-[0.15em] text-fg2">{DOTS}</span>
              ) : f.value ? (
                <span className="whitespace-pre-wrap break-all font-mono text-[13px]">{f.value}</span>
              ) : (
                <span className="text-fg3">{t("Empty value")}</span>
              )}
            </FieldShell>
          );
        })}
      </div>
      {anySecret && !allowCopy && (
        <p className="mt-1.5 px-1 text-[12px] text-fg3">{t("Secret values are hidden: your permissions in this vault don't include viewing and copying passwords.")}</p>
      )}
      {importing && (
        <ImportDotenvDialog
          existing={environmentVariables(item).map((v) => v.name)}
          onClose={() => setImporting(false)}
          onImport={async (vars, replace) => {
            try {
              await saveItem(withHistory(item, setEnvironmentVariables(cleanVariables(item), vars, { replace }), me?.id));
              toast(tn("Imported {count} variable", "Imported {count} variables", vars.length));
              setImporting(false);
            } catch (e) {
              toastError(e);
            }
          }}
        />
      )}
    </section>
  );
}

// ───────────────────────────── importing ─────────────────────────────

const MAX_IMPORT = 256 * 1024;

function parse(text: string): { vars: [string, string][]; error: string | null } {
  try {
    return { vars: Object.entries(parseDotenv(text)), error: null };
  } catch (e) {
    if (e instanceof DotenvError) return { vars: [], error: t("Line {line} isn't a KEY=value line, or has an unfinished quoted value.", { line: e.line }) };
    throw e;
  }
}

/** Paste or choose a .env file; `onImport` gets the variables to set. */
function ImportDotenvDialog({ existing, onClose, onImport }: { existing: string[]; onClose: () => void; onImport: (vars: VariableInput[], replace: boolean) => void | Promise<void> }) {
  const [text, setText] = useState("");
  const [replace, setReplace] = useState(false);
  const [secret, setSecret] = useState(true);
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const { vars, error } = parse(text);
  const known = new Set(existing);
  const updated = vars.filter(([name]) => known.has(name)).length;
  const removed = replace ? existing.filter((name) => !vars.some(([n]) => n === name)).length : 0;

  const submit = async () => {
    setBusy(true);
    try {
      // a variable that's already there stays secret (or not) as it was
      await onImport(vars.map(([name, value]) => ({ name, value, ...(known.has(name) ? {} : { secret }) })), replace);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={t("Import .env")}
      width={580}
      footer={
        <>
          <Button onClick={onClose} disabled={busy}>
            {t("Cancel")}
          </Button>
          <Button variant="primary" loading={busy} disabled={!vars.length} onClick={submit}>
            {t("Import")}
          </Button>
        </>
      }
    >
      <div className="space-y-3 p-5">
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" icon={<FileUp size={13} />} onClick={() => fileRef.current?.click()}>
            {t("Choose File")}
          </Button>
          <span className="text-[12.5px] text-fg2">{t("or paste the text below. The file is read on this device.")}</span>
          <input
            ref={fileRef}
            type="file"
            hidden
            aria-label={t(".env file")}
            onChange={async (e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (!f) return;
              if (f.size > MAX_IMPORT) return void toast(t("That file is too large to be a .env file."), { icon: "error" });
              setText(await f.text());
            }}
          />
        </div>
        <textarea
          aria-label={t("Contents of the .env file")}
          rows={10}
          spellCheck={false}
          autoComplete="off"
          value={text}
          onChange={(e) => setText(e.target.value.slice(0, MAX_IMPORT))}
          placeholder={"DATABASE_URL=postgres://…\nAPI_KEY=…"}
          className="w-full resize-y rounded-lg bg-input p-3 font-mono text-[12.5px] leading-relaxed outline-none ring-1 ring-line focus:ring-2 focus:ring-accent"
        />
        {error ? (
          <p role="alert" className="text-[12.5px] text-danger">
            {error}
          </p>
        ) : (
          vars.length > 0 && (
            <p className="text-[12.5px] text-fg2">
              {tn("{count} variable found.", "{count} variables found.", vars.length)} {updated > 0 && tn("{count} updates an existing one.", "{count} update existing ones.", updated)}{" "}
              {removed > 0 && <span className="text-warn">{tn("{count} will be removed.", "{count} will be removed.", removed)}</span>}
            </p>
          )
        )}
        <label className="flex items-center gap-2 text-[13px]">
          <input type="checkbox" className="accent-[var(--accent)]" checked={secret} onChange={(e) => setSecret(e.target.checked)} />
          {t("Mark new variables as secret")}
        </label>
        {existing.length > 0 && (
          <label className="flex items-center gap-2 text-[13px]">
            <input type="checkbox" className="accent-[var(--accent)]" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
            {t("Remove variables that aren't in this file")}
          </label>
        )}
      </div>
    </Modal>
  );
}

// ───────────────────────────── editing ─────────────────────────────

const inputCls = "w-full bg-transparent font-mono text-[13px] text-fg outline-none placeholder:text-fg3";

const PROBLEM_TEXT = () => ({
  missing: t("Enter a name for this value."),
  invalid: t("Use letters, numbers, _ . or -, and don't start with a number."),
  duplicate: t("This name is used twice. Only the first one counts."),
});

function VariableRow({ field, problem, onChange, onRemove, onPasteVars }: { field: Field; problem?: "missing" | "invalid" | "duplicate"; onChange: (f: Field) => void; onRemove: () => void; onPasteVars: (text: string) => boolean }) {
  const secret = isSecret(field);
  const [shown, setShown] = useState(false);
  const multiline = field.value.includes("\n");
  const name = field.label || t("Variable");
  const hidden = secret && !shown;
  return (
    <div className="flex flex-wrap items-start gap-x-2 gap-y-1 px-3 py-2 sm:flex-nowrap">
      <div className="w-full min-w-0 sm:w-[38%]">
        <input
          aria-label={t("Variable name")}
          aria-invalid={!!problem}
          autoFocus={!field.label && !field.value}
          autoComplete="off"
          autoCapitalize="characters"
          spellCheck={false}
          className={cx(inputCls, "font-medium text-label")}
          placeholder={t("NAME")}
          value={field.label}
          onChange={(e) => onChange({ ...field, label: e.target.value })}
          onPaste={(e) => {
            const text = e.clipboardData.getData("text");
            if (text.includes("=") && onPasteVars(text)) e.preventDefault();
          }}
        />
        {problem && <div className="mt-1 text-[11.5px] text-danger">{PROBLEM_TEXT()[problem]}</div>}
      </div>
      <div className="min-w-0 flex-1">
        {multiline && !hidden ? (
          <textarea aria-label={t("Value of {name}", { name })} rows={Math.min(8, field.value.split("\n").length)} spellCheck={false} className={cx(inputCls, "resize-y")} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />
        ) : (
          <input
            aria-label={t("Value of {name}", { name })}
            type={hidden ? "password" : "text"}
            autoComplete="new-password"
            spellCheck={false}
            className={inputCls}
            placeholder={t("value")}
            // a hidden multi-line value can't be typed into (an input would drop its line breaks): reveal it first
            readOnly={multiline}
            value={multiline ? "••••••••••" : field.value}
            onChange={(e) => onChange({ ...field, value: e.target.value })}
            onPaste={(e) => {
              const text = e.clipboardData.getData("text");
              if (!multiline && text.includes("\n")) {
                e.preventDefault();
                onChange({ ...field, value: text.replace(/\r\n?/g, "\n") });
              }
            }}
          />
        )}
      </div>
      <div className="flex shrink-0 items-center gap-0.5">
        {secret && (
          <IconButton label={shown ? t("Hide") : t("Reveal")} size={24} onClick={() => setShown(!shown)} className="text-fg3">
            {shown ? <EyeOff size={15} /> : <Eye size={15} />}
          </IconButton>
        )}
        <IconButton label={secret ? t("Secret: click to show it like plain text") : t("Not secret: click to hide it like a password")} size={24} active={secret} aria-pressed={secret} onClick={() => onChange({ ...field, type: secret ? "text" : "concealed" })}>
          {secret ? <Lock size={14} /> : <LockOpen size={14} />}
        </IconButton>
        <IconButton label={t("Remove {field}", { field: name })} size={24} className="text-danger/80 hover:text-danger" onClick={onRemove}>
          <MinusCircle size={16} />
        </IconButton>
      </div>
    </div>
  );
}

/** Name/value rows for the item editor. Fields that aren't variables are left to the caller. */
export function EnvironmentEditor({ item, onChange }: { item: Item; onChange: (next: Item) => void }) {
  const [importing, setImporting] = useState(false);
  const fields = variableFields(item);
  const problems = variableProblems(item);

  const setFields = (fn: (fields: Field[]) => Field[], section: number) => onChange({ ...item, sections: item.sections.map((s, i) => (i === section ? { ...s, fields: fn(s.fields) } : s)) });
  const sectionOf = (id: string) => item.sections.findIndex((s) => s.fields.some((f) => f.id === id));
  const apply = (vars: VariableInput[], replace: boolean) => onChange(setEnvironmentVariables(cleanVariables(item), vars, { replace }));

  return (
    <section className="mt-5" aria-label={t("Variables")}>
      <div className="mb-1.5 flex items-center gap-2 px-1">
        <h3 className="mr-auto text-[12px] font-semibold uppercase tracking-wide text-fg2">{t("Variables")}</h3>
        <Button size="sm" variant="ghost" icon={<FileUp size={13} />} onClick={() => setImporting(true)}>
          {t("Import .env")}
        </Button>
      </div>
      <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
        {fields.map((f) => (
          <VariableRow
            key={f.id}
            field={f}
            problem={problems.get(f.id)}
            onChange={(next) => setFields((list) => list.map((x) => (x.id === f.id ? next : x)), sectionOf(f.id))}
            onRemove={() => setFields((list) => list.filter((x) => x.id !== f.id), sectionOf(f.id))}
            onPasteVars={(text) => {
              const { vars } = parse(text);
              if (!vars.length) return false;
              apply(vars.map(([name, value]) => ({ name, value })), false);
              return true;
            }}
          />
        ))}
        <button type="button" onClick={() => setFields((list) => [...list, variableField()], 0)} className="flex w-full items-center gap-1.5 px-4 py-2.5 text-[13px] font-medium text-link hover:bg-hover/60">
          <Plus size={14} /> {t("Add variable")}
        </button>
      </div>
      <p className="mt-1.5 px-1 text-[12px] text-fg3">
        {rich(t("Programs read these by name, for example with <code>opw run</code>. Secret values stay hidden until you reveal them."), { code: (c) => <code className="font-mono">{c}</code> })}
      </p>
      {importing && (
        <ImportDotenvDialog
          existing={environmentVariables(item).map((v) => v.name)}
          onClose={() => setImporting(false)}
          onImport={(vars, replace) => {
            apply(vars, replace);
            setImporting(false);
          }}
        />
      )}
    </section>
  );
}
