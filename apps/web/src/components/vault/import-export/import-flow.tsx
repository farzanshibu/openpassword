"use client";
import { useRef, useState, type DragEvent } from "react";
import { AlertTriangle, ArrowLeft, CheckCircle2, ChevronRight, CopyX, FileUp, Lock, ShieldCheck, Upload } from "lucide-react";
import {
  CATEGORY_MAP,
  IMPORT_SOURCES,
  ImportError,
  applyImport,
  defaultImportPlan,
  findDuplicates,
  importFile,
  importStats,
  newVaultAttrs,
  type CategoryId,
  type ImportPlan,
  type ImportProgress,
  type ImportResult,
  type ImportSource,
  type ImportSummary,
  type VaultTarget,
  categoryName,
  tn,
  msg,
} from "@openpassword/core";
import { Button, Input, Label, SegmentedControl, SelectMenu, Toggle, cx } from "@/components/ui";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { confirmDialog } from "@/components/ui/modal";
import { CategoryGlyph, Monogram } from "@/components/icons/category-icon";
import { VaultIcon } from "@/components/icons/vault-icon";
import { defaultVault } from "@/lib/account-prefs";
import { personalVault, useVault } from "@/lib/vault";
import { editableVaults, vaultSink } from "./data";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { counts } from "@/lib/counts";

type Step =
  | { kind: "source" }
  | { kind: "file"; source: ImportSource; error?: string }
  | { kind: "passphrase"; source: ImportSource; file: File; bytes: Uint8Array<ArrayBuffer>; error?: string }
  | { kind: "reading"; source: ImportSource; name: string; progress?: number }
  | { kind: "preview"; source: ImportSource; fileName: string; result: ImportResult; dupes: Map<number, string> }
  | { kind: "importing"; fileName: string; progress: ImportProgress }
  | { kind: "done"; fileName: string; summary: ImportSummary; unencrypted: boolean };

const STEP_NAMES = [msg("Choose app"), msg("Add file"), msg("Review"), msg("Import")];
const stepIndex = (s: Step) => (s.kind === "source" ? 0 : s.kind === "file" || s.kind === "passphrase" || s.kind === "reading" ? 1 : s.kind === "preview" ? 2 : s.kind === "importing" ? 3 : 4);

function Stepper({ step }: { step: Step }) {
  const at = stepIndex(step);
  return (
    <ol className="mb-5 flex items-center gap-1.5 text-[12px]" aria-label={t("Import steps")}>
      {STEP_NAMES.map((n, i) => (
        <li key={n} className="flex items-center gap-1.5" aria-current={i === at ? "step" : undefined}>
          <span className={cx("flex size-5 items-center justify-center rounded-full text-[11px] font-semibold", i < at ? "bg-success/15 text-success" : i === at ? "bg-accent text-white" : "bg-card text-fg3 ring-1 ring-line")}>{i < at ? "✓" : i + 1}</span>
          <span className={cx(i === at ? "font-medium text-fg" : "text-fg2")}>{t(n)}</span>
          {i < STEP_NAMES.length - 1 && <ChevronRight size={13} className="mx-0.5 text-fg3" />}
        </li>
      ))}
    </ol>
  );
}

/** fills the app's name into the steps that mention it (translations never spell it out) */
const APP = { app: "1Password" };
const categoryCount = (c: CategoryId, n: number) => `${n} ${categoryName(n === 1 ? CATEGORY_MAP[c] : { name: CATEGORY_MAP[c].plural })}`;

export function ImportFlow() {
  const [step, setStep] = useState<Step>({ kind: "source" });
  return (
    <div>
      <Stepper step={step} />
      {step.kind === "source" && <PickSource onPick={(source) => setStep({ kind: "file", source })} />}
      {(step.kind === "file" || step.kind === "reading" || step.kind === "passphrase") && <AddFile step={step} setStep={setStep} />}
      {step.kind === "preview" && <Preview step={step} setStep={setStep} />}
      {step.kind === "importing" && <Importing step={step} />}
      {step.kind === "done" && <Done step={step} onAgain={() => setStep({ kind: "source" })} />}
    </div>
  );
}

// ───────────────────────────── 1. source ─────────────────────────────

function PickSource({ onPick }: { onPick: (s: ImportSource) => void }) {
  return (
    <div>
      <p className="text-[13px] leading-relaxed text-fg2">{t("Where are you moving from? Your file is read and encrypted on this device — it's never uploaded as it is.")}</p>
      <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2" role="list">
        {IMPORT_SOURCES.map((s) => (
          <button
            key={s.id}
            type="button"
            role="listitem"
            data-source={s.id}
            onClick={() => onPick(s)}
            className="flex items-center gap-3 rounded-xl bg-card px-3 py-2.5 text-left ring-1 ring-line transition-colors hover:bg-hover focus-visible:outline-2 focus-visible:outline-accent"
          >
            {s.id === "openpassword" ? (
              <span className="flex size-7 items-center justify-center rounded-[22%] bg-accent text-white">
                <ShieldCheck size={16} />
              </span>
            ) : (
              <Monogram text={t(s.name)} seed={s.id} size={28} />
            )}
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[13.5px] font-medium">{t(s.name)}</span>
              <span className="block truncate text-[11.5px] text-fg2">{s.accept.split(",").join(" ")}</span>
            </span>
            <ChevronRight size={15} className="shrink-0 text-fg3" />
          </button>
        ))}
      </div>
    </div>
  );
}

// ───────────────────────────── 2. file ─────────────────────────────

async function readResult(source: ImportSource, file: File, bytes: Uint8Array<ArrayBuffer>, passphrase: string | undefined, onProgress: (f: number) => void): Promise<ImportResult> {
  const me = useVault.getState().me;
  return importFile({ name: file.name, bytes }, { source: source.id, passphrase, userId: me?.id, onProgress });
}

function AddFile({ step, setStep }: { step: Extract<Step, { kind: "file" | "reading" | "passphrase" }>; setStep: (s: Step) => void }) {
  const source = step.source;
  const [drag, setDrag] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const input = useRef<HTMLInputElement>(null);

  const finish = (result: ImportResult, fileName: string) => {
    const existing = Object.values(useVault.getState().items);
    setStep({ kind: "preview", source, fileName, result, dupes: findDuplicates(result, existing) });
  };

  const read = async (file: File, bytes?: Uint8Array<ArrayBuffer>, pass?: string) => {
    if (file.size > 200 * 1024 * 1024) return setStep({ kind: "file", source, error: t("That file is too large to import here (over 200 MB). Use the opw command-line tool instead.") });
    const b = bytes ?? new Uint8Array(await file.arrayBuffer());
    setStep({ kind: "reading", source, name: file.name });
    try {
      const result = await readResult(source, file, b, pass, (progress) => setStep({ kind: "reading", source, name: file.name, progress }));
      if (!result.items.length && !result.skipped.length) return setStep({ kind: "file", source, error: t("{name} has no items in it.", { name: file.name }) });
      finish(result, file.name);
    } catch (e) {
      if (e instanceof ImportError && e.code === "passphrase") return setStep({ kind: "passphrase", source, file, bytes: b, error: pass ? e.message : undefined });
      setStep({ kind: "file", source, error: e instanceof Error ? e.message : t("That file couldn't be read.") });
    }
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDrag(false);
    const f = e.dataTransfer.files?.[0];
    if (f) void read(f);
  };

  return (
    <div>
      <button type="button" onClick={() => setStep({ kind: "source" })} className="mb-3 inline-flex items-center gap-1 text-[12.5px] text-link hover:underline">
        <ArrowLeft size={13} /> {" "}{t("All apps")}
      </button>
      <div className="flex items-center gap-3">
        <Monogram text={t(source.name)} seed={source.id} size={32} />
        <div>
          <div className="text-[15px] font-semibold">{t("Export from {name}", { name: t(source.name) })}</div>
          <div className="text-[12px] text-fg2">{t("Then add the file here.")}</div>
        </div>
      </div>
      <ol className="mt-3 list-decimal space-y-1 pl-5 text-[13px] leading-relaxed text-fg2 marker:text-fg3">
        {source.steps.map((s) => (
          <li key={s}>{t(s, APP)}</li>
        ))}
      </ol>
      {source.note && <p className="mt-2 text-[12.5px] text-fg2">{t(source.note, APP)}</p>}

      {step.kind === "passphrase" ? (
        <form
          className="mt-4 rounded-xl bg-card p-4 ring-1 ring-line"
          onSubmit={(e) => {
            e.preventDefault();
            if (passphrase) void read(step.file, step.bytes, passphrase);
          }}
        >
          <div className="flex items-center gap-2 text-[13.5px] font-medium">
            <Lock size={15} className="text-fg2" /> {t("{name} is encrypted", { name: step.file.name })}
          </div>
          <Label htmlFor="import-passphrase" className="mt-3">
            {t("Export passphrase")}
          </Label>
          <Input id="import-passphrase" type="password" autoFocus autoComplete="off" value={passphrase} invalid={!!step.error} onChange={(e) => setPassphrase(e.target.value)} />
          {step.error && <p className="mt-1.5 text-[12.5px] text-danger">{step.error}</p>}
          <div className="mt-3 flex justify-end gap-2">
            <Button type="button" onClick={() => setStep({ kind: "file", source })}>
              {t("Choose another file")}
            </Button>
            <Button variant="primary" disabled={!passphrase}>
              {t("Decrypt")}
            </Button>
          </div>
        </form>
      ) : (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={onDrop}
          className={cx("mt-4 flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed p-7 text-center text-[13px] text-fg2 transition-colors", drag ? "border-accent bg-accent/5" : "border-line-strong")}
        >
          {step.kind === "reading" ? (
            <>
              <FileUp size={22} className="animate-pulse text-fg2" />
              <div>
                {step.progress !== undefined ? t("Reading {name} — {percent}%", { name: step.name, percent: Math.round(step.progress * 100) }) : t("Reading {name}…", { name: step.name })}
              </div>
            </>
          ) : (
            <>
              <Upload size={22} />
              <div>{t("Drop the export file here, or")}</div>
              <Button type="button" size="sm" onClick={() => input.current?.click()}>
                {t("Choose file…")}
              </Button>
              <div className="text-[11.5px] text-fg3">{source.accept.split(",").join(", ")}</div>
            </>
          )}
          <input
            ref={input}
            type="file"
            accept={source.accept}
            hidden
            data-testid="import-file"
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) void read(f);
            }}
          />
        </div>
      )}
      {step.kind === "file" && step.error && (
        <Alert variant="destructive" className="mt-3">
          <AlertTriangle />
          <AlertTitle>{t("Couldn't import this file")}</AlertTitle>
          <AlertDescription>{step.error}</AlertDescription>
        </Alert>
      )}
    </div>
  );
}

// ───────────────────────────── 3. preview ─────────────────────────────

function Preview({ step, setStep }: { step: Extract<Step, { kind: "preview" }>; setStep: (s: Step) => void }) {
  const { result, dupes, source, fileName } = step;
  const vaults = editableVaults();
  const [into, setInto] = useState(() => [defaultVault()?.id, personalVault()?.id].find((id) => vaults.some((v) => v.id === id)) ?? vaults[0]?.id ?? "");
  // files with their own vaults (other than just a personal one) can recreate them
  const multi = result.vaults.length > 1 || (result.vaults.length === 1 && !result.vaults[0].personal);
  const [mode, setMode] = useState<"one" | "recreate">("one");
  // the source's personal vault goes to Personal; a vault named like an existing one goes there; others are new
  const [targets, setTargets] = useState<Record<string, string>>(() =>
    Object.fromEntries(result.vaults.map((v) => [v.key, v.personal ? (personalVault()?.id ?? "") : (vaults.find((x) => x.name.trim().toLowerCase() === v.name.trim().toLowerCase())?.id ?? "new")])),
  );
  const [skipDupes, setSkipDupes] = useState(true);
  const [showNotes, setShowNotes] = useState(false);
  const skip = skipDupes ? new Set(dupes.keys()) : new Set<number>();
  const stats = importStats(result, skip);
  const loose = result.items.filter((x, i) => !x.vault && !skip.has(i)).length;
  const existingDupes = [...dupes.values()].filter(Boolean).length;
  const notes = [...result.skipped.map((n) => ({ ...n, kind: t("Not imported") })), ...result.warnings.map((n) => ({ ...n, kind: t("Note") }))];
  const cats = (Object.entries(stats.byCategory) as [CategoryId, number][]).sort((a, b) => b[1] - a[1]);
  const vaultOptions = vaults.map((v) => ({ value: v.id, label: v.name, icon: <VaultIcon icon={v.icon} color={v.color} size={16} /> }));
  const itemsPerVault = (key: string) => result.items.filter((x, i) => x.vault === key && !skip.has(i)).length;

  const start = async () => {
    let plan: ImportPlan;
    if (multi && mode === "recreate") {
      const vaultsPlan: Record<string, VaultTarget> = { "": into };
      result.vaults.forEach((v, i) => {
        vaultsPlan[v.key] = targets[v.key] === "new" ? { create: newVaultAttrs(v.name, v.description, i) } : targets[v.key] || into;
      });
      plan = { vaults: vaultsPlan };
      const creating = result.vaults.filter((v) => targets[v.key] === "new" && itemsPerVault(v.key) > 0);
      if (creating.length) {
        const ok = await confirmDialog({
          title: tn("Create {count} new vault?", "Create {count} new vaults?", creating.length),
          message: (
            <div className="text-[13px] text-fg2">
              <p>{t("These vaults will be created, and only you will have access to them until you share them:")}</p>
              <ul className="mt-2 list-disc pl-5">
                {creating.map((v) => (
                  <li key={v.key}>
                    {v.name} ({counts.item(itemsPerVault(v.key))})
                  </li>
                ))}
              </ul>
            </div>
          ),
          confirmLabel: t("Create and Import"),
        });
        if (!ok) return;
      }
    } else plan = defaultImportPlan(result, into, false);
    plan.skip = skip;
    setStep({ kind: "importing", fileName, progress: { done: 0, total: stats.total, title: "" } });
    const summary = await applyImport(result, plan, vaultSink, (progress) => setStep({ kind: "importing", fileName, progress }));
    setStep({ kind: "done", fileName, summary, unencrypted: result.format !== "openpassword-encrypted" });
  };

  return (
    <div>
      <button type="button" onClick={() => setStep({ kind: "file", source })} className="mb-3 inline-flex items-center gap-1 text-[12.5px] text-link hover:underline">
        <ArrowLeft size={13} /> {" "}{t("Choose another file")}
      </button>
      <div className="rounded-xl bg-card p-4 ring-1 ring-line">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div className="text-[15px] font-semibold" data-testid="import-count">
            {tn("{count} item found", "{count} items found", result.items.length)}
          </div>
          <div className="text-[12px] text-fg2">
            {fileName} · {result.formatName}
          </div>
        </div>
        <div className="mt-3 flex flex-wrap gap-1.5">
          {cats.map(([c, n]) => (
            <span key={c} className="inline-flex items-center gap-1.5 rounded-full bg-pane py-0.5 pr-2.5 pl-1 text-[12px] ring-1 ring-line" data-category={c}>
              <CategoryGlyph category={c} size={18} />
              {categoryCount(c, n)}
            </span>
          ))}
          {stats.files > 0 && <Badge variant="secondary">{counts.attachment(stats.files)}</Badge>}
          {stats.archived > 0 && <Badge variant="secondary">{t("{count} archived", { count: stats.archived })}</Badge>}
        </div>
      </div>

      {dupes.size > 0 && (
        <div className="mt-3 flex items-center justify-between gap-4 rounded-xl bg-card px-4 py-3 ring-1 ring-line">
          <div className="flex min-w-0 items-start gap-2.5">
            <CopyX size={16} className="mt-0.5 shrink-0 text-fg2" />
            <div>
              <div className="text-[13.5px]">{counts.duplicate(dupes.size)}</div>
              <div className="text-[12px] text-fg2">
                {existingDupes > 0 && t("{existingDupes} already in your vaults", { existingDupes })}
                {existingDupes > 0 && dupes.size - existingDupes > 0 && " · "}
                {dupes.size - existingDupes > 0 && tn("{count} repeated in the file", "{count} repeated in the file", dupes.size - existingDupes)}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 text-[12.5px] text-fg2">
            {t("Skip")}
            <Toggle checked={skipDupes} onChange={setSkipDupes} label={t("Skip duplicates")} />
          </div>
        </div>
      )}

      {notes.length > 0 && (
        <Alert variant="warning" className="mt-3">
          <AlertTriangle />
          <AlertTitle>
            {result.skipped.length > 0 && tn("{count} entry can't be imported", "{count} entries can't be imported", result.skipped.length)}
            {result.skipped.length > 0 && result.warnings.length > 0 && " · "}
            {result.warnings.length > 0 && `${counts.note(result.warnings.length)}`}
          </AlertTitle>
          <AlertDescription>
            <button type="button" className="text-link hover:underline" onClick={() => setShowNotes(!showNotes)}>
              {showNotes ? t("Hide details") : t("Show details")}
            </button>
            {showNotes && (
              <ul className="mt-2 max-h-44 space-y-1 overflow-y-auto text-[12.5px]">
                {notes.map((n, i) => (
                  <li key={i}>
                    <span className="font-medium text-fg">{n.title}</span> — {n.message}
                  </li>
                ))}
              </ul>
            )}
          </AlertDescription>
        </Alert>
      )}

      <div className="mt-4">
        {multi && (
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <div className="text-[13.5px]">
              {rich(tn("The file has {count} vault: <span>{names}</span>", "The file has {count} vaults: <span>{names}</span>", result.vaults.length), { span: (c) => <span className="text-fg2">{c}</span> }, { names: result.vaults.map((v) => v.name).join(", ") })}
            </div>
            <SegmentedControl
              label={t("Vaults")}
              value={mode}
              onChange={setMode}
              options={[
                { value: "one", label: t("One vault") },
                { value: "recreate", label: t("Recreate vaults") },
              ]}
            />
          </div>
        )}
        {multi && mode === "recreate" ? (
          <div className="divide-y divide-line rounded-xl bg-card ring-1 ring-line">
            {result.vaults.map((v) => (
              <div key={v.key} className="flex items-center justify-between gap-3 px-4 py-2.5">
                <div className="min-w-0">
                  <div className="truncate text-[13.5px]">{v.name}</div>
                  <div className="text-[12px] text-fg2">{counts.item(itemsPerVault(v.key))}</div>
                </div>
                <SelectMenu
                  label={t("Import {name} into", { name: v.name })}
                  value={targets[v.key] ?? "new"}
                  onChange={(t_) => setTargets({ ...targets, [v.key]: t_ })}
                  options={[{ value: "new", label: t("New vault “{name}”", { name: v.name }) }, ...vaultOptions]}
                />
              </div>
            ))}
            {loose > 0 && (
              <div className="flex items-center justify-between gap-3 px-4 py-2.5">
                <div className="min-w-0">
                  <div className="truncate text-[13.5px]">{t("Not in a vault")}</div>
                  <div className="text-[12px] text-fg2">{counts.item(loose)}</div>
                </div>
                <SelectMenu label={t("Import the rest into")} value={into} onChange={setInto} options={vaultOptions} />
              </div>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-3">
            <Label className="mb-0">{t("Import into")}</Label>
            <SelectMenu label={t("Import into")} value={into} onChange={setInto} options={vaultOptions} />
          </div>
        )}
      </div>

      <div className="mt-5 flex items-center justify-end gap-2">
        <Button type="button" onClick={() => setStep({ kind: "source" })}>
          {t("Cancel")}
        </Button>
        <Button type="button" variant="primary" disabled={!stats.total || !into} onClick={() => void start()}>
          {tn("Import {count} item", "Import {count} items", stats.total)}
        </Button>
      </div>
    </div>
  );
}

// ───────────────────────────── 4. progress & summary ─────────────────────────────

function Importing({ step }: { step: Extract<Step, { kind: "importing" }> }) {
  const { done, total, title } = step.progress;
  const pct = total ? Math.round((done / total) * 100) : 0;
  return (
    <div className="rounded-xl bg-card p-5 ring-1 ring-line" role="status" aria-live="polite">
      <div className="text-[14px] font-medium">{t("Importing {fileName}…", { fileName: step.fileName })}</div>
      <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-line" role="progressbar" aria-valuemin={0} aria-valuemax={total} aria-valuenow={done}>
        <div className="h-full rounded-full bg-accent transition-[width] duration-200" style={{ width: `${pct}%` }} />
      </div>
      <div className="mt-2 flex justify-between text-[12px] text-fg2">
        <span className="truncate">{title ? t("Encrypting “{title}”", { title }) : t("Finishing…")}</span>
        <span>
          {t("{done} of {total}", { done, total })}
        </span>
      </div>
      <p className="mt-3 text-[12px] text-fg3">{t("Keep this window open until the import finishes.")}</p>
    </div>
  );
}

function Done({ step, onAgain }: { step: Extract<Step, { kind: "done" }>; onAgain: () => void }) {
  const { summary } = step;
  const cats = (Object.entries(summary.byCategory) as [CategoryId, number][]).sort((a, b) => b[1] - a[1]);
  const ok = summary.failed.length === 0;
  return (
    <div>
      <div className="flex flex-col items-center rounded-xl bg-card px-5 py-6 text-center ring-1 ring-line">
        <CheckCircle2 size={34} className={ok ? "text-success" : "text-warn"} />
        <div className="mt-2 text-[16px] font-semibold" data-testid="import-done">
          {tn("Imported {count} item", "Imported {count} items", summary.imported)}
        </div>
        <div className="mt-1 text-[12.5px] text-fg2">
          {[cats.map(([c, n]) => categoryCount(c, n)).join(", "), summary.files ? counts.attachment(summary.files) : "", summary.skipped ? tn("{count} duplicate skipped", "{count} duplicates skipped", summary.skipped) : ""].filter(Boolean).join(" · ")}
        </div>
        {summary.vaultsCreated.length > 0 && <div className="mt-1 text-[12.5px] text-fg2">{t("New vaults: {names}", { names: summary.vaultsCreated.map((v) => v.name).join(", ") })}</div>}
      </div>
      {summary.failed.length > 0 && (
        <Alert variant="destructive" className="mt-3">
          <AlertTriangle />
          <AlertTitle>{counts.problem(summary.failed.length)}</AlertTitle>
          <AlertDescription>
            <ul className="max-h-40 space-y-1 overflow-y-auto text-[12.5px]">
              {summary.failed.map((f, i) => (
                <li key={i}>
                  <span className="font-medium text-fg">{f.title}</span> — {f.message}
                </li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      )}
      {step.unencrypted && (
        <Alert variant="info" className="mt-3">
          <ShieldCheck />
          <AlertTitle>{t("Delete {fileName}", { fileName: step.fileName })}</AlertTitle>
          <AlertDescription>{t("The export file isn't encrypted: anyone who gets it can read your passwords. Delete it, and empty the trash, now that your items are safely in OpenPassword.")}</AlertDescription>
        </Alert>
      )}
      <div className="mt-4 flex justify-end">
        <Button type="button" onClick={onAgain}>
          {t("Import Another File")}
        </Button>
      </div>
    </div>
  );
}
