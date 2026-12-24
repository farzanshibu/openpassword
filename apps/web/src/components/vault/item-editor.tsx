"use client";
import { Fragment, useEffect, useEffectEvent, useMemo, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  ChevronDown,
  Eye,
  EyeOff,
  GripVertical,
  KeyRound,
  MinusCircle,
  Paperclip,
  Plus,
  QrCode,
  SlidersHorizontal,
  Sparkles,
  Upload,
  X,
} from "lucide-react";
import {
  vaultCan,
  CATEGORY_MAP,
  buildTagTree,
  detectCardType,
  formatCardNumber,
  generateEd25519,
  hostname,
  inspectSshKey,
  itemFileIds,
  newId,
  newWebsite,
  normalizeSshAddress,
  normalizeUrl,
  parseSshAddress,
  parseOtp,
  securityAnswer,
  withHistory,
  type AutofillBehavior,
  type Field,
  type FieldType,
  type Item,
  type Section,
  type SshKeyInfo,
  type Website,
  SNIPPET_SECTION,
  categoryName,
  templateText,
} from "@openpassword/core";
import { Avatar, Button, IconButton, SelectMenu, cx, isMac } from "@/components/ui";
import { Menu, type MenuEntry } from "@/components/ui/menu";
import { confirmDialog } from "@/components/ui/modal";
import { toast, toastError } from "@/components/ui/toast";
import { CategoryIcon } from "@/components/icons/category-icon";
import { VaultIcon } from "@/components/icons/vault-icon";
import { StrengthMeter } from "@/components/auth/strength-meter";
import { navigate } from "@/lib/router";
import { markStartHere } from "@/lib/prefs";
import { moveItems, saveItem, uploadAttachment, useNeedsServer, useVault } from "@/lib/vault";
import { RelatedFieldInput } from "./related-items";
import { EnvironmentEditor, cleanVariables, isVariableField, variableProblems } from "./environment";
import { formatBytes, useTotp } from "./field-view";
import { PlacesEditor } from "./places";
import { SnippetEditor, checkSnippets } from "@/components/desktop/snippet-editor";
import { GeneratorPopover } from "./generator";
import { ui } from "./ui-store";
import { AddSignInMethodDialog, SignInMethodInput, SignInWithChooser } from "./social-login";
import { msg, t, tn } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

// ───────────────────────────── helpers ─────────────────────────────

const inputCls = "w-full bg-transparent text-[14px] text-fg outline-none placeholder:text-fg3";

for (const name of [msg("Text"), msg("URL"), msg("Email"), msg("Address"), msg("Date"), msg("One-Time Password"), msg("Password"), msg("Phone")]) void name;

const NEW_FIELD: Record<string, { type: FieldType; label: string }> = {
  Text: { type: "text", label: "text" },
  URL: { type: "url", label: "website" },
  Email: { type: "email", label: "email" },
  Address: { type: "address", label: "address" },
  Date: { type: "date", label: "date" },
  "One-Time Password": { type: "otp", label: msg("one-time password") },
  Password: { type: "concealed", label: "password" },
  Phone: { type: "phone", label: "phone" },
};

function makeField(type: FieldType, label: string, value = ""): Field {
  const f: Field = { id: newId(), type, label, value };
  if (type === "address") f.address = { street: "", city: "", state: "", zip: "", country: "" };
  return f;
}

async function scanQr(file: File): Promise<string | null> {
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const ctx = canvas.getContext("2d")!;
  ctx.drawImage(bitmap, 0, 0);
  const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const { default: jsQR } = await import("jsqr");
  return jsQR(data.data, data.width, data.height)?.data ?? null;
}

// ───────────────────────────── single field editor ─────────────────────────────

function ConcealedInput({ field, onChange, showGenerator }: { field: Field; onChange: (f: Field) => void; showGenerator: boolean }) {
  const [shown, setShown] = useState(false);
  return (
    <div>
      <div className="flex items-center gap-1">
        <input
          type={shown ? "text" : "password"}
          autoComplete="new-password"
          spellCheck={false}
          aria-label={templateText(field.label || "password")}
          className={cx(inputCls, "font-mono")}
          value={field.value}
          onChange={(e) => onChange({ ...field, value: e.target.value })}
        />
        <IconButton label={shown ? t("Hide") : t("Reveal")} size={24} onClick={() => setShown(!shown)} className="text-fg3">
          {shown ? <EyeOff size={15} /> : <Eye size={15} />}
        </IconButton>
        {showGenerator && (
          <GeneratorPopover
            trigger={
              <IconButton label={t("Generate password")} size={24} className="text-link hover:text-link">
                <KeyRound size={15} />
              </IconButton>
            }
            onUse={(pw, recipe) => (onChange({ ...field, value: pw, recipe }), setShown(true))}
          />
        )}
      </div>
      {showGenerator && field.value && <StrengthMeter password={field.value} compact />}
    </div>
  );
}

function OtpInput({ field, onChange }: { field: Field; onChange: (f: Field) => void }) {
  const t_ = useTotp(field.value);
  const fileRef = useRef<HTMLInputElement>(null);
  const valid = !field.value || !!parseOtp(field.value);
  return (
    <div>
      <div className="flex items-center gap-1">
        <input
          className={cx(inputCls, "font-mono text-[13px]")}
          placeholder={t("otpauth:// link or setup key")}
          spellCheck={false}
          value={field.value}
          onChange={(e) => onChange({ ...field, value: e.target.value.trim() })}
        />
        <button type="button" title={t("Scan QR code from an image")} aria-label={t("Scan QR code from an image")} onClick={() => fileRef.current?.click()} className="rounded p-1 text-link hover:bg-hover">
          <QrCode size={16} />
        </button>
        <input
          ref={fileRef}
          type="file"
          accept="image/*"
          hidden
          onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (!f) return;
            const text = await scanQr(f).catch(() => null);
            if (text && parseOtp(text)) {
              onChange({ ...field, value: text });
              toast(t("QR code added"));
            } else toast(t("No one-time password QR code found in that image"), { icon: "error" });
          }}
        />
      </div>
      {!valid && <div className="mt-1 text-[12px] text-danger">{t("That isn't a valid one-time password setup key.")}</div>}
      {t_ && <div className="mt-1 font-mono text-[12.5px] text-fg2">{t_.code.replace(/(\d{3})(\d{3})/, "$1 $2")} · {t_.remaining}s</div>}
    </div>
  );
}

function SshKeyInput({ field, onChange }: { field: Field; onChange: (f: Field) => void }) {
  const [info, setInfo] = useState<SshKeyInfo | null>(null);
  useEffect(() => {
    if (field.value) inspectSshKey(field.value).then(setInfo);
  }, [field.value]);
  return (
    <div>
      {field.value ? (
        <textarea rows={4} spellCheck={false} className={cx(inputCls, "resize-y font-mono text-[12px]")} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />
      ) : (
        <div className="flex flex-wrap gap-2 py-1">
          <Button
            size="sm"
            variant="primary"
            icon={<Sparkles size={13} />}
            onClick={async () => {
              try {
                const k = await generateEd25519();
                onChange({ ...field, value: k.privateKey });
              } catch {
                toast(t("This browser can't generate Ed25519 keys. Paste an existing key instead."), { icon: "error" });
              }
            }}
          >
            {t("Generate New Key")}
          </Button>
          <Button size="sm" onClick={async () => onChange({ ...field, value: (await navigator.clipboard.readText().catch(() => "")) || "" })}>
            {t("Paste Private Key")}
          </Button>
        </div>
      )}
      {info && field.value && (
        <div className="mt-1 text-[12px] text-fg2">
          {info.keyType}
          {info.fingerprint && <span className="ml-2 font-mono">{info.fingerprint}</span>}
        </div>
      )}
    </div>
  );
}

function FileInput({ field, onChange, vaultId, itemId }: { field: Field; onChange: (f: Field) => void; vaultId: string; itemId: string }) {
  const ref = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  return (
    <div className="flex items-center gap-2 py-0.5">
      {field.file ? (
        <>
          <Paperclip size={14} className="text-fg2" />
          <span className="truncate text-[14px]">{field.file.name}</span>
          <span className="text-[12px] text-fg3">{formatBytes(field.file.size)}</span>
          <button type="button" className="ml-auto text-[12.5px] font-medium text-link hover:underline" onClick={() => ref.current?.click()}>
            {t("Replace")}
          </button>
        </>
      ) : (
        <Button size="sm" loading={busy} icon={<Upload size={13} />} onClick={() => ref.current?.click()}>
          {busy ? t("Encrypting & uploading…") : t("Choose File")}
        </Button>
      )}
      <input
        ref={ref}
        type="file"
        hidden
        onChange={async (e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (!f) return;
          setBusy(true);
          try {
            onChange({ ...field, file: await uploadAttachment(vaultId, f, itemId), value: f.name });
          } catch (err) {
            toastError(err);
          } finally {
            setBusy(false);
          }
        }}
      />
    </div>
  );
}

/** Alert choices; a field without one follows its name (core's itemExpiry). */
const ALERT_DAYS = [7, 14, 30, 60, 90];

/** When to warn about a date: in Watchtower, on the item and (if turned on there) as a desktop notification. */
function AlertPicker({ field, onChange }: { field: Field; onChange: (f: Field) => void }) {
  const days = field.alertDays ?? (/expir|expires|valid until/i.test(field.label) ? 30 : 0);
  if (!field.value && !days) return null;
  const options = [0, ...ALERT_DAYS, ...(days > 0 && !ALERT_DAYS.includes(days) ? [days] : [])].sort((a, b) => a - b);
  return (
    <div className="mt-1 flex items-center gap-2 text-[12px] text-fg2">
      {t("Alert")}
      <SelectMenu
        label={t("Alert for {field}", { field: templateText(field.label) || t("date") })}
        size="sm"
        value={days}
        options={options.map((d) => ({ value: d, label: d ? tn("{count} day before", "{count} days before", d) : t("Off") }))}
        onChange={(alertDays) => onChange({ ...field, alertDays })}
      />
    </div>
  );
}

function FieldValueInput({ field, onChange, item }: { field: Field; onChange: (f: Field) => void; item: Item }) {
  switch (field.type) {
    case "passkey":
      return (
        <div className="py-0.5 text-[14px]">
          {field.passkey ? (
            <>
              {rich(t("Passkey for <b>{rpId}</b><span> · {userName}</span>"), { b: (c) => <b>{c}</b>, span: (c) => <span className="text-fg2">{c}</span> }, { rpId: field.passkey.rpId, userName: field.passkey.userName })}
              <div className="text-[12px] text-fg3">{t("Passkeys can't be edited. Remove it to stop using it on this site.")}</div>
            </>
          ) : (
            <span className="text-fg3">{t("No passkey")}</span>
          )}
        </div>
      );
    case "concealed":
      return <ConcealedInput field={field} onChange={onChange} showGenerator={field.purpose === "PASSWORD" || /password|pin|answer/i.test(field.label)} />;
    case "creditCardNumber":
      return (
        <input
          inputMode="numeric"
          autoComplete="cc-number"
          className={cx(inputCls, "font-mono tracking-wide")}
          value={formatCardNumber(field.value)}
          onChange={(e) => onChange({ ...field, value: e.target.value.replace(/\D/g, "").slice(0, 19) })}
        />
      );
    case "creditCardType":
    case "menu":
      return (
        <SelectMenu
          label={templateText(field.label)}
          size="sm"
          className="-ml-0.5 mt-0.5"
          value={field.value}
          onChange={(value) => onChange({ ...field, value })}
          options={["", ...(field.options ?? []), ...(field.value && !(field.options ?? []).includes(field.value) ? [field.value] : [])]
            .filter((v, i, a) => a.indexOf(v) === i)
            .map((o) => ({ value: o, label: o ? templateText(o) : "—" }))}
        />
      );
    case "date":
      return (
        <>
          <input type="date" aria-label={templateText(field.label)} className={inputCls} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />
          <AlertPicker field={field} onChange={onChange} />
        </>
      );
    case "monthYear":
      return (
        <>
          <input type="month" aria-label={templateText(field.label)} className={inputCls} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />
          <AlertPicker field={field} onChange={onChange} />
        </>
      );
    case "otp":
      return <OtpInput field={field} onChange={onChange} />;
    case "sshKey":
      return <SshKeyInput field={field} onChange={onChange} />;
    case "reference":
      return field.related ? <RelatedFieldInput field={field} /> : <SignInMethodInput field={field} onChange={onChange} selfId={item.id} />;
    case "file":
      return <FileInput field={field} onChange={onChange} vaultId={item.vaultId} itemId={item.id} />;
    case "multiline":
      return (
        <textarea
          rows={3}
          className={cx(inputCls, "resize-y font-mono text-[13px]")}
          value={field.value}
          onChange={(e) => onChange({ ...field, value: e.target.value })}
        />
      );
    case "address": {
      const a = field.address ?? { street: "", city: "", state: "", zip: "", country: "" };
      const set = (k: keyof typeof a, v: string) => onChange({ ...field, address: { ...a, [k]: v } });
      return (
        <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 pt-0.5">
          <input className={cx(inputCls, "col-span-2")} placeholder={t("street")} value={a.street} onChange={(e) => set("street", e.target.value)} />
          <input className={inputCls} placeholder={t("city")} value={a.city} onChange={(e) => set("city", e.target.value)} />
          <input className={inputCls} placeholder={t("state / province")} value={a.state} onChange={(e) => set("state", e.target.value)} />
          <input className={inputCls} placeholder={t("zip / postal code")} value={a.zip} onChange={(e) => set("zip", e.target.value)} />
          <input className={inputCls} placeholder={t("country")} value={a.country} onChange={(e) => set("country", e.target.value)} />
        </div>
      );
    }
    default:
      return (
        <input
          type={field.type === "email" ? "email" : field.type === "phone" ? "tel" : field.type === "url" ? "url" : "text"}
          autoComplete={field.purpose === "USERNAME" ? "username" : "off"}
          spellCheck={false}
          className={inputCls}
          value={field.value}
          onChange={(e) => onChange({ ...field, value: e.target.value })}
        />
      );
  }
}

function FieldRow({
  field,
  item,
  onChange,
  onRemove,
  drag,
}: {
  field: Field;
  item: Item;
  onChange: (f: Field) => void;
  onRemove?: () => void;
  drag: { onDragStart: () => void; onDragEnter: () => void; onDragEnd: () => void; dragging: boolean };
}) {
  const [handle, setHandle] = useState(false);
  return (
    <div
      draggable={handle}
      onDragStart={(e) => {
        e.dataTransfer.effectAllowed = "move";
        drag.onDragStart();
      }}
      onDragEnter={drag.onDragEnter}
      onDragOver={(e) => e.preventDefault()}
      onDragEnd={() => (drag.onDragEnd(), setHandle(false))}
      className={cx("group relative flex items-start gap-2 px-4 py-2 before:pointer-events-none before:absolute before:inset-y-2 before:left-0 before:w-[3px] before:rounded-r-full before:bg-accent before:opacity-0 before:transition-opacity focus-within:before:opacity-100", drag.dragging && "opacity-40")}
    >
      <span
        onMouseDown={() => setHandle(true)}
        onMouseUp={() => setHandle(false)}
        className="absolute -left-5 top-3 cursor-grab text-fg3 opacity-0 group-hover:opacity-100"
        aria-hidden
      >
        <GripVertical size={15} />
      </span>
      <div className="min-w-0 flex-1">
        <TemplateInput
          aria-label={t("Field label")}
          className="w-full bg-transparent text-[12px] font-medium text-label outline-none placeholder:text-label/60"
          value={field.label}
          placeholder={t("label")}
          onChange={(e) => onChange({ ...field, label: e.target.value })}
        />
        <div className="mt-0.5">
          <FieldValueInput field={field} onChange={onChange} item={item} />
        </div>
      </div>
      {onRemove && (
        <button type="button" aria-label={t("Remove {field}", { field: field.label ? templateText(field.label) : t("field") })} onClick={onRemove} className="mt-2.5 rounded-full text-danger/80 hover:text-danger">
          <MinusCircle size={18} />
        </button>
      )}
    </div>
  );
}

function useDragList<T>(list: T[], setList: (l: T[]) => void) {
  const from = useRef<number | null>(null);
  const [dragging, setDragging] = useState<number | null>(null);
  return (i: number) => ({
    dragging: dragging === i,
    onDragStart: () => ((from.current = i), setDragging(i)),
    onDragEnter: () => {
      if (from.current === null || from.current === i) return;
      const next = [...list];
      const [moved] = next.splice(from.current, 1);
      next.splice(i, 0, moved);
      from.current = i;
      setDragging(i);
      setList(next);
    },
    onDragEnd: () => ((from.current = null), setDragging(null)),
  });
}

function SectionFields({ section, item, onChange, removable }: { section: Section; item: Item; onChange: (s: Section) => void; removable: (f: Field) => boolean }) {
  const drag = useDragList(section.fields, (fields) => onChange({ ...section, fields }));
  return (
    <>
      {section.fields.map((f, i) => (
        <FieldRow
          key={f.id}
          field={f}
          item={item}
          drag={drag(i)}
          onChange={(nf) => {
            const fields = section.fields.map((x) => (x.id === f.id ? nf : x));
            // credit cards: fill in the card type from the number
            if (nf.type === "creditCardNumber") {
              const typeField = fields.find((x) => x.type === "creditCardType");
              const t_ = detectCardType(nf.value);
              if (typeField && t_ && !typeField.value) typeField.value = t_;
            }
            onChange({ ...section, fields });
          }}
          onRemove={removable(f) ? () => onChange({ ...section, fields: section.fields.filter((x) => x.id !== f.id) }) : undefined}
        />
      ))}
    </>
  );
}

// ───────────────────────────── websites ─────────────────────────────

/**
 * An input for a label or section title. A template's stored English text shows translated until it's edited; only
 * what the person types is ever saved.
 */
function TemplateInput({ value, onChange, ...props }: Omit<React.ComponentProps<"input">, "value"> & { value: string }) {
  const [edited, setEdited] = useState(false);
  return (
    <input
      {...props}
      value={edited ? value : templateText(value)}
      onChange={(e) => {
        setEdited(true);
        onChange?.(e);
      }}
    />
  );
}

const AUTOFILL: { value: AutofillBehavior; label: string; description: string }[] = [
  { value: "default", label: msg("Fill anywhere on this website"), description: msg("Including subdomains") },
  { value: "exact", label: msg("Only fill on this exact host"), description: msg("Matches the full domain and port") },
  { value: "never", label: msg("Never fill on this website"), description: msg("The website is kept for reference") },
];

/** `hosts`: an SSH key's servers (ssh:// addresses) instead of websites */
function WebsiteRows({ websites, onChange, hosts }: { websites: Website[]; onChange: (w: Website[]) => void; hosts?: boolean }) {
  const normalize = hosts ? normalizeSshAddress : normalizeUrl;
  const drag = useDragList(websites, onChange);
  return (
    <div className="mt-3 overflow-visible rounded-xl bg-card ring-1 ring-line">
      <div className="divide-y divide-line">
        {websites.map((w, i) => {
          const d = drag(i);
          return (
            <div
              key={w.id}
              draggable
              onDragStart={d.onDragStart}
              onDragEnter={d.onDragEnter}
              onDragOver={(e) => e.preventDefault()}
              onDragEnd={d.onDragEnd}
              className={cx("group relative flex items-center gap-2 px-4 py-2 before:pointer-events-none before:absolute before:inset-y-2 before:left-0 before:w-[3px] before:rounded-r-full before:bg-accent before:opacity-0 before:transition-opacity focus-within:before:opacity-100", d.dragging && "opacity-40")}
            >
              <span className="absolute -left-5 top-3.5 cursor-grab text-fg3 opacity-0 group-hover:opacity-100" aria-hidden>
                <GripVertical size={15} />
              </span>
              <div className="min-w-0 flex-1">
                <TemplateInput
                  aria-label={t("Website label")}
                  className="w-full bg-transparent text-[12px] font-medium text-fg outline-none"
                  value={w.label}
                  onChange={(e) => onChange(websites.map((x) => (x.id === w.id ? { ...x, label: e.target.value } : x)))}
                />
                <input
                  type={hosts ? "text" : "url"}
                  inputMode="url"
                  spellCheck={false}
                  autoCapitalize="none"
                  aria-label={hosts ? t("Server address") : undefined}
                  placeholder={hosts ? "ssh://git@github.com" : "https://example.com"}
                  className={cx(inputCls, "mt-0.5")}
                  value={w.url}
                  onChange={(e) => onChange(websites.map((x) => (x.id === w.id ? { ...x, url: e.target.value } : x)))}
                  onBlur={() => w.url && (hosts || !/^[a-z][a-z0-9+.-]*:/i.test(w.url)) && onChange(websites.map((x) => (x.id === w.id ? { ...x, url: normalize(x.url) } : x)))}
                />
                {hosts && w.url.trim() && !parseSshAddress(normalizeSshAddress(w.url)) && <div className="mt-1 text-[12px] text-danger">{t("Enter a server like ssh://user@example.com:22.")}</div>}
              </div>
              {!hosts && <Menu
                align="end"
                width={300}
                trigger={(
                  <button type="button" aria-label={t("Autofill behavior")} title={t("Autofill behavior")} className="rounded p-1 text-fg2 hover:bg-hover hover:text-fg">
                    <SlidersHorizontal size={16} />
                  </button>
                )}
                entries={[
                  { heading: t("Autofill behavior") },
                  ...AUTOFILL.map((a) => ({ label: t(a.label), description: t(a.description), checked: w.autofill === a.value, onSelect: () => onChange(websites.map((x) => (x.id === w.id ? { ...x, autofill: a.value } : x))) })),
                ]}
              />}
              <button type="button" aria-label={hosts ? t("Remove server") : t("Remove website")} onClick={() => onChange(websites.filter((x) => x.id !== w.id))} className="rounded-full text-danger/80 hover:text-danger">
                <MinusCircle size={18} />
              </button>
            </div>
          );
        })}
      </div>
      <button
        type="button"
        onClick={() => onChange([...websites, hosts ? { ...newWebsite(), label: "server" } : newWebsite()])}
        className={cx("flex w-full items-center gap-1.5 px-4 py-2.5 text-[13px] font-medium text-link hover:bg-hover/60", websites.length > 0 && "border-t border-line")}
      >
        <Plus size={14} /> {" "}{hosts ? t("add another server") : t("add another website")}
      </button>
    </div>
  );
}

// ───────────────────────────── tags ─────────────────────────────

function TagInput({ tags, onChange }: { tags: string[]; onChange: (t_: string[]) => void }) {
  const items = useVault((s) => s.items);
  const [text, setText] = useState("");
  const [focus, setFocus] = useState(false);
  const all = useMemo(() => {
    const out: string[] = [];
    const walk = (nodes: ReturnType<typeof buildTagTree>) => nodes.forEach((n) => (out.push(n.path), walk(n.children)));
    walk(buildTagTree(Object.values(items)));
    return out;
  }, [items]);
  const suggestions = all.filter((t_) => !tags.includes(t_) && t_.toLowerCase().includes(text.toLowerCase())).slice(0, 8);
  const add = (t_: string) => {
    const v = t_.trim().replace(/\/+/g, "/").replace(/^\/|\/$/g, "");
    if (v && !tags.includes(v)) onChange([...tags, v]);
    setText("");
  };
  return (
    <div className="relative mt-3 rounded-xl bg-card px-4 py-2.5 ring-1 ring-line transition-shadow focus-within:ring-accent/60">
      <div className="text-[12px] font-medium text-label">{t("tags")}</div>
      <div className="mt-1 flex flex-wrap items-center gap-1.5">
        {tags.map((t_) => (
          <span key={t_} className="inline-flex items-center gap-1 rounded-full bg-sel px-2.5 py-0.5 text-[12.5px]">
            {t_}
            <button type="button" aria-label={t("Remove tag {t_}", { t_ })} onClick={() => onChange(tags.filter((x) => x !== t_))} className="text-fg3 hover:text-fg">
              <X size={12} />
            </button>
          </span>
        ))}
        <input
          className={cx(inputCls, "min-w-[120px] flex-1")}
          placeholder={tags.length ? "" : t("Add tags (use / to nest)")}
          value={text}
          onFocus={() => setFocus(true)}
          onBlur={() => setTimeout(() => setFocus(false), 150)}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if ((e.key === "Enter" || e.key === ",") && text.trim()) {
              e.preventDefault();
              add(text);
            }
            if (e.key === "Backspace" && !text && tags.length) onChange(tags.slice(0, -1));
          }}
        />
      </div>
      {focus && (suggestions.length > 0 || text.trim()) && (
        <div className="absolute left-3 right-3 top-full z-20 mt-1 rounded-lg bg-menu p-1 shadow-pop ring-1 ring-line">
          {text.trim() && !all.includes(text.trim()) && (
            <button type="button" onMouseDown={() => add(text)} className="block w-full rounded-md px-3 py-1.5 text-left text-[13px] hover:bg-accent hover:text-white">
              {t("Create tag “{text}”", { text: text.trim() })}
            </button>
          )}
          {suggestions.map((s) => (
            <button key={s} type="button" onMouseDown={() => add(s)} className="block w-full rounded-md px-3 py-1.5 text-left text-[13px] hover:bg-accent hover:text-white">
              {s}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

// ───────────────────────────── the editor ─────────────────────────────

const hostnameOr = (item: Item) => {
  const u = item.websites.find((w) => w.url.trim())?.url;
  return u ? hostname(u) : "";
};

export function ItemEditor({ item: initial, mode, onBack }: { item: Item; mode: "new" | "edit"; onBack?: () => void }) {
  const [item, setItem] = useState<Item>(() => structuredClone(initial));
  const [targetVault, setTargetVault] = useState(initial.vaultId);
  const [saving, setSaving] = useState(false);
  // Vaults I can create items in (moving an item there on save also needs Delete items where it is now).
  const vaults = useVault(useShallow((s) => s.vaults.filter((v) => vaultCan(v, "create_items") || v.id === item.vaultId)));
  const me = useVault((s) => s.me)!;
  // offline: attachments and moving to another vault need the server (other changes are kept on this device)
  const noAttach = useNeedsServer("attach");
  const noMove = useNeedsServer("move");
  const titleRef = useRef<HTMLInputElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const dirty = JSON.stringify(item) !== JSON.stringify(initial) || targetVault !== initial.vaultId;
  const def = CATEGORY_MAP[item.category];
  const isKey = item.category === "SSH_KEY";
  const [addingPlace, setAddingPlace] = useState(false);

  useEffect(() => {
    ui.set({ dirty });
  }, [dirty]);
  useEffect(() => () => ui.set({ dirty: false }), []);
  useEffect(() => {
    if (mode === "new") titleRef.current?.focus();
  }, [mode]);

  // "Add sign-in method": null = closed; `replacePassword` when it came from "No password? I sign in with…"
  const [signIn, setSignIn] = useState<{ provider: string | null; replacePassword: boolean } | null>(null);
  const hasSignIn = item.sections.some((sec) => sec.fields.some((f) => f.type === "reference"));
  const update = (patch: Partial<Item>) => setItem((i) => ({ ...i, ...patch }));
  const setSection = (s: Section) => setItem((i) => ({ ...i, sections: i.sections.map((x) => (x.id === s.id ? s : x)) }));
  const templateLabels = new Set(def.fields.map((f) => f.label));
  const addToMain = (f: Field) => setItem((i) => ({ ...i, sections: i.sections.map((s, n) => (n === 0 ? { ...s, fields: [...s.fields, f] } : s)) }));

  const cancel = async () => {
    if (dirty && !(await confirmDialog({ title: t("Discard changes?"), message: t("Your changes to this item won't be saved."), confirmLabel: t("Discard"), danger: true }))) return;
    if (mode === "new") ui.closeNewItem();
    else ui.set({ editingId: null });
  };

  const save = async () => {
    if (saving) return;
    setSaving(true);
    if (item.category === "ENVIRONMENT" && variableProblems(item).size) {
      setSaving(false);
      toast(t("Fix the variable names marked in red first."), { icon: "error" });
      return;
    }
    const snippets = checkSnippets(item, targetVault);
    if (snippets.problem) {
      setSaving(false);
      toast(snippets.problem, { icon: "error" });
      return;
    }
    const title =
      item.title.trim() ||
      (item.websites[0]?.url ? hostname(item.websites[0].url) : "") ||
      `Untitled ${def.name}`;
    const cleaned: Item = {
      ...(item.category === "ENVIRONMENT" ? cleanVariables(item) : item),
      title,
      websites: item.websites.filter((w) => w.url.trim()).map((w) => ({ ...w, url: isKey ? normalizeSshAddress(w.url) : normalizeUrl(w.url) })),
      sections: (item.category === "ENVIRONMENT" ? cleanVariables(item) : snippets.item).sections.filter((s, i) => i === 0 || s.fields.length || s.title.trim()),
      updatedAt: Date.now(),
      updatedBy: me.id,
    };
    try {
      // A new item without attachments is created in the chosen vault directly (also offline); attachments are
      // encrypted with the first vault's key, so an item with some is moved there after saving.
      const direct = mode === "new" && !itemFileIds(cleaned).length;
      let saved = mode === "edit" ? await saveItem(withHistory(initial, cleaned, me.id)) : await saveItem({ ...cleaned, ...(direct ? { vaultId: targetVault } : {}), createdAt: Date.now() });
      if (targetVault !== saved.vaultId) {
        const before = new Set(Object.keys(useVault.getState().items));
        await moveItems([saved.id], targetVault);
        const movedId = Object.keys(useVault.getState().items).find((id) => !before.has(id));
        if (movedId) saved = useVault.getState().items[movedId];
      }
      if (mode === "new") {
        ui.closeNewItem();
        markStartHere("item");
        navigate({ itemId: saved.id });
        toast(t("Saved “{title}”", { title: saved.title }));
      } else {
        ui.set({ editingId: null });
        if (saved.id !== initial.id) navigate({ itemId: saved.id });
      }
    } catch (e) {
      toastError(e);
    } finally {
      setSaving(false);
    }
  };

  // ⌘S / Ctrl+S to save, Esc to cancel
  const onKey = useEffectEvent((e: KeyboardEvent) => {
    if ((isMac() ? e.metaKey : e.ctrlKey) && e.key.toLowerCase() === "s") {
      e.preventDefault();
      save();
    } else if (e.key === "Escape" && mode === "edit" && !document.querySelector("[role=dialog],[role=menu]")) {
      cancel();
    }
  });
  useEffect(() => {
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const addMore: MenuEntry[] = [
    {
      label: t("Security Questions"),
      description: t("Generate unique answers for extra security"),
      onSelect: () =>
        setItem((i) => ({
          ...i,
          sections: [
            ...i.sections,
            {
              id: newId(),
              title: t("Security Questions"),
              fields: [makeField("text", "question"), makeField("concealed", "answer", securityAnswer())],
            },
          ],
        })),
    },
    "separator",
    ...Object.entries(NEW_FIELD).map(([label, spec]) => ({ label: t(label), onSelect: () => addToMain(makeField(spec.type, spec.label)) })),
    { label: t("Sign-in Method…"), description: t("Sign in with Google, Apple, GitHub…"), onSelect: () => setSignIn({ provider: null, replacePassword: false }) },
    { label: t("Location"), description: t("A place where you need this item"), onSelect: () => setAddingPlace(true) },
    "separator",
    { label: t("Section"), onSelect: () => setItem((i) => ({ ...i, sections: [...i.sections, { id: newId(), title: "", fields: [makeField("text", "text")] }] })) },
    "separator",
    { label: t("Attach a File"), disabled: !!noAttach, description: noAttach ?? undefined, onSelect: () => fileRef.current?.click() },
  ];

  const main = item.sections[0];
  const vault = vaults.find((v) => v.id === targetVault);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="mx-auto w-full max-w-[680px] px-7 pb-10 pt-5 sm:px-9">
          <div className="flex items-center gap-3">
            <button type="button" onClick={mode === "new" ? onBack : undefined} className="relative shrink-0" aria-label={mode === "new" ? t("Change category") : categoryName(def)} title={mode === "new" ? t("Change category") : categoryName(def)}>
              <CategoryIcon category={item.category} size={60} url={item.websites.find((w) => w.url.trim())?.url} title={item.title || hostnameOr(item)} />
              {mode === "new" && (
                <span className="absolute -bottom-1 -right-1 flex size-5 items-center justify-center rounded-md bg-elev ring-1 ring-line-strong">
                  <ChevronDown size={13} />
                </span>
              )}
            </button>
            <input
              ref={titleRef}
              aria-label={t("Title")}
              placeholder={t("Enter a title")}
              className="h-12 min-w-0 flex-1 rounded-lg bg-input px-4 text-[22px] font-semibold outline-none ring-1 ring-line placeholder:text-fg3 focus:ring-2 focus:ring-accent"
              value={item.title}
              onChange={(e) => update({ title: e.target.value })}
            />
          </div>

          {item.category === "ENVIRONMENT" ? (
            <>
              <EnvironmentEditor item={item} onChange={setItem} />
              {/* anything else kept on the item, like an attached file */}
              {item.sections.some((sec) => sec.fields.some((f) => !isVariableField(f))) && (
                <div className="mt-3 divide-y divide-line rounded-xl bg-card ring-1 ring-line">
                  {item.sections.map((sec) => (
                    <Fragment key={sec.id}>
                      {sec.fields.filter((f) => !isVariableField(f)).map((f) => (
                        <FieldRow
                          key={f.id}
                          field={f}
                          item={item}
                          drag={{ dragging: false, onDragStart: () => {}, onDragEnter: () => {}, onDragEnd: () => {} }}
                          onChange={(next) => setSection({ ...sec, fields: sec.fields.map((x) => (x.id === f.id ? next : x)) })}
                          onRemove={() => setSection({ ...sec, fields: sec.fields.filter((x) => x.id !== f.id) })}
                        />
                      ))}
                    </Fragment>
                  ))}
                </div>
              )}
            </>
          ) : (
            <>
            {main.fields.length > 0 && (
              <div className="mt-5 rounded-xl bg-card ring-1 ring-line">
                <div className="divide-y divide-line">
                  <SectionFields section={main} item={item} onChange={setSection} removable={(f) => !templateLabels.has(f.label) || !!f.file || f.type === "otp"} />
                </div>
              </div>
            )}

            {item.category === "LOGIN" && mode === "new" && !hasSignIn && !main.fields.some((f) => f.purpose === "PASSWORD" && f.value) && (
              <SignInWithChooser onChoose={(provider) => setSignIn({ provider, replacePassword: true })} />
            )}
            {item.category === "LOGIN" && (hasSignIn || mode === "edit") && (
              <button type="button" onClick={() => setSignIn({ provider: null, replacePassword: false })} className="mt-2 flex items-center gap-1.5 px-1 text-[13px] font-medium text-link hover:underline">
                <Plus size={14} /> {" "}{t("add sign-in method")}
              </button>
            )}
            <AddSignInMethodDialog
              open={!!signIn}
              item={item}
              initialProvider={signIn?.provider}
              onClose={() => setSignIn(null)}
              onAdd={(next) => {
                const replace = signIn?.replacePassword;
                setItem(
                  replace
                    ? { ...next, sections: next.sections.map((sec, n) => (n === 0 ? { ...sec, fields: sec.fields.filter((f) => !(f.purpose === "PASSWORD" && !f.value)) } : sec)) }
                    : next,
                );
                setSignIn(null);
              }}
            />

            {(item.websites.length > 0 || def.website) && <WebsiteRows hosts={isKey} websites={item.websites} onChange={(websites) => update({ websites })} />}
            {item.websites.length === 0 && !def.website && (
              <button type="button" onClick={() => update({ websites: [isKey ? { ...newWebsite(), label: "server" } : newWebsite()] })} className="mt-3 flex items-center gap-1.5 px-1 text-[13px] font-medium text-link hover:underline">
                <Plus size={14} /> {" "}{isKey ? t("add a server this key is for") : t("add website")}
              </button>
            )}

            <Menu
              width={300}
              trigger={(
                <button
                  type="button"
               
                  className={cx("mt-3 flex h-9 w-full items-center gap-1.5 rounded-lg bg-addmore px-4 text-[13px] font-medium text-link ring-1 ring-accent/20 hover:brightness-110", "aria-expanded:ring-accent/50")}
                >
                  <Plus size={15} /> {" "}{t("add more")}
                  <ChevronDown size={15} className="ml-auto" />
                </button>
              )}
              entries={addMore}
            />
            <input
              ref={fileRef}
              type="file"
              hidden
              onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (!f) return;
                try {
                  const ref = await uploadAttachment(item.vaultId, f, item.id);
                  addToMain({ ...makeField("file", "file", f.name), file: ref });
                  toast(t("Attached {name}", { name: f.name }));
                } catch (err) {
                  toastError(err);
                }
              }}
            />

            {item.sections.slice(1).filter((s) => s.id !== SNIPPET_SECTION).map((s) => (
              <div key={s.id} className="mt-4">
                <div className="mb-1.5 flex items-center gap-2 px-1">
                  <TemplateInput
                    aria-label={t("Section title")}
                    className="flex-1 bg-transparent text-[12px] font-semibold uppercase tracking-wide text-fg2 outline-none placeholder:text-fg3"
                    placeholder={t("Section title")}
                    value={s.title}
                    onChange={(e) => setSection({ ...s, title: e.target.value })}
                  />
                  <button type="button" className="text-[12px] text-danger hover:underline" onClick={() => setItem((i) => ({ ...i, sections: i.sections.filter((x) => x.id !== s.id) }))}>
                    {t("Remove section")}
                  </button>
                </div>
                <div className="rounded-xl bg-card ring-1 ring-line">
                  <div className="divide-y divide-line">
                    <SectionFields section={s} item={item} onChange={setSection} removable={() => true} />
                  </div>
                  <Menu
                    width={220}
                    trigger={(
                      <button type="button" className="flex w-full items-center gap-1.5 border-t border-line px-4 py-2.5 text-[13px] font-medium text-link hover:bg-hover/60">
                        <Plus size={14} /> {" "}{t("add field")}
                      </button>
                    )}
                    entries={Object.entries(NEW_FIELD).map(([label, spec]) => ({
                      label: t(label),
                      onSelect: () => setSection({ ...s, fields: [...s.fields, makeField(spec.type, spec.label)] }),
                    }))}
                  />
                </div>
              </div>
            ))}
            </>
          )}

          <PlacesEditor places={item.locations ?? []} onChange={(locations) => update({ locations })} adding={addingPlace} setAdding={setAddingPlace} />

          <div className="relative mt-3 rounded-xl bg-card px-4 py-2.5 ring-1 ring-line transition-shadow focus-within:ring-accent/60">
            <div className="text-[12px] font-medium text-label">{t("notes")}</div>
            <textarea
              aria-label={t("Notes")}
              rows={item.category === "SECURE_NOTE" ? 10 : 3}
              placeholder={item.category === "SECURE_NOTE" ? t("Write a note… (Markdown supported)") : t("Add notes")}
              className={cx(inputCls, "mt-0.5 resize-y leading-relaxed")}
              value={item.notes}
              onChange={(e) => update({ notes: e.target.value })}
            />
          </div>

          {item.category !== "ENVIRONMENT" && <SnippetEditor item={item} vaultId={targetVault} onChange={setItem} />}

          <TagInput tags={item.tags} onChange={(tags) => update({ tags })} />
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-2 border-t border-line bg-menu px-4 py-3">
        <div className="flex min-w-0 items-center rounded-lg ring-1 ring-line-strong">
          <span className="hidden items-center gap-1.5 border-r border-line-strong px-2.5 py-1.5 text-[13px] sm:flex">
            <Avatar name={me.name} color={me.avatarColor} size={18} />
            <span className="max-w-[120px] truncate">{me.name}</span>
          </span>
          <Menu
            width={240}
            trigger={(
              <button type="button" className="flex items-center gap-1.5 px-2.5 py-1.5 text-[13px] hover:bg-hover">
                {vault && <VaultIcon icon={vault.icon} color={vault.color} size={16} />}
                <span className="max-w-[140px] truncate">{vault?.name ?? t("Choose vault")}</span>
                <ChevronDown size={14} className="text-fg2" />
              </button>
            )}
            entries={[
              { heading: t("Save in vault") },
              ...vaults.map((v) => {
                // moving an existing item needs the server
                const why = mode === "edit" && v.id !== initial.vaultId ? noMove : null;
                return { label: v.name, icon: <VaultIcon icon={v.icon} color={v.color} size={15} />, checked: v.id === targetVault, disabled: !!why, description: why ?? undefined, onSelect: () => setTargetVault(v.id) };
              }),
            ]}
          />
        </div>
        <div className="flex-1" />
        <Button onClick={cancel}>{t("Cancel")}</Button>
        <Button variant="primary" onClick={save} loading={saving} className="min-w-[70px]">
          {t("Save")}
        </Button>
      </div>
    </div>
  );
}
