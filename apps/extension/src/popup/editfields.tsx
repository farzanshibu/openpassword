import {
  SOCIAL_PROVIDERS,
  estimateBits,
  formatCardNumber,
  formatOtp,
  generateEd25519,
  getUsername,
  hostname,
  inspectSshKey,
  parseOtp,
  signInMethods,
  socialProvider,
  strengthFromBits,
  STRENGTH_COLORS,
  templateText,
  toB64,
  totp,
  newId,
  type Address,
  type Field,
  type FileRef,
  type Item,
  type SshKeyInfo,
} from "@openpassword/core";
import { t } from "@openpassword/core/i18n/index";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { fitsWebsites } from "../shared/match.ts";
import { HIDDEN_VALUE, send } from "../shared/messages.ts";
import { Generator } from "./generator.tsx";
import { scanTab } from "./qr.ts";
import { Icon, Spinner, toast } from "./ui.tsx";
import type { ActiveTab } from "./vault.tsx";

/** what the fields need to know about where they are */
export interface EditContext {
  item: Item;
  accountId?: string;
  items: Item[];
  tab: ActiveTab | null;
  hideGenerated: boolean;
  /** the item's website, whose password rules generated passwords follow */
  url?: string;
  /** a window of its own: the popup would close when a file is chosen */
  ownWindow: boolean;
  onOwnWindow: () => void;
}

type FieldProps = { field: Field; onChange: (f: Field) => void; ctx: EditContext };

const failure = (e: unknown) => toast(e instanceof Error ? e.message : t("Something went wrong. Try again."));

/** A template's stored English label shows translated until it's edited; only what the person types is ever saved. */
export function TemplateInput({ value, onChange, ...props }: { value: string; onChange: (v: string) => void; className?: string; placeholder?: string; "aria-label": string }) {
  const [edited, setEdited] = useState(false);
  return (
    <input
      {...props}
      value={edited ? value : templateText(value)}
      onChange={(e) => {
        setEdited(true);
        onChange(e.target.value);
      }}
    />
  );
}

/** A concealed value of a vault that doesn't show it: it can be replaced, never seen, and emptying the box keeps it. */
function HiddenInput({ field, onChange }: Omit<FieldProps, "ctx">) {
  return (
    <input
      className="ed-in mono"
      autoComplete="off"
      spellCheck={false}
      aria-label={templateText(field.label)}
      placeholder={t("Hidden. Type to replace it.")}
      value={field.value === HIDDEN_VALUE ? "" : field.value}
      onChange={(e) => onChange({ ...field, value: e.target.value || HIDDEN_VALUE })}
    />
  );
}

function ConcealedInput({ field, onChange, ctx }: FieldProps) {
  const [shown, setShown] = useState(false);
  const [generator, setGenerator] = useState(false);
  const isPassword = field.purpose === "PASSWORD" || /password|pin|answer/i.test(field.label);
  const strength = isPassword && field.value ? strengthFromBits(estimateBits(field.value)) : null;
  return (
    <>
      <div className="ed-line">
        <input className="ed-in mono" type={shown ? "text" : "password"} autoComplete="new-password" spellCheck={false} aria-label={templateText(field.label || "password")} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />
        <button type="button" className="iconbtn small" title={shown ? t("Hide") : t("Reveal")} aria-label={shown ? t("Hide") : t("Reveal")} onClick={() => setShown(!shown)}>
          <Icon name={shown ? "eyeOff" : "eye"} />
        </button>
        {isPassword && (
          <button type="button" className="iconbtn small link" title={t("Generate password")} aria-label={t("Generate password")} aria-expanded={generator} onClick={() => setGenerator(!generator)}>
            <Icon name="wand" />
          </button>
        )}
      </div>
      {strength && !generator && (
        <div className="ed-strength">
          <div className="strength">
            <div style={{ width: `${strength.percent}%`, background: STRENGTH_COLORS[strength.label] }} />
          </div>
          <span>{t(strength.label)}</span>
        </div>
      )}
      {generator && (
        <div className="ed-gen">
          <Generator
            tab={ctx.tab}
            hide={ctx.hideGenerated}
            url={ctx.url}
            onUse={(value, recipe) => {
              onChange({ ...field, value, recipe });
              setGenerator(false);
              setShown(!ctx.hideGenerated);
            }}
          />
        </div>
      )}
    </>
  );
}

function OtpInput({ field, onChange, ctx }: FieldProps) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const valid = !field.value || !!parseOtp(field.value);
  useEffect(() => {
    const params = parseOtp(field.value);
    if (!params) return setCode("");
    let alive = true;
    const tick = () => void totp(params).then((c) => alive && setCode(`${formatOtp(c.code)} · ${t("{seconds} s", { seconds: c.remaining })}`));
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [field.value]);
  const scan = async () => {
    if (!ctx.tab) return;
    setBusy(true);
    try {
      onChange({ ...field, value: await scanTab(ctx.tab.id, ctx.item) });
      toast(t("QR code added"));
    } catch (e) {
      failure(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <div className="ed-line">
        <input className="ed-in mono" placeholder={t("otpauth:// link or setup key")} autoComplete="off" spellCheck={false} aria-label={templateText(field.label)} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value.trim() })} />
        {ctx.tab && fitsWebsites(ctx.item, ctx.tab.url) && (
          <button type="button" className="iconbtn small link" title={t("Scan the QR code on the page")} aria-label={t("Scan the QR code on the page")} disabled={busy} onClick={() => void scan()}>
            {busy ? <Spinner /> : <Icon name="qr" />}
          </button>
        )}
      </div>
      {!valid && <div className="ed-error">{t("That isn't a valid one-time password setup key.")}</div>}
      {code && <div className="note mono">{code}</div>}
    </>
  );
}

function SshKeyInput({ field, onChange }: FieldProps) {
  const [info, setInfo] = useState<SshKeyInfo | null>(null);
  useEffect(() => {
    let alive = true;
    void (field.value ? inspectSshKey(field.value) : Promise.resolve(null)).then((i) => alive && setInfo(i), () => alive && setInfo(null));
    return () => {
      alive = false;
    };
  }, [field.value]);
  const generate = async () => {
    try {
      onChange({ ...field, value: (await generateEd25519()).privateKey });
    } catch {
      toast(t("This browser can't generate Ed25519 keys. Paste an existing key instead."));
    }
  };
  return (
    <>
      <textarea className="ed-in mono" rows={field.value ? 4 : 2} spellCheck={false} aria-label={templateText(field.label)} placeholder={t("Paste a private key, or generate one")} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />
      {!field.value && (
        <button type="button" className="btn small" onClick={() => void generate()}>
          {t("Generate New Key")}
        </button>
      )}
      {info && (
        <div className="note">
          {info.keyType} {info.fingerprint && <span className="mono ed-break">{info.fingerprint}</span>}
        </div>
      )}
    </>
  );
}

const PART = 6 * 1024 * 1024;
const MAX_FILE = 50 * 1024 * 1024;

async function upload(file: File, item: Item, accountId?: string): Promise<FileRef> {
  if (file.size > MAX_FILE) throw new Error(t("Files can be up to 50 MB"));
  if (!file.size) throw new Error(t("That file is empty."));
  const parts = Math.ceil(file.size / PART);
  const uploadId = newId();
  for (let part = 0; part < parts; part++) {
    const data = toB64(new Uint8Array(await file.slice(part * PART, (part + 1) * PART).arrayBuffer()));
    const r = await send("attachFile", { uploadId, vaultId: item.vaultId, itemId: item.id, accountId, name: file.name, mime: file.type, part, parts, data });
    if (r.file) return r.file;
  }
  throw new Error(t("The file didn't arrive completely. Try again."));
}

const bytesText = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

function FileInput({ field, onChange, ctx }: FieldProps) {
  const ref = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const choose = () => (ctx.ownWindow ? ref.current?.click() : ctx.onOwnWindow());
  return (
    <div className="ed-line">
      {field.file && (
        <span className="ed-file grow">
          <Icon name="file" size={14} /> <span className="ed-ellipsis">{field.file.name}</span> <span className="note">{bytesText(field.file.size)}</span>
        </span>
      )}
      <button type="button" className={field.file ? "linkbtn" : "btn small"} disabled={busy} title={ctx.ownWindow ? undefined : t("Opens this item in a window of its own, which stays open while you choose")} onClick={choose}>
        {busy ? t("Encrypting & uploading…") : field.file ? t("Replace") : t("Choose File")}
      </button>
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
            onChange({ ...field, file: await upload(f, ctx.item, ctx.accountId), value: f.name });
          } catch (err) {
            failure(err);
          } finally {
            setBusy(false);
          }
        }}
      />
    </div>
  );
}

/** "Sign in with …": the provider, the account used there, and the login for that account */
function SignInInput({ field, onChange, ctx }: FieldProps) {
  // an older link to another item doesn't say the provider: its website does
  const id = field.signIn?.provider ?? signInMethods({ sections: [{ id: "", title: "", fields: [field] }] }, Object.fromEntries(ctx.items.map((i) => [i.id, i])))[0]?.provider.id ?? "google";
  const p = socialProvider(id);
  const known = SOCIAL_PROVIDERS.some((x) => x.id === p.id);
  const account = field.signIn?.account ?? "";
  const set = (provider: string, acct: string, ref: string | undefined) => {
    const to = socialProvider(provider);
    // a provider of one's own keeps its spelling
    const name = SOCIAL_PROVIDERS.includes(to) || !provider.trim() ? to.name : provider;
    const next: Field = { ...field, value: name, signIn: { provider: to.id, ...(acct.trim() ? { account: acct.trim() } : {}) } };
    if (ref) next.ref = ref;
    else delete next.ref;
    onChange(next);
  };
  const candidates = ctx.items.filter((i) => i.id !== ctx.item.id && i.category === "LOGIN" && i.websites.some((w) => w.url && p.accountDomains.some((d) => hostname(w.url) === d || hostname(w.url).endsWith(`.${d}`))));
  // another vault's item, or one that's gone: shown so that unlinking is a choice
  const missing = field.ref && !candidates.some((c) => c.id === field.ref);
  return (
    <div className="ed-stack">
      <select className="select" aria-label={t("Provider")} value={known ? p.id : "custom"} onChange={(e) => set(e.target.value === "custom" ? "" : e.target.value, account, undefined)}>
        {SOCIAL_PROVIDERS.map((x) => (
          <option key={x.id} value={x.id}>
            {x.name}
          </option>
        ))}
        <option value="custom">{t("Other…")}</option>
      </select>
      {!known && <input className="ed-in" aria-label={t("Provider name")} placeholder={t("Provider name")} value={field.value === "Another account" ? "" : field.value} onChange={(e) => set(e.target.value, account, undefined)} />}
      <input className="ed-in" type="email" spellCheck={false} autoComplete="off" aria-label={t("{name} account", { name: p.name })} placeholder={t("{name} account (optional)", { name: p.name })} value={account} onChange={(e) => set(known ? id : field.value, e.target.value, field.ref)} />
      {(candidates.length > 0 || missing) && (
        <select className="select" aria-label={t("Link to a {name} login", { name: p.name })} value={field.ref ?? ""} onChange={(e) => set(id, account || getUsername(ctx.items.find((i) => i.id === e.target.value) ?? { sections: [] }), e.target.value || undefined)}>
          <option value="">{t("Not linked to a login")}</option>
          {missing && <option value={field.ref}>{ctx.items.find((i) => i.id === field.ref)?.title ?? t("Item not available")}</option>}
          {candidates.map((c) => (
            <option key={c.id} value={c.id}>
              {getUsername(c) ? `${c.title} · ${getUsername(c)}` : c.title}
            </option>
          ))}
        </select>
      )}
    </div>
  );
}

function AddressInput({ field, onChange }: FieldProps) {
  const a: Address = field.address ?? { street: "", city: "", state: "", zip: "", country: "" };
  const box = (k: keyof Address, label: string) => <input className={`ed-in ${k}`} aria-label={label} placeholder={label} value={a[k]} onChange={(e) => onChange({ ...field, address: { ...a, [k]: e.target.value } })} />;
  return (
    <div className="ed-address">
      {box("street", t("street"))}
      {box("city", t("city"))}
      {box("state", t("state / province"))}
      {box("zip", t("zip / postal code"))}
      {box("country", t("country"))}
    </div>
  );
}

/** The input for a field's value, by its type. */
export function FieldInput(props: FieldProps): ReactNode {
  const { field, onChange, ctx } = props;
  const [hidden] = useState(field.value === HIDDEN_VALUE);
  if (hidden) return <HiddenInput field={field} onChange={onChange} />;
  const label = templateText(field.label);
  switch (field.type) {
    case "passkey":
      return (
        <div>
          {field.passkey ? `${field.passkey.rpId} · ${field.passkey.userName || field.passkey.userDisplayName}` : t("No passkey")}
          <div className="note">{t("Passkeys can't be edited. Remove it to stop using it on this site.")}</div>
        </div>
      );
    case "concealed":
      return <ConcealedInput {...props} />;
    case "otp":
      return <OtpInput {...props} />;
    case "sshKey":
      return <SshKeyInput {...props} />;
    case "file":
      return <FileInput {...props} />;
    case "address":
      return <AddressInput {...props} />;
    case "reference":
      return field.related ? <div>{ctx.items.find((i) => i.id === field.ref)?.title ?? t("Item not available")}</div> : <SignInInput {...props} />;
    case "creditCardNumber":
      return <input className="ed-in mono" inputMode="numeric" autoComplete="off" aria-label={label} value={formatCardNumber(field.value)} onChange={(e) => onChange({ ...field, value: e.target.value.replace(/\D/g, "").slice(0, 19) })} />;
    case "creditCardType":
    case "menu": {
      const options = [...new Set(["", ...(field.options ?? []), ...(field.value ? [field.value] : [])])];
      return (
        <select className="select ed-menu" aria-label={label} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })}>
          {options.map((o) => (
            <option key={o} value={o}>
              {o ? templateText(o) : "—"}
            </option>
          ))}
        </select>
      );
    }
    case "multiline":
      return <textarea className="ed-in" rows={3} aria-label={label} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />;
    default: {
      const type = { email: "email", phone: "tel", url: "url", date: "date", monthYear: "month" }[field.type as string] ?? "text";
      return <input className="ed-in" type={type} placeholder={field.type === "monthYear" ? "YYYY-MM" : undefined} autoComplete="off" spellCheck={false} aria-label={label} value={field.value} onChange={(e) => onChange({ ...field, value: e.target.value })} />;
    }
  }
}
