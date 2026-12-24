"use client";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import { Copy, Download, Link2, Eye, EyeOff, ExternalLink, FileText, History, KeyRound, MoreHorizontal, Maximize2 } from "lucide-react";
import {
  CATEGORY_MAP,
  STRENGTH_COLORS,
  decodeJwt,
  secretReference,
  wifiQrText,
  detectCardType,
  formatCardNumber,
  formatOtp,
  inspectSshKey,
  isAkpJwk,
  normalizeUrl,
  parseOtp,
  totp,
  type Field,
  type Item,
  type SshKeyInfo,
  templateText,
} from "@openpassword/core";
import QRCode from "qrcode";
import { cx } from "@/components/ui";
import { Menu, type MenuEntry } from "@/components/ui/menu";
import { toastError } from "@/components/ui/toast";
import { copyText } from "@/lib/clipboard";
import { usePrefs } from "@/lib/prefs";
import { strengthOf } from "@/lib/strength";
import { saveAttachment, useVault } from "@/lib/vault";
import { ui } from "./ui-store";
import { SignInMethodView } from "./social-login";
import { RelatedFieldView } from "./related-items";
import { reportUsage, usageField, useCan } from "@/lib/vault-model";
import { t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";
import { uiLocale } from "@/lib/locale";

/** Password characters with digits and symbols colored, like the large-type and reveal views. */
export function PasswordChars({ value, className }: { value: string; className?: string }) {
  return (
    <span className={cx("break-all font-mono", className)}>
      {[...value].map((c, i) => (
        <span key={i} className={/[0-9]/.test(c) ? "pw-digit" : /[^A-Za-z0-9\s]/.test(c) ? "pw-symbol" : undefined}>
          {c}
        </span>
      ))}
    </span>
  );
}

export const DOTS = "••••••••••";

export function formatDate(v: string, type: "date" | "monthYear"): string {
  if (!v) return "";
  const [y, m, d] = v.split("-").map(Number);
  if (type === "monthYear") return m ? `${String(m).padStart(2, "0")}/${y}` : String(y);
  const dt = new Date(y, (m || 1) - 1, d || 1);
  return dt.toLocaleDateString(uiLocale(), { year: "numeric", month: "long", day: "numeric" });
}

export function formatBytes(n: number): string {
  if (n < 1024) return t("{n} B", { n });
  if (n < 1024 * 1024) return t("{toFixed} KB", { toFixed: (n / 1024).toFixed(1) });
  return t("{toFixed} MB", { toFixed: (n / 1024 / 1024).toFixed(1) });
}

/** One label/value row in the detail card with hover actions. */
export function FieldShell({
  label,
  children,
  onCopy,
  actions,
  menu,
  labelClass,
  below,
}: {
  label: ReactNode;
  children: ReactNode;
  onCopy?: () => void;
  actions?: ReactNode;
  menu?: MenuEntry[];
  labelClass?: string;
  below?: ReactNode;
}) {
  return (
    <div className="group relative flex items-start gap-2 px-4 py-2.5 hover:bg-hover/60">
      <div className="min-w-0 flex-1">
        <div className={cx("text-[12px] text-fg2", labelClass)}>{label}</div>
        <div
          className={cx("mt-0.5 min-h-[20px] text-[14px] leading-snug", onCopy && "cursor-pointer")}
          onClick={(e) => {
            if (!onCopy || (e.target as HTMLElement).closest("a,button")) return;
            if (window.getSelection()?.toString()) return;
            onCopy();
          }}
          title={onCopy ? t("Click to copy") : undefined}
        >
          {children}
        </div>
        {below}
      </div>
      <div className="flex shrink-0 items-center gap-0.5 self-center opacity-0 transition-opacity group-focus-within:opacity-100 group-hover:opacity-100">
        {actions}
        {onCopy && (
          <button onClick={onCopy} className="rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover">
            {t("Copy")}
          </button>
        )}
        {menu && menu.length > 0 && (
          <Menu
            align="end"
            width={220}
            trigger={(
              <button aria-label={t("More actions")} className="rounded-md p-1 text-fg2 hover:bg-hover hover:text-fg">
                <MoreHorizontal size={16} />
              </button>
            )}
            entries={menu}
          />
        )}
      </div>
    </div>
  );
}

function StrengthLine({ value }: { value: string }) {
  const s = strengthOf(value);
  const color = STRENGTH_COLORS[s.label];
  return (
    <div className="mt-1.5 flex items-center gap-2">
      <div className="h-[3px] w-24 overflow-hidden rounded-full bg-line">
        <div className="h-full rounded-full" style={{ width: `${s.percent}%`, background: color }} />
      </div>
      <span className="text-[11.5px] font-medium" style={{ color }}>
        {t(s.label)}
      </span>
    </div>
  );
}

/** "Copy Secret Reference": the opw:// address programs use for this field (docs/ci-cd.md, opw read) */
function referenceEntry(item: Item, field: Field): MenuEntry[] {
  if (item.trashedAt || item.archivedAt) return [];
  return [
    {
      label: t("Copy Secret Reference"),
      icon: <Link2 size={14} />,
      onSelect: () => {
        const { vaults, items } = useVault.getState();
        copyText(secretReference(item, field, vaults, Object.values(items)), t("Secret reference copied"));
      },
    },
  ];
}

/** what a JSON Web Token says (read on this device; its signature isn't checked) */
function JwtDetails({ value }: { value: string }) {
  const [now] = useState(() => Date.now());
  const jwt = decodeJwt(value);
  if (!jwt) return null;
  const when = jwt.expiresAt == null ? "" : new Date(jwt.expiresAt).toLocaleString(uiLocale());
  return (
    <details className="mt-1.5 text-[12.5px]" data-jwt>
      <summary className="cursor-pointer text-fg2">
        {t("JSON Web Token")}
        {when && <span className={jwt.expiresAt! < now ? "text-danger" : undefined}> · {jwt.expiresAt! < now ? t("expired {date}", { date: when }) : t("expires {date}", { date: when })}</span>}
      </summary>
      <pre className="mt-1 overflow-x-auto rounded-md bg-input p-2 font-mono text-[12px]">{JSON.stringify({ header: jwt.header, payload: jwt.payload }, null, 2)}</pre>
    </details>
  );
}

function WifiQr({ item }: { item: Item }) {
  const text = wifiQrText(item);
  const [src, setSrc] = useState("");
  useEffect(() => {
    let alive = true;
    if (text) void QRCode.toDataURL(text, { margin: 1, width: 360 }).then((s) => alive && setSrc(s));
    return () => {
      alive = false;
    };
  }, [text]);
  if (!text || !src) return null;
  return (
    <div className="mt-2 flex items-center gap-3" data-wifi-qr>
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={src} alt={t("QR code to join this Wi-Fi network")} width={132} height={132} className="rounded-lg bg-white p-1" />
      <span className="text-[12.5px] text-fg2">{t("Scan with a phone's camera to join this Wi-Fi network.")}</span>
    </div>
  );
}

function ConcealedField({ field, item, isPassword }: { field: Field; item: Item; isPassword: boolean }) {
  const always = usePrefs((p) => p.revealConcealed);
  // "View and copy passwords" (enforced by the apps only: the vault key decrypts everything)
  const allowed = useCan(item.vaultId, "view_and_copy_passwords");
  const canHistory = useCan(item.vaultId, "view_item_history");
  const [shownState, setShown] = useState(always);
  const shown = allowed && shownState;
  const card = field.type === "creditCardNumber";
  const display = card ? formatCardNumber(field.value) : field.value;
  const menu: MenuEntry[] = allowed ? [{ label: t("Show in Large Type"), icon: <Maximize2 size={14} />, onSelect: () => ui.set({ largeType: field.value }) }] : [];
  if (isPassword && item.history.length && canHistory) menu.push({ label: t("Password History"), icon: <History size={14} />, onSelect: () => ui.set({ historyItemId: item.id }) });
  if (allowed) menu.push(...referenceEntry(item, field));
  const wifi = item.category === "WIRELESS_ROUTER" && field.label.toLowerCase() === "wireless network password";
  return (
    <FieldShell
      label={templateText(field.label)}
      onCopy={
        allowed
          ? () => {
              reportUsage(item, "copy", usageField(field));
              copyText(card ? field.value.replace(/\s/g, "") : field.value, t("{capital} copied", { capital: capital(templateText(field.label)) }), { sensitive: true });
            }
          : undefined
      }
      actions={
        allowed ? (
          <button
            onClick={() => {
              if (!shown) reportUsage(item, "reveal", usageField(field));
              setShown(!shown);
            }}
            className="rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover"
          >
            {shown ? t("Hide") : t("Reveal")}
          </button>
        ) : undefined
      }
      menu={menu.length ? menu : undefined}
      below={
        <>
          {isPassword && field.type === "concealed" && allowed && <StrengthLine value={field.value} />}
          {shown && <JwtDetails value={field.value} />}
          {shown && wifi && <WifiQr item={item} />}
        </>
      }
    >
      {shown ? (
        card ? <span className="font-mono tracking-wide">{display}</span> : <PasswordChars value={field.value} />
      ) : card ? (
        <span className="font-mono tracking-wide">•••• •••• •••• {field.value.replace(/\D/g, "").slice(-4)}</span>
      ) : (
        <span className="tracking-[0.15em] text-fg2">{DOTS}</span>
      )}
      {!allowed && (
        <span className="ml-2 text-[11.5px] text-fg3" title={t("Your permissions in this vault don't include viewing and copying passwords. Apps can still fill it.")}>
          {t("Hidden by vault permissions")}
        </span>
      )}
    </FieldShell>
  );
}

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

export function OtpRing({ remaining, period, size = 18 }: { remaining: number; period: number; size?: number }) {
  const r = size / 2 - 2;
  const c = 2 * Math.PI * r;
  const frac = remaining / period;
  return (
    <svg width={size} height={size} className="-rotate-90" aria-hidden>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--line-strong)" strokeWidth="2.5" />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke={remaining <= 5 ? "var(--danger)" : "var(--accent)"}
        strokeWidth="2.5"
        strokeDasharray={c}
        strokeDashoffset={c * (1 - frac)}
        strokeLinecap="round"
        style={{ transition: "stroke-dashoffset 1s linear" }}
      />
    </svg>
  );
}

export function useTotp(value: string) {
  const [state, setState] = useState<{ code: string; remaining: number; period: number } | null>(null);
  useEffect(() => {
    const p = parseOtp(value);
    if (!p) return;
    let alive = true;
    const tick = () => totp(p).then((r) => alive && setState({ ...r, period: p.period }));
    tick();
    const t_ = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(t_);
    };
  }, [value]);
  return parseOtp(value) ? state : null;
}

function OtpField({ field, item }: { field: Field; item: Item }) {
  const allowed = useCan(item.vaultId, "view_and_copy_passwords");
  const t_ = useTotp(allowed ? field.value : "");
  if (!allowed) {
    return (
      <FieldShell label={templateText(field.label) || t("one-time password")}>
        <span className="tracking-[0.15em] text-fg2">••• •••</span>
        <span className="ml-2 text-[11.5px] text-fg3">{t("Hidden by vault permissions")}</span>
      </FieldShell>
    );
  }
  return (
    <FieldShell label={templateText(field.label) || t("one-time password")} onCopy={t_ ? () => (reportUsage(item, "copy", "otp"), copyText(t_.code, t("One-time password copied"), { sensitive: true })) : undefined}>
      {t_ ? (
        <span className="flex items-center gap-2.5">
          <span className="font-mono text-[15px] tracking-wider">{formatOtp(t_.code)}</span>
          <OtpRing remaining={t_.remaining} period={t_.period} />
          <span className="text-[12px] text-fg3">{t_.remaining}s</span>
        </span>
      ) : (
        <span className="text-danger">{t("Invalid one-time password setup")}</span>
      )}
    </FieldShell>
  );
}

function SshKeyField({ field, item }: { field: Field; item: Item }) {
  const [info, setInfo] = useState<SshKeyInfo | null>(null);
  useEffect(() => {
    inspectSshKey(field.value).then(setInfo);
  }, [field.value]);
  return (
    <>
      <ConcealedField field={{ ...field, type: "concealed" }} item={{ ...item, history: [] }} isPassword={false} />
      {info?.publicKey && (
        <FieldShell label={t("public key")} onCopy={() => copyText(info.publicKey, t("Public key copied"))}>
          <span className="line-clamp-2 break-all font-mono text-[12.5px]">{info.publicKey}</span>
        </FieldShell>
      )}
      {info?.fingerprint && (
        <FieldShell label={t("fingerprint")} onCopy={() => copyText(info.fingerprint, t("Fingerprint copied"))}>
          <span className="break-all font-mono text-[12.5px]">{info.fingerprint}</span>
        </FieldShell>
      )}
      {info && (
        <FieldShell label={t("key type")}>
          {info.keyType}
          {info.encrypted ? ` ${t("(passphrase protected)")}` : ""}
        </FieldShell>
      )}
    </>
  );
}

function FileField({ field, item }: { field: Field; item: Item }) {
  const [busy, setBusy] = useState(false);
  const f = field.file!;
  const download = async () => {
    setBusy(true);
    try {
      await saveAttachment(item.vaultId, f);
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <FieldShell
      label={templateText(field.label) || t("file")}
      actions={
        <button onClick={download} disabled={busy} className="flex items-center gap-1 rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover">
          <Download size={13} /> {busy ? t("Downloading…") : t("Download")}
        </button>
      }
    >
      <span className="flex items-center gap-2">
        <FileText size={16} className="text-fg2" />
        <span className="truncate">{f.name}</span>
        <span className="text-[12px] text-fg3">{formatBytes(f.size)}</span>
      </span>
    </FieldShell>
  );
}

/** "ES256", or an ML-DSA name with a note that it's post-quantum */
export function passkeyAlgorithm(field: Field): string {
  const jwk: unknown = field.passkey?.privateKeyJwk;
  return isAkpJwk(jwk) ? t("{algorithm} (post-quantum)", { algorithm: jwk.alg }) : "ES256";
}

function PasskeyField({ field }: { field: Field }) {
  const p = field.passkey!;
  return (
    <FieldShell label={templateText(field.label) || t("passkey")}>
      <span className="flex items-center gap-2">
        <KeyRound size={15} className="text-link" />
        <span>
          {rich(t("Passkey for <b>{rpId}</b>"), { b: (c) => <b>{c}</b> }, { rpId: p.rpId })}
          {p.userName && <span className="text-fg2"> · {p.userName}</span>}
        </span>
      </span>
      <span className="mt-0.5 block text-[12px] text-fg3">
        {[t("Created {date}", { date: new Date(p.createdAt).toLocaleDateString(uiLocale(), { year: "numeric", month: "short", day: "numeric" }) }), p.lastUsedAt ? t("last used {date}", { date: new Date(p.lastUsedAt).toLocaleDateString(uiLocale(), { month: "short", day: "numeric" }) }) : "", passkeyAlgorithm(field), t("sign in with the OpenPassword browser extension")].filter(Boolean).join(" · ")}
      </span>
    </FieldShell>
  );
}

export function FieldView({ field, item }: { field: Field; item: Item }) {
  switch (field.type) {
    case "passkey":
      return field.passkey ? <PasskeyField field={field} /> : null;
    case "concealed":
    case "creditCardNumber":
      return <ConcealedField field={field} item={item} isPassword={field.purpose === "PASSWORD" || /password/i.test(field.label)} />;
    case "otp":
      return <OtpField field={field} item={item} />;
    case "sshKey":
      return <SshKeyField field={field} item={item} />;
    case "reference":
      return field.related ? <RelatedFieldView field={field} /> : <SignInMethodView field={field} />;
    case "file":
      return <FileField field={field} item={item} />;
    case "url":
      return (
        <FieldShell
          label={templateText(field.label)}
          onCopy={() => copyText(field.value, t("Copied"))}
          actions={
            <a href={normalizeUrl(field.value)} target="_blank" rel="noopener noreferrer" className="rounded-md p-1 text-fg2 hover:bg-hover hover:text-fg" aria-label={t("Open")}>
              <ExternalLink size={15} />
            </a>
          }
        >
          <a href={normalizeUrl(field.value)} target="_blank" rel="noopener noreferrer" className="break-all text-link hover:underline">
            {field.value}
          </a>
        </FieldShell>
      );
    case "email":
      return (
        <FieldShell label={templateText(field.label)} onCopy={() => copyText(field.value, t("Email copied"))}>
          <a href={`mailto:${field.value}`} className="text-link hover:underline">
            {field.value}
          </a>
        </FieldShell>
      );
    case "phone":
      return (
        <FieldShell label={templateText(field.label)} onCopy={() => copyText(field.value, t("Phone number copied"))}>
          <a href={`tel:${field.value}`} className="hover:underline">
            {field.value}
          </a>
        </FieldShell>
      );
    case "date":
    case "monthYear":
      return (
        <FieldShell label={templateText(field.label)} onCopy={() => copyText(formatDate(field.value, field.type as "date"), t("Copied"))}>
          {formatDate(field.value, field.type)}
        </FieldShell>
      );
    case "address": {
      const a = field.address!;
      const lines = [a.street, [a.city, a.state, a.zip].filter(Boolean).join(", "), a.country].filter(Boolean);
      return (
        <FieldShell label={templateText(field.label)} onCopy={() => copyText(lines.join("\n"), t("Address copied"))}>
          {lines.map((l, i) => (
            <div key={i}>{l}</div>
          ))}
        </FieldShell>
      );
    }
    case "creditCardType":
      return <FieldShell label={templateText(field.label)}>{templateText(field.value)}</FieldShell>;
    case "multiline":
      return (
        <FieldShell label={templateText(field.label)} onCopy={() => copyText(field.value, t("Copied"))}>
          <span className="whitespace-pre-wrap break-words font-mono text-[13px]">{field.value}</span>
        </FieldShell>
      );
    default:
      return (
        <FieldShell
          label={templateText(field.label)}
          onCopy={() => {
            if (field.purpose === "USERNAME") reportUsage(item, "copy", "username");
            copyText(field.value, t("{capital} copied", { capital: capital(templateText(field.label) || t("Value")) }));
          }}
          menu={referenceEntry(item, field)}
          below={<JwtDetails value={field.value} />}
        >
          <span className="break-words">{field.type === "menu" ? templateText(field.value) : field.value}</span>
        </FieldShell>
      );
  }
}

export function cardTypeOf(item: Item): string | null {
  const t_ = item.sections[0]?.fields.find((f) => f.type === "creditCardType")?.value;
  const n = item.sections[0]?.fields.find((f) => f.type === "creditCardNumber")?.value;
  return t_ || (n ? detectCardType(n) : null);
}

export const categoryName = (item: Item) => t(CATEGORY_MAP[item.category].name);

// ───────────────────────────── tiny, safe markdown for notes ─────────────────────────────

function inline(text: string, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\[[^\]]+\]\((https?:\/\/[^)\s]+)\)|https?:\/\/[^\s)]+)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t_ = m[0];
    const k = `${key}-${n++}`;
    if (t_.startsWith("**")) out.push(<strong key={k}>{t_.slice(2, -2)}</strong>);
    else if (t_.startsWith("`")) out.push(<code key={k} className="rounded bg-card px-1 font-mono text-[12.5px]">{t_.slice(1, -1)}</code>);
    else if (t_.startsWith("*")) out.push(<em key={k}>{t_.slice(1, -1)}</em>);
    else if (t_.startsWith("[")) {
      const label = t_.slice(1, t_.indexOf("]"));
      out.push(
        <a key={k} href={m[2]} target="_blank" rel="noopener noreferrer" className="text-link hover:underline">
          {label}
        </a>,
      );
    } else
      out.push(
        <a key={k} href={t_} target="_blank" rel="noopener noreferrer" className="break-all text-link hover:underline">
          {t_}
        </a>,
      );
    last = m.index + t_.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export function Markdown({ text }: { text: string }) {
  const blocks: ReactNode[] = [];
  const lines = text.split("\n");
  let list: { ordered: boolean; items: string[] } | null = null;
  const flush = () => {
    if (!list) return;
    const L = list.ordered ? "ol" : "ul";
    blocks.push(
      <L key={blocks.length} className={cx("my-1 pl-5", list.ordered ? "list-decimal" : "list-disc")}>
        {list.items.map((it, i) => (
          <li key={i}>{inline(it, `l${blocks.length}-${i}`)}</li>
        ))}
      </L>,
    );
    list = null;
  };
  lines.forEach((line, i) => {
    const ul = line.match(/^\s*[-*]\s+(.*)/);
    const ol = line.match(/^\s*\d+[.)]\s+(.*)/);
    if (ul || ol) {
      const ordered = !!ol;
      if (!list || list.ordered !== ordered) {
        flush();
        list = { ordered, items: [] };
      }
      list.items.push((ul ?? ol)![1]);
      return;
    }
    flush();
    const h = line.match(/^(#{1,3})\s+(.*)/);
    if (h) {
      blocks.push(
        <div key={i} className={cx("font-semibold", h[1].length === 1 ? "mt-2 text-[17px]" : "mt-1.5 text-[15px]")}>
          {inline(h[2], `h${i}`)}
        </div>,
      );
    } else if (line.trim() === "---") blocks.push(<hr key={i} className="my-2 border-line" />);
    else if (!line.trim()) blocks.push(<div key={i} className="h-2" />);
    else blocks.push(<div key={i}>{inline(line, `p${i}`)}</div>);
  });
  flush();
  return <div className="break-words text-[14px] leading-relaxed">{blocks.map((b, i) => <Fragment key={i}>{b}</Fragment>)}</div>;
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  return (
    <button aria-label={t("Copy {label}", { label })} onClick={() => copyText(value, t("{label} copied", { label }))} className="rounded p-1 text-fg2 hover:bg-hover hover:text-fg">
      <Copy size={14} />
    </button>
  );
}

export function RevealToggle({ shown, onToggle }: { shown: boolean; onToggle: () => void }) {
  return (
    <button aria-label={shown ? t("Hide") : t("Reveal")} onClick={onToggle} className="rounded p-1 text-fg2 hover:bg-hover hover:text-fg">
      {shown ? <EyeOff size={15} /> : <Eye size={15} />}
    </button>
  );
}
