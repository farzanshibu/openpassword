import { formatOtp, parseOtp, totp } from "@openpassword/core";
import { t } from "@openpassword/core/i18n/index";
import { ALargeSmall } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Icon } from "./ui.tsx";

/** a layer over the popup; Escape closes it (and not the popup), and so does a click beside its content */
function Overlay({ label, className, onClose, children }: { label: string; className?: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      e.stopPropagation();
      onClose();
    };
    addEventListener("keydown", on, true);
    return () => removeEventListener("keydown", on, true);
  }, [onClose]);
  return (
    <div className={`overlay ${className ?? ""}`} role="dialog" aria-modal="true" aria-label={label} onClick={(e) => e.target === e.currentTarget && onClose()}>
      {children}
      <button className="iconbtn overlay-close" title={t("Close")} aria-label={t("Close")} autoFocus onClick={onClose}>
        <Icon name="close" />
      </button>
    </div>
  );
}

// ───────────── large type ─────────────

/** a value, or a one-time password's secret (its current code is shown) */
type Large = { value: string } | { otp: string };
let showLarge: ((v: Large) => void) | null = null;
export const largeType = (v: Large) => showLarge?.(v);

/** beyond this, one box per character helps nobody */
const LARGE_MAX = 400;

export function LargeTypeHost() {
  const [shown, setShown] = useState<Large | null>(null);
  const [code, setCode] = useState("");
  useEffect(() => {
    showLarge = setShown;
    return () => {
      showLarge = null;
    };
  }, []);
  useEffect(() => {
    if (!shown || !("otp" in shown)) return;
    const params = parseOtp(shown.otp);
    let alive = true;
    const tick = () => params && void totp(params).then((c) => alive && setCode(c.code));
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
      setCode("");
    };
  }, [shown]);
  if (!shown) return null;
  const value = "otp" in shown ? formatOtp(code) : shown.value;
  let n = 0;
  return (
    <Overlay label={t("Large type")} className="large" onClose={() => setShown(null)}>
      <div className="large-chars" data-value={value}>
        {Array.from(value.slice(0, LARGE_MAX)).map((c, i) =>
          c === "\n" ? (
            <div key={i} className="large-break" />
          ) : "otp" in shown && c === " " ? (
            <span key={i} className="large-gap" />
          ) : (
            <div key={i} className="large-char">
              <span className={/\d/.test(c) ? "mono pw-digit" : /[^\p{L}\d\s]/u.test(c) ? "mono pw-symbol" : "mono"}>{c === " " ? "␣" : c}</span>
              <small>{++n}</small>
            </div>
          ),
        )}
      </div>
    </Overlay>
  );
}

/** opens a value in large type; `onOpen` reports it like a reveal */
export function LargeTypeButton({ onOpen, ...v }: Large & { onOpen?: () => void }) {
  return (
    <button
      className="iconbtn small large-btn"
      title={t("Show in large type")}
      aria-label={t("Show in large type")}
      onClick={() => {
        largeType(v);
        onOpen?.();
      }}
    >
      <ALargeSmall size={17} aria-hidden="true" />
    </button>
  );
}

// ───────────── keyboard shortcuts ─────────────

export const isMac = /Mac/i.test(navigator.platform);
/** "⌘N" or "Ctrl+N" */
const mod = (key: string) => (isMac ? `⌘${key}` : `Ctrl+${key}`);

export function ShortcutsHelp({ onClose }: { onClose: () => void }) {
  const rows: [string, string][] = [
    [mod("N"), t("New item")],
    [mod("E"), t("Edit the item")],
    [mod("S"), t("Save the item you're editing")],
    [mod("G"), t("Password Generator")],
    [mod("C"), t("Copy the username")],
    [isMac ? "⇧⌘C" : "Ctrl+Shift+C", t("Copy the password")],
    ["↑ ↓", t("Previous or next item in the list")],
    ["↵", t("Fill the item, or open its website and fill it there")],
    [isMac ? "⇧⌘X" : "Ctrl+Shift+X", t("In a page: fill the focused field")],
  ];
  return (
    <Overlay label={t("Keyboard shortcuts")} onClose={onClose}>
      <div className="sheet" id="shortcuts">
        <h2>{t("Keyboard shortcuts")}</h2>
        <dl>
          {rows.map(([keys, what]) => (
            <div key={keys}>
              <dt>{what}</dt>
              <dd>
                <kbd>{keys}</kbd>
              </dd>
            </div>
          ))}
        </dl>
        <p className="note">{t("Some browsers keep a few of these for themselves; the buttons do the same.")}</p>
      </div>
    </Overlay>
  );
}
