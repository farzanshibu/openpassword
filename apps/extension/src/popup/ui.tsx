import { iconDomain as iconDomainOf, sha256, toB64 } from "@openpassword/core";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { send, type PublicState } from "../shared/messages.ts";
import { platform } from "../shared/platform.ts";
import { t } from "@openpassword/core/i18n/index";
import { dateLocale } from "../shared/i18n.ts";

/** The OpenPassword mark (brand/masters/mark.svg; paths from brand/masters/logo-64.json). */
export function Logo({ size = 32 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-label="OpenPassword" role="img">
      <defs>
        <linearGradient id="lg-opw" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#4063f0" />
          <stop offset="1" stopColor="#353fd6" />
        </linearGradient>
      </defs>
      <path d="M32,0c31.81,0 32,0.19 32,32c0,31.81 -0.19,32 -32,32c-31.81,0 -32,-0.19 -32,-32c0,-31.81 0.19,-32 32,-32z" fill="url(#lg-opw)" />
      {size <= 24 ? (
        <path d="M12.08,32c0,-11 8.92,-19.92 19.92,-19.92c1.57,0 3.1,0.18 4.57,0.53c0.59,0.14 1.07,0.59 1.23,1.18c0.17,0.59 0,1.22 -0.43,1.65c-2.81,2.81 -7.76,7.76 -8.79,8.79c-0.12,0.12 -0.26,0.23 -0.42,0.31c-2.71,1.39 -4.56,4.22 -4.56,7.47c0,4.64 3.76,8.4 8.4,8.4c3.25,0 6.08,-1.85 7.47,-4.56c0.08,-0.15 0.18,-0.3 0.31,-0.42c1.04,-1.04 5.99,-5.99 8.79,-8.79c0.43,-0.43 1.06,-0.59 1.65,-0.43c0.59,0.17 1.04,0.64 1.18,1.23c0.34,1.47 0.53,2.99 0.53,4.57c0,11 -8.92,19.92 -19.92,19.92c-11,0 -19.92,-8.92 -19.92,-19.92zM46.14,12.68c2.03,1.39 3.79,3.15 5.19,5.19c0.46,0.67 0.37,1.57 -0.2,2.14c-1.42,1.42 -4.11,4.11 -5.96,5.96c-0.39,0.39 -0.93,0.56 -1.47,0.47c-0.54,-0.09 -1,-0.44 -1.23,-0.93c-0.83,-1.73 -2.23,-3.13 -3.96,-3.96c-0.49,-0.24 -0.84,-0.69 -0.93,-1.23c-0.09,-0.54 0.08,-1.09 0.47,-1.47c1.85,-1.85 4.54,-4.54 5.96,-5.96c0.57,-0.57 1.47,-0.66 2.14,-0.2z" fill="#f8fafe" />
      ) : (
        <>
          <path d="M14.37,32c0,-9.74 7.89,-17.63 17.63,-17.63c1.09,0 2.15,0.1 3.19,0.29c0.63,0.11 1.14,0.57 1.33,1.18c0.19,0.61 0.03,1.28 -0.43,1.73c-2.08,2.08 -5.1,5.1 -6.05,6.05c-0.19,0.19 -0.42,0.33 -0.68,0.42c-3.34,1.1 -5.75,4.25 -5.75,7.96c0,4.63 3.75,8.39 8.39,8.39c3.71,0 6.86,-2.41 7.96,-5.75c0.08,-0.25 0.23,-0.49 0.42,-0.68c0.96,-0.96 3.98,-3.98 6.05,-6.05c0.45,-0.45 1.12,-0.62 1.73,-0.43c0.61,0.19 1.06,0.7 1.18,1.33c0.19,1.03 0.29,2.1 0.29,3.19c0,9.74 -7.89,17.63 -17.63,17.63c-9.74,0 -17.63,-7.89 -17.63,-17.63z" fill="#f8fafe" />
          <path d="M43.4,14.87c2.32,1.44 4.29,3.4 5.73,5.73c0.42,0.68 0.32,1.56 -0.25,2.12c-1.07,1.07 -2.87,2.87 -4.29,4.29c-0.4,0.4 -0.97,0.58 -1.53,0.47c-0.56,-0.1 -1.03,-0.48 -1.26,-1c-0.84,-1.91 -2.38,-3.45 -4.29,-4.29c-0.52,-0.23 -0.89,-0.7 -1,-1.26c-0.1,-0.56 0.07,-1.13 0.47,-1.53c1.42,-1.42 3.22,-3.22 4.29,-4.29c0.56,-0.56 1.44,-0.67 2.12,-0.25z" fill="#b0cbff" />
        </>
      )}
    </svg>
  );
}

const PATHS: Record<string, ReactNode> = {
  search: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
    </>
  ),
  lock: (
    <>
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </>
  ),
  copy: (
    <>
      <rect x="9" y="9" width="12" height="12" rx="2" />
      <path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1" />
    </>
  ),
  eye: (
    <>
      <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  eyeOff: (
    <>
      <path d="M9.9 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.2M6.6 6.6A17 17 0 0 0 2 12s3.5 7 10 7a9.7 9.7 0 0 0 5.4-1.6" />
      <path d="M14.1 14.1a3 3 0 1 1-4.2-4.2M2 2l20 20" />
    </>
  ),
  back: <path d="M15 18l-6-6 6-6" />,
  plus: <path d="M12 5v14M5 12h14" />,
  updown: <path d="m7 15 5 5 5-5M7 9l5-5 5 5" />,
  external: (
    <>
      <path d="M14 3h7v7M21 3l-9 9" />
      <path d="M19 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5" />
    </>
  ),
  key: (
    <>
      <circle cx="15.5" cy="8.5" r="5.5" />
      <path d="M2.6 18.4 9 12M5 16l2.5 2.5M7.5 13.5 10 16" />
    </>
  ),
  vault: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <circle cx="12" cy="12" r="3.5" />
      <path d="M12 8.5V7M12 17v-1.5M7 20v1M17 20v1" />
    </>
  ),
  wand: <path d="m15 4 1 2 2 1-2 1-1 2-1-2-2-1 2-1zM5 20 16 9M18 13l.7 1.3L20 15l-1.3.7L18 17l-.7-1.3L16 15l1.3-.7z" />,
  settings: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z" />
    </>
  ),
  refresh: (
    <>
      <path d="M21 12a9 9 0 0 1-15.5 6.2L3 16M3 12a9 9 0 0 1 15.5-6.2L21 8" />
      <path d="M21 3v5h-5M3 21v-5h5" />
    </>
  ),
  more: (
    <>
      <circle cx="12" cy="5" r="1.3" />
      <circle cx="12" cy="12" r="1.3" />
      <circle cx="12" cy="19" r="1.3" />
    </>
  ),
  check: <path d="M20 6 9 17l-5-5" />,
  globe: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
    </>
  ),
  logout: <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" />,
  fill: <path d="M4 12h12M12 6l6 6-6 6M20 4v16" />,
  close: <path d="M18 6 6 18M6 6l12 12" />,
  edit: <path d="M4 20h4L19 9a2.8 2.8 0 0 0-4-4L4 16zM14 6l4 4" />,
  minus: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M8 12h8" />
    </>
  ),
  star: <path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1.1 6.2-5.6-3-5.6 3 1.1-6.2L3 9.6l6.2-.9z" />,
  archive: <path d="M3 4h18v5H3zM5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9M10 13h4" />,
  trash: <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5" />,
  history: (
    <>
      <path d="M3 12a9 9 0 1 0 3-6.7L3 8" />
      <path d="M3 3v5h5M12 7v5l3 2" />
    </>
  ),
  keyboard: (
    <>
      <rect x="2" y="6" width="20" height="12" rx="2" />
      <path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10" />
    </>
  ),
  qr: <path d="M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM18 18h2v2h-2zM18 14h2M14 20h2" />,
  tag: (
    <>
      <path d="M3 12V4a1 1 0 0 1 1-1h8l9 9-9 9z" />
      <circle cx="7.5" cy="7.5" r="1" />
    </>
  ),
  pin: (
    <>
      <path d="M12 21s7-6 7-11a7 7 0 1 0-14 0c0 5 7 11 7 11z" />
      <circle cx="12" cy="10" r="2.5" />
    </>
  ),
  window: <path d="M4 5h16v14H4zM4 9h16" />,
  sliders: <path d="M4 7h10M18 7h2M4 17h4M12 17h8M16 5v4M10 15v4" />,
  chevron: <path d="m6 9 6 6 6-6" />,
  file: <path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8zM14 3v5h5" />,
  cloudOff: <path d="M2 2l20 20M5.8 7.6A6 6 0 0 0 7 19h10.5M21.4 15.6A4.5 4.5 0 0 0 17.5 9h-1.3A7 7 0 0 0 9.5 5.2" />,
};

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg className={className} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {PATHS[name]}
    </svg>
  );
}

const AVATAR_COLORS = ["#4f7cff", "#6b4ff5", "#e5484d", "#30a46c", "#f76b15", "#0090ff", "#d6409f", "#12a594"];

// ───────────── website logos (the server's icon service, through the background's cache) ─────────────

const icons = new Map<string, string | null>();
const waiting = new Map<string, ((v: string | null) => void)[]>();
let batch: Set<string> | null = null;

function requestIcon(domain: string): Promise<string | null> {
  if (icons.has(domain)) return Promise.resolve(icons.get(domain)!);
  return new Promise((resolve) => {
    waiting.set(domain, [...(waiting.get(domain) ?? []), resolve]);
    if (batch) return void batch.add(domain);
    batch = new Set([domain]);
    // one request for everything the list renders at once
    setTimeout(() => {
      const domains = [...batch!];
      batch = null;
      send("icons", { domains })
        .then((r) => r.icons, () => ({}) as Record<string, string | null>)
        .then((got) => {
          for (const d of domains) {
            const v = got[d] ?? null;
            if (d in got) icons.set(d, v);
            for (const w of waiting.get(d) ?? []) w(v);
            waiting.delete(d);
          }
        });
    }, 30);
  });
}

/** a site's logo (data: URL) or null */
export function useIcon(domain: string | null | undefined): string | null {
  const [src, setSrc] = useState<string | null>(domain ? (icons.get(domain) ?? null) : null);
  useEffect(() => {
    if (!domain) return setSrc(null);
    let alive = true;
    void requestIcon(domain).then((v) => alive && setSrc(v));
    return () => {
      alive = false;
    };
  }, [domain]);
  return src;
}

/**
 * The site's logo from your server's icon service; else (Chrome) the favicon from the browser's own cache;
 * else a letter tile. `domain` overrides the domain taken from `url` (providers' logos).
 */
export function ItemAvatar({ title, url, large, domain, color: brand }: { title: string; url?: string; large?: boolean; domain?: string | null; color?: string }) {
  const [failed, setFailed] = useState(false);
  const logo = useIcon(domain !== undefined ? domain : url ? iconDomainOf(url) : null);
  const letter = (title.trim()[0] ?? "?").toUpperCase();
  const color = brand ?? AVATAR_COLORS[(letter.charCodeAt(0) || 0) % AVATAR_COLORS.length];
  // Chrome's favicon cache (the "favicon" permission); other browsers show the letter
  const canFavicon = !brand && !!url && /^https?:/i.test(url) && typeof chrome !== "undefined" && !!chrome.runtime?.getURL && platform() === "chrome";
  const src = logo ?? (canFavicon ? `${chrome.runtime.getURL("/_favicon/")}?pageUrl=${encodeURIComponent(url!)}&size=32` : "");
  return (
    <div className={`avatar${large ? " lg" : ""}${logo ? " logo" : ""}`} style={failed || !src ? { background: color, color: "#fff", border: 0 } : undefined}>
      {src && !failed ? <img src={src} alt="" onError={() => setFailed(true)} /> : letter}
    </div>
  );
}

/** Password text with digits and symbols colored like the web app. */
export function ColoredPassword({ value }: { value: string }) {
  return (
    <span className="mono">
      {Array.from(value).map((c, i) => (
        <span key={i} className={/\d/.test(c) ? "pw-digit" : /[^A-Za-z0-9\s]/.test(c) ? "pw-symbol" : undefined}>
          {c}
        </span>
      ))}
    </span>
  );
}

// ───────────── toast + clipboard ─────────────

interface ToastAction {
  label: string;
  run: () => void;
}
let showToast: ((message: string, action?: ToastAction) => void) | null = null;
export const toast = (message: string, action?: ToastAction) => showToast?.(message, action);

export function Toaster() {
  const [text, setText] = useState<string | null>(null);
  const [action, setAction] = useState<ToastAction | null>(null);
  const timer = useRef<number>(0);
  useEffect(() => {
    showToast = (message, act) => {
      setText(message);
      setAction(act ?? null);
      clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setText(null), act ? 6000 : 2200);
    };
    return () => {
      showToast = null;
    };
  }, []);
  if (!text) return null;
  return (
    <div className="toast" role="status">
      <Icon name="check" size={14} />
      <span>{text}</span>
      {action && (
        <button
          className="linkbtn"
          onClick={() => {
            setText(null);
            action.run();
          }}
        >
          {action.label}
        </button>
      )}
    </div>
  );
}

/** Copies to the clipboard; the background clears it again after 90 seconds. */
export function useCopy() {
  return useCallback(async (value: string, what = t("Copied")) => {
    try {
      await navigator.clipboard.writeText(value);
      toast(t("{what} · clears in 90 s", { what }));
      await send("clipboardCopied", { hash: toB64(await sha256(value)) });
    } catch {
      toast(t("Couldn't copy"));
    }
  }, []);
}

/** "14:05" today, otherwise "12 Dec 2026, 14:05" */
export function whenText(time: number): string {
  const d = new Date(time);
  return d.toDateString() === new Date().toDateString()
    ? t("today at {time}", { time: d.toLocaleTimeString(dateLocale(), { hour: "2-digit", minute: "2-digit" }) })
    : d.toLocaleString(dateLocale(), { dateStyle: "medium", timeStyle: "short" });
}

/** Offline (read-only) notice: what the popup shows and when it was last synced. */
export function OfflineBar({ state, onReconnect }: { state: PublicState; onReconnect: () => void }) {
  if (!state.offline) return null;
  return (
    <div className="offline-bar" role="status" aria-live="polite">
      <Icon name="cloudOff" size={14} />
      {state.reconnect ? (
        <div className="txt">
          <strong>{t("Your server is reachable again.")}</strong> {t("Unlock OpenPassword again to reconnect and sync.")}{" "}
          <button className="linkbtn" onClick={onReconnect}>
            {t("Unlock to reconnect")}
          </button>
        </div>
      ) : (
        <div className="txt">
          <strong>{t("You're offline.")}</strong> {state.lastSyncedAt ? t("Showing the copy saved on this device, last synced {when}.", { when: whenText(state.lastSyncedAt) }) : t("Showing the copy saved on this device.")} {t("Changes can't be saved until OpenPassword reconnects.")}
        </div>
      )}
    </div>
  );
}

export function Spinner({ size = 16 }: { size?: number }) {
  return <Icon name="refresh" size={size} className="spin" />;
}

export function Switch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <label className="switch">
      <input type="checkbox" role="switch" aria-label={label} checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span />
    </label>
  );
}
