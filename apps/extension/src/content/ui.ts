/**
 * In-page UI in a closed shadow root with isolated styles: the field badge, the inline menu, the
 * save/update banner, passkey dialogs and toasts. Clicks only count when they are trusted (real input).
 * Everything is built with DOM calls and textContent — no HTML strings — so page or item text can never
 * become markup.
 */
import { send, type UiResult, type UiRowKind, type UiSpec, type UiRow } from "../shared/messages.ts";
import { msg, t } from "@openpassword/core/i18n/index";

type Child = Node | string | null | undefined | false;

/** element with attributes (class, data-*, aria-*…) and children (strings become text nodes) */
export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, string | undefined> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined) el.setAttribute(k, v);
  for (const c of children) if (c !== null && c !== undefined && c !== false) el.append(c);
  return el;
}

const SVG = "http://www.w3.org/2000/svg";
function s(tag: string, attrs: Record<string, string | number>, ...children: SVGElement[]): SVGElement {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  el.append(...children);
  return el;
}

// The OpenPassword mark (brand/masters/logo-64.json): tile, the open O and its key, and the one-tone small size (≤ 24 px)
const LOGO = {
  tile: "M32,0c31.81,0 32,0.19 32,32c0,31.81 -0.19,32 -32,32c-31.81,0 -32,-0.19 -32,-32c0,-31.81 0.19,-32 32,-32z",
  ring: "M14.37,32c0,-9.74 7.89,-17.63 17.63,-17.63c1.09,0 2.15,0.1 3.19,0.29c0.63,0.11 1.14,0.57 1.33,1.18c0.19,0.61 0.03,1.28 -0.43,1.73c-2.08,2.08 -5.1,5.1 -6.05,6.05c-0.19,0.19 -0.42,0.33 -0.68,0.42c-3.34,1.1 -5.75,4.25 -5.75,7.96c0,4.63 3.75,8.39 8.39,8.39c3.71,0 6.86,-2.41 7.96,-5.75c0.08,-0.25 0.23,-0.49 0.42,-0.68c0.96,-0.96 3.98,-3.98 6.05,-6.05c0.45,-0.45 1.12,-0.62 1.73,-0.43c0.61,0.19 1.06,0.7 1.18,1.33c0.19,1.03 0.29,2.1 0.29,3.19c0,9.74 -7.89,17.63 -17.63,17.63c-9.74,0 -17.63,-7.89 -17.63,-17.63z",
  key: "M43.4,14.87c2.32,1.44 4.29,3.4 5.73,5.73c0.42,0.68 0.32,1.56 -0.25,2.12c-1.07,1.07 -2.87,2.87 -4.29,4.29c-0.4,0.4 -0.97,0.58 -1.53,0.47c-0.56,-0.1 -1.03,-0.48 -1.26,-1c-0.84,-1.91 -2.38,-3.45 -4.29,-4.29c-0.52,-0.23 -0.89,-0.7 -1,-1.26c-0.1,-0.56 0.07,-1.13 0.47,-1.53c1.42,-1.42 3.22,-3.22 4.29,-4.29c0.56,-0.56 1.44,-0.67 2.12,-0.25z",
  small: "M12.08,32c0,-11 8.92,-19.92 19.92,-19.92c1.57,0 3.1,0.18 4.57,0.53c0.59,0.14 1.07,0.59 1.23,1.18c0.17,0.59 0,1.22 -0.43,1.65c-2.81,2.81 -7.76,7.76 -8.79,8.79c-0.12,0.12 -0.26,0.23 -0.42,0.31c-2.71,1.39 -4.56,4.22 -4.56,7.47c0,4.64 3.76,8.4 8.4,8.4c3.25,0 6.08,-1.85 7.47,-4.56c0.08,-0.15 0.18,-0.3 0.31,-0.42c1.04,-1.04 5.99,-5.99 8.79,-8.79c0.43,-0.43 1.06,-0.59 1.65,-0.43c0.59,0.17 1.04,0.64 1.18,1.23c0.34,1.47 0.53,2.99 0.53,4.57c0,11 -8.92,19.92 -19.92,19.92c-11,0 -19.92,-8.92 -19.92,-19.92zM46.14,12.68c2.03,1.39 3.79,3.15 5.19,5.19c0.46,0.67 0.37,1.57 -0.2,2.14c-1.42,1.42 -4.11,4.11 -5.96,5.96c-0.39,0.39 -0.93,0.56 -1.47,0.47c-0.54,-0.09 -1,-0.44 -1.23,-0.93c-0.83,-1.73 -2.23,-3.13 -3.96,-3.96c-0.49,-0.24 -0.84,-0.69 -0.93,-1.23c-0.09,-0.54 0.08,-1.09 0.47,-1.47c1.85,-1.85 4.54,-4.54 5.96,-5.96c0.57,-0.57 1.47,-0.66 2.14,-0.2z",
};
let gradId = 0;
export function logo(size: number): SVGElement {
  const id = `opw-logo${++gradId}`;
  const mark = size <= 24 ? [s("path", { d: LOGO.small, fill: "#f8fafe" })] : [s("path", { d: LOGO.ring, fill: "#f8fafe" }), s("path", { d: LOGO.key, fill: "#b0cbff" })];
  return s(
    "svg",
    { width: size, height: size, viewBox: "0 0 64 64", "aria-hidden": "true" },
    s("defs", {}, s("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 }, s("stop", { offset: 0, "stop-color": "#4063f0" }), s("stop", { offset: 1, "stop-color": "#353fd6" }))),
    s("path", { d: LOGO.tile, fill: `url(#${id})` }),
    ...mark,
  );
}

type Shape = [tag: string, attrs: Record<string, string | number>];
const ICONS: Record<string, Shape[]> = {
  key: [["path", { d: "M2.6 18.4 9 12" }], ["circle", { cx: 15.5, cy: 8.5, r: 5.5 }], ["path", { d: "m5 16 2.5 2.5M7.5 13.5 10 16" }]],
  user: [["circle", { cx: 12, cy: 8, r: 4 }], ["path", { d: "M4 21a8 8 0 0 1 16 0" }]],
  lock: [["rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }], ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }]],
  wand: [["path", { d: "m15 4 1 2 2 1-2 1-1 2-1-2-2-1 2-1zM5 20 16 9M18 13l.7 1.3L20 15l-1.3.7L18 17l-.7-1.3L16 15l1.3-.7z" }]],
  check: [["path", { d: "M20 6 9 17l-5-5" }]],
  close: [["path", { d: "M18 6 6 18M6 6l12 12" }]],
  chevron: [["path", { d: "m6 9 6 6 6-6" }]],
  phone: [["rect", { x: 6, y: 2, width: 12, height: 20, rx: 2 }], ["path", { d: "M11 18h2" }]],
  card: [["rect", { x: 2, y: 5, width: 20, height: 14, rx: 2 }], ["path", { d: "M2 10h20M6 15h4" }]],
  home: [["path", { d: "M3 11 12 4l9 7" }], ["path", { d: "M5 10v10h14V10" }], ["path", { d: "M10 20v-6h4v6" }]],
};
export const icon = (name: keyof typeof ICONS, size = 16) =>
  s(
    "svg",
    { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    ...ICONS[name].map(([t, a]) => s(t, a)),
  );

/** styles shared by the in-page parts (badge, toast, frame holder) and the frame (src/frame/frame.ts) */
export const UI_CSS = `
:host { all: initial; }
.vars {
  --bg: #ffffff; --bg-card: #f6f6f7; --bg-hover: #ececef; --bg-sel: #dbe7ff; --bg-input: #f2f2f4; --line: #e1e1e5;
  --fg: #1b1b1d; --fg2: #5f5f66; --fg3: #8e8e96; --accent: #0d5be9; --accent-hover: #0a4fcf; --label: #6750d8;
  --danger: #d92d20; --success: #1f9e60;
  --shadow: 0 10px 40px rgb(0 0 0 / .18), 0 2px 8px rgb(0 0 0 / .08);
  font: 13px/1.4 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif;
  color: var(--fg); -webkit-font-smoothing: antialiased; color-scheme: light;
}
@media (prefers-color-scheme: dark) {
  .vars {
    --bg: #1d1d1d; --bg-card: #262626; --bg-hover: #2c2c2c; --bg-sel: #24395f; --bg-input: #191919; --line: #333333;
    --fg: #f2f2f2; --fg2: #a3a3a3; --fg3: #6f6f6f; --accent: #0d5be9; --accent-hover: #2a6ff2; --label: #ab9bff;
    --danger: #ff5a4f; --success: #3ccf7f;
    --shadow: 0 16px 48px rgb(0 0 0 / .55), 0 2px 8px rgb(0 0 0 / .4);
    color-scheme: dark;
  }
}
* { box-sizing: border-box; margin: 0; padding: 0; }
svg { display: block; flex: none; }
button { font: inherit; color: inherit; background: none; border: 0; cursor: pointer; }
.badge {
  position: fixed; width: 22px; height: 22px; border-radius: 6px; display: grid; place-items: center;
  box-shadow: 0 1px 3px rgb(0 0 0 / .25); transition: transform .12s ease; pointer-events: auto;
}
.badge:hover { transform: scale(1.08); }
.menu {
  position: fixed; min-width: 280px; max-width: 380px; max-height: 340px; overflow: auto; pointer-events: auto;
  background: var(--bg); border: 1px solid var(--line); border-radius: 10px; box-shadow: var(--shadow);
  padding: 6px; animation: pop .12s ease-out;
}
.menu-head { display: flex; align-items: center; gap: 6px; padding: 4px 6px 6px; color: var(--fg2); font-size: 11px; font-weight: 600; letter-spacing: .02em; }
.section { padding: 8px 8px 4px; color: var(--label); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
.row {
  display: flex; align-items: center; gap: 10px; width: 100%; padding: 7px 8px; border-radius: 7px; text-align: left;
}
.row:hover, .row.sel { background: var(--bg-hover); }
.row.sel { outline: 2px solid var(--accent); outline-offset: -2px; }
.avatar {
  width: 28px; height: 28px; border-radius: 7px; display: grid; place-items: center; flex: none;
  background: var(--bg-card); color: var(--fg2); font-weight: 600; font-size: 13px; border: 1px solid var(--line);
}
.avatar.accent { background: linear-gradient(135deg, #4f8cff, #6b4ff5); color: #fff; border: 0; }
.avatar.logo { background: #fff; padding: 3px; overflow: hidden; }
.avatar.logo img { width: 100%; height: 100%; object-fit: contain; display: block; }
.avatar.brand { color: #fff; border: 0; }
.field-in { width: 100%; margin-top: 6px; padding: 7px 9px; border-radius: 7px; border: 1px solid var(--line); background: var(--bg-input); color: var(--fg); font: inherit; }
.field-in:focus { outline: 2px solid var(--accent); outline-offset: -1px; }
.choices.accounts { margin-top: 8px; max-height: 180px; }
.choices.accounts .row { padding: 6px 8px; }
.lbl { margin-top: 12px; color: var(--label); font-size: 11px; }
.txt { min-width: 0; flex: 1; }
.t1 { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.t2 { color: var(--fg2); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.mono { font-family: "SF Mono", ui-monospace, Menlo, Consolas, monospace; }
.empty { padding: 10px 8px; color: var(--fg2); }
.card {
  position: fixed; top: 16px; right: 16px; width: 360px; pointer-events: auto;
  background: var(--bg); border: 1px solid var(--line); border-radius: 12px; box-shadow: var(--shadow);
  padding: 14px; animation: slide .18s ease-out;
}
.card-head { display: flex; gap: 10px; align-items: flex-start; }
.card-title { font-size: 14px; font-weight: 600; }
.card-sub { color: var(--fg2); margin-top: 2px; word-break: break-word; }
.x { margin-left: auto; color: var(--fg3); padding: 2px; border-radius: 6px; }
.x:hover { color: var(--fg); background: var(--bg-hover); }
.kv { margin-top: 12px; background: var(--bg-card); border: 1px solid var(--line); border-radius: 8px; }
.kv > div { display: flex; gap: 10px; padding: 8px 10px; align-items: center; }
.kv > div + div { border-top: 1px solid var(--line); }
.k { color: var(--label); font-size: 11px; width: 64px; flex: none; }
.v { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.choices { margin-top: 12px; display: flex; flex-direction: column; gap: 4px; max-height: 220px; overflow: auto; }
.choice { border: 1px solid var(--line); background: var(--bg-card); }
.choice.sel { background: var(--bg-sel); }
.actions { display: flex; gap: 8px; margin-top: 14px; justify-content: flex-end; align-items: center; flex-wrap: wrap; }
.btn { padding: 7px 12px; border-radius: 7px; font-weight: 600; border: 1px solid var(--line); background: var(--bg-card); }
.btn:hover { background: var(--bg-hover); }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn.primary:hover { background: var(--accent-hover); }
.btn.link { border: 0; background: none; color: var(--fg2); font-weight: 500; padding: 7px 4px; margin-right: auto; }
.btn.link:hover { color: var(--fg); }
.btn[disabled] { opacity: .6; pointer-events: none; }
.note { margin-top: 10px; color: var(--fg2); font-size: 12px; }
.error { margin-top: 10px; color: var(--danger); font-size: 12px; }
.ok { display: flex; align-items: center; gap: 8px; color: var(--success); font-weight: 600; }
.toast {
  position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); pointer-events: auto;
  background: var(--bg); border: 1px solid var(--line); box-shadow: var(--shadow); border-radius: 999px;
  padding: 8px 14px; display: flex; gap: 8px; align-items: center; animation: fade .15s ease-out;
}
.flash { position: fixed; border: 2px solid var(--accent); border-radius: 6px; background: color-mix(in srgb, var(--accent) 12%, transparent); pointer-events: none; animation: flash .7s ease-out forwards; }
@keyframes pop { from { opacity: 0; transform: translateY(-4px) scale(.98); } to { opacity: 1; transform: none; } }
@keyframes slide { from { opacity: 0; transform: translateY(-8px); } to { opacity: 1; transform: none; } }
@keyframes fade { from { opacity: 0; } to { opacity: 1; } }
@keyframes flash { 0% { opacity: 1; } 100% { opacity: 0; } }
@media (prefers-reduced-motion: reduce) { .menu, .card, .toast { animation: none; } }

.bar-wrap { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); display: flex; flex-direction: column; align-items: center; pointer-events: none; animation: drop .32s cubic-bezier(.22, 1, .36, 1); }
.bar, .bar-list, .bar-tab, .pill { pointer-events: auto; }
.bar { display: flex; align-items: center; gap: 10px; min-width: 300px; max-width: min(460px, calc(100vw - 24px)); padding: 7px 8px 7px 12px; background: var(--bg); border: 2px solid color-mix(in srgb, var(--accent) 55%, var(--line)); border-radius: 999px; box-shadow: var(--shadow); }
.bar .txt { flex: 1; }
.bar .go { display: flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: 999px; color: var(--accent); font-weight: 600; transition: background .12s, transform .12s; }
.bar .go:hover { background: var(--bg-hover); }
.bar .go:active, .pill .go:active, .btn:active { transform: scale(.96); }
.bar-tab { display: flex; align-items: center; gap: 4px; margin-top: -2px; padding: 6px 14px 4px; background: var(--bg-card); color: var(--fg2); font-size: 12px; border: 1px solid var(--line); border-top: 0; border-radius: 0 0 12px 12px; }
.bar-tab:hover { color: var(--fg); }
.bar-tab svg { transition: transform .18s ease; }
.bar-tab[aria-expanded="true"] svg { transform: rotate(180deg); }
.bar-list { margin-top: 6px; width: 320px; max-height: 240px; overflow: auto; padding: 6px; background: var(--bg); border: 1px solid var(--line); border-radius: 12px; box-shadow: var(--shadow); animation: pop .14s ease-out; }
.pill { position: fixed; top: 16px; left: 16px; display: flex; align-items: center; gap: 10px; padding: 8px 8px 8px 12px; background: var(--bg); border: 2px solid color-mix(in srgb, var(--accent) 55%, var(--line)); border-radius: 999px; box-shadow: var(--shadow); font-weight: 600; animation: slide-in .32s cubic-bezier(.22, 1, .36, 1); }
.pill .go { padding: 4px 2px; font-weight: 600; text-align: left; transition: transform .12s; }
.news { position: fixed; top: 72px; right: 16px; width: 340px; padding: 14px; background: var(--bg); border: 1px solid var(--line); border-radius: 14px; box-shadow: var(--shadow); pointer-events: auto; animation: slide .28s cubic-bezier(.22, 1, .36, 1); }
.news p { margin-top: 10px; color: var(--fg2); line-height: 1.45; }
.news .actions { margin-top: 14px; justify-content: space-between; }
@keyframes drop { from { opacity: 0; transform: translate(-50%, -24px); } to { opacity: 1; transform: translateX(-50%); } }
@keyframes slide-in { from { opacity: 0; transform: translateX(-24px); } to { opacity: 1; transform: none; } }
@media (prefers-reduced-motion: reduce) { .bar-wrap, .bar-list, .pill, .news { animation: none; } .bar-tab svg { transition: none; } }
@media print { .vars { display: none !important; } }
.bar-wrap.bottom { top: auto; bottom: 12px; flex-direction: column-reverse; animation-name: fade; }
.frame { position: fixed; border: 1px solid var(--line); border-radius: 10px; box-shadow: var(--shadow); background: var(--bg); pointer-events: auto; color-scheme: normal; }
.frame-card { top: 16px; right: 16px; width: 360px; border-radius: 12px; }
`;

export interface MenuRow {
  kind: UiRowKind;
  title: string;
  subtitle?: string;
  /** domain for the site's / provider's logo (the frame loads it from the server's icon service) */
  iconDomain?: string | null;
  /** letter-tile colour when there's no logo (providers' brand colours) */
  color?: string;
  /** what the letter tile takes its letter from, when the title doesn't start with it */
  letter?: string;
  /** cards / identities: the item — the background asks for confirmation when the frame can't prove it was visible */
  itemId?: string;
  /** the account the row is about: the menu closes when it locks */
  accountId?: string;
  onChoose: () => void;
}

export interface PromptView {
  id: string;
  type?: "login" | "card" | "identity" | "social" | "apiKey";
  kind: "save" | "update";
  host: string;
  username: string;
  itemTitle: string | null;
  rows?: { label: string; value: string }[];
  provider?: { id: string; name: string };
  account?: string;
  accounts?: string[];
  offline: boolean;
  accountId?: string;
  accountName?: string;
  locked?: boolean;
}

type DialogSpec = Extract<UiSpec, { type: "dialog" }>;
type DialogAction = { action: string; choice?: string | null; input?: string };
type Act = (a: "save" | "update" | "dismiss" | "never" | "unlock", prompt: PromptView, extra: { account?: string }) => Promise<{ error: string } | { next: PromptView | null }>;

interface FrameView {
  kind: "menu" | "dialog";
  sid: string | null;
  /** the session's secret: our postMessages to the frame carry it (pages can't read it) */
  token: string | null;
  el: HTMLIFrameElement | null;
  /** the frame reported its size: it loaded */
  loaded: boolean;
  /** messages for the frame before it loaded (arrow keys typed quickly) */
  queue: ({ t: "update"; spec: UiSpec } | { t: "key"; key: string })[];
  spec: UiSpec;
  /** what the background last stored for it (to send changes made before the session existed) */
  sent: UiSpec;
  onResult: (r: UiResult, confirmed: boolean) => void;
  onFail: () => void;
}

interface Dialog {
  update(patch: Partial<DialogSpec>): void;
  done(text: string, after?: () => void): void;
  close(): void;
}

/** the frame page (Chrome may hand out a per-session URL for web-accessible resources) */
const frameUrl = (sid: string) => `${chrome.runtime.getURL("frame.html")}#${sid}`;
const OFFLINE_NOTE = msg("You're offline. OpenPassword can't save this until it reconnects to your server.");
/** our frames' origin ("chrome-extension://<id>", "moz-extension://<uuid>", "safari-web-extension://<uuid>") */
const EXT_ORIGIN = chrome.runtime.getURL("").replace(/\/$/, "");

/**
 * OpenPassword's UI in a page. The badge, toasts and the fill highlight live in a closed shadow root here;
 * the inline menu and every dialog (save prompts, passkeys) are extension-origin iframes (frame.html): this
 * class only places and sizes them, and before acting on a choice checks that the frame was really on screen
 * (not see-through, filtered, clipped or covered at its corners).
 */
export class Ui {
  private host: HTMLElement;
  private root: ShadowRoot;
  private wrap: HTMLDivElement;
  private badgeEl: HTMLButtonElement | null = null;
  private anchor: HTMLElement | null = null;
  private raf = 0;
  private menu: FrameView | null = null;
  private menuCount = 0;
  /** every row of the open menu, before typing narrowed it */
  private menuSpecRows: UiRow[] = [];
  /** the row selected with the arrow keys (mirrors the frame's selection; -1: none) */
  private menuSel = -1;
  private dialogView: FrameView | null = null;
  /** cancels the dialog currently shown (when another one replaces it or the page aborts) */
  private cardCancel: (() => void) | null = null;
  onBadgeClick: ((anchor: HTMLElement) => void) | null = null;
  /** a choice was refused because the frame may have been covered: the content script opens the popup */
  onBlocked: (() => void) | null = null;

  constructor() {
    this.host = document.createElement("opw-ui");
    this.host.setAttribute("style", "all: initial !important; position: fixed !important; inset: 0 auto auto 0 !important; width: 0 !important; height: 0 !important; z-index: 2147483647 !important; display: block !important;");
    this.root = this.host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = UI_CSS;
    this.wrap = document.createElement("div");
    this.wrap.className = "vars";
    this.root.append(style, this.wrap);
    // keep focus in the page's field while clicking the badge
    this.wrap.addEventListener("mousedown", (e) => {
      if (this.badgeEl?.contains(e.target as Node)) e.preventDefault();
    });
  }

  /** whether an event target / focus is inside our UI (focus in our frames shows up as the host) */
  owns(node: EventTarget | null): boolean {
    return node === this.host;
  }

  private attach() {
    if (!this.host.isConnected) document.documentElement.append(this.host);
  }

  private track() {
    cancelAnimationFrame(this.raf);
    const loop = () => {
      this.position();
      if (this.badgeEl || this.menu) this.raf = requestAnimationFrame(loop);
    };
    this.raf = requestAnimationFrame(loop);
  }

  private position() {
    const a = this.anchor;
    if (!a) return;
    const r = a.getBoundingClientRect();
    const hidden = !a.isConnected || r.width === 0 || r.bottom < 0 || r.top > innerHeight;
    if (this.badgeEl) {
      this.badgeEl.style.display = hidden ? "none" : "grid";
      this.badgeEl.style.left = `${r.right - 28}px`;
      this.badgeEl.style.top = `${r.top + (r.height - 22) / 2}px`;
    }
    const m = this.menu?.el;
    if (this.menu && hidden) return this.closeMenu();
    if (m) {
      const w = Math.max(280, Math.min(380, r.width));
      const left = Math.min(Math.max(8, r.left), innerWidth - w - 8);
      const below = innerHeight - r.bottom;
      m.style.width = `${w}px`;
      m.style.left = `${left}px`;
      if (below < 200 && r.top > below) {
        m.style.top = "";
        m.style.bottom = `${innerHeight - r.top + 6}px`;
      } else {
        m.style.bottom = "";
        m.style.top = `${r.bottom + 6}px`;
      }
    }
  }

  // ───────────── frames ─────────────

  private openFrame(kind: "menu" | "dialog", spec: UiSpec, onResult: FrameView["onResult"], onFail: () => void): FrameView {
    this.attach();
    const view: FrameView = { kind, sid: null, token: null, el: null, loaded: false, queue: [], spec, sent: spec, onResult, onFail };
    const current = () => (kind === "menu" ? this.menu : this.dialogView) === view;
    send("cs:uiOpen", { spec })
      .then(({ sid, token }) => {
        view.sid = sid;
        view.token = token;
        if (!current()) return void send("cs:uiClose", { sid }).catch(() => {});
        if (view.spec !== view.sent) this.pushSpec(view);
        const f = document.createElement("iframe");
        f.className = kind === "menu" ? "frame" : "frame frame-card";
        f.title = "OpenPassword";
        // hidden until the frame says how big it is (it loaded and rendered)
        Object.assign(f.style, { height: "2px", visibility: "hidden" });
        f.src = frameUrl(sid);
        this.wrap.append(f);
        view.el = f;
        this.position();
        // blocked (e.g. the page's frame-src policy) or the extension is gone: never fall back to drawing in the page
        setTimeout(() => {
          if (current() && !view.loaded) view.onFail();
        }, 4000);
      })
      .catch(() => current() && view.onFail());
    return view;
  }

  private pushSpec(view: FrameView) {
    if (!view.sid) return;
    view.sent = view.spec;
    // straight to the frame (instant), and to the background (for a frame that loads / reloads later)
    this.post(view, { t: "update", spec: view.spec });
    void send("cs:uiUpdate", { sid: view.sid, spec: view.spec }).catch(() => {});
  }

  /**
   * A message to one of our frames, addressed to the extension's origin (if the page navigated the frame
   * elsewhere it's dropped) and carrying the session secret (other senders, like the page, don't have it).
   */
  private post(view: FrameView, msg: { t: "update"; spec: UiSpec } | { t: "key"; key: string }) {
    if (!view.loaded || !view.el?.contentWindow || !view.token) {
      if (msg.t === "key") view.queue.push(msg); // updates are fetched from the background when it loads
      return;
    }
    view.el.contentWindow.postMessage({ ...msg, tp: view.token }, EXT_ORIGIN);
  }

  private dropFrame(view: FrameView | null) {
    if (!view) return;
    // the frame had the keyboard focus (Tab into a prompt): give it back to the page, not to nowhere
    const focused = !!view.el && (this.root.activeElement === view.el || document.activeElement === this.host);
    view.el?.remove();
    if (focused) {
      (this.anchor?.isConnected ? this.anchor : document.body)?.focus({ preventScroll: true });
      window.focus();
    }
    if (view.sid) void send("cs:uiClose", { sid: view.sid }).catch(() => {});
  }

  /**
   * Best-effort check (the frame's IntersectionObserver v2 report and the confirmation window are the real
   * controls): the frame and everything above it are opaque, unfiltered, on screen, and the topmost thing at a
   * few of its points is our UI.
   */
  private intact(el: HTMLIFrameElement | null): boolean {
    if (!el?.isConnected || !this.host.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 24 || r.height < 16 || r.right < 0 || r.bottom < 0 || r.left > innerWidth || r.top > innerHeight) return false;
    let opacity = 1;
    for (let n: Element | null = el; n; n = n.parentElement ?? ((n.getRootNode() as ShadowRoot).host as Element | undefined) ?? null) {
      const cs = getComputedStyle(n);
      opacity *= Number(cs.opacity || "1");
      if (cs.visibility !== "visible" || cs.display === "none") return false;
      if (n !== el && ((cs.filter && cs.filter !== "none") || (cs.mixBlendMode && cs.mixBlendMode !== "normal") || (cs.clipPath && cs.clipPath !== "none"))) return false;
    }
    if (opacity < 0.9) return false;
    const pts: [number, number][] = [
      [r.left + r.width / 2, r.top + Math.min(r.height / 2, 24)],
      [r.left + 6, r.top + 6],
      [r.right - 6, r.bottom - 6],
    ];
    for (const [x, y] of pts) {
      if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
      if (document.elementFromPoint(x, y) !== this.host) return false;
    }
    return true;
  }

  /** a result or size from one of our frames (relayed by the background) */
  handleFrameMessage(msg: { type: "bg:uiSize"; sid: string; w: number; h: number } | { type: "bg:uiResult"; sid: string; result: UiResult; confirmed: boolean }) {
    const view = [this.menu, this.dialogView].find((v) => v?.sid === msg.sid);
    if (!view?.el) return;
    if (msg.type === "bg:uiSize") {
      if (msg.h <= 0) return;
      const first = !view.loaded;
      view.loaded = true;
      if (first) for (const q of view.queue.splice(0)) this.post(view, q);
      // + the frame's 1 px borders (border-box): content must not be clipped, or the frame can't prove it's fully visible
      Object.assign(view.el.style, { height: `${Math.min(msg.h, view.kind === "menu" ? 340 : 560) + 2}px`, visibility: "visible" });
      return;
    }
    if (!msg.confirmed && !this.intact(view.el)) {
      this.toast(t("OpenPassword ignored that click: its window may have been covered. Use the OpenPassword toolbar button."));
      this.onBlocked?.();
      return;
    }
    view.onResult(msg.result, msg.confirmed);
  }

  // ───────────── badge ─────────────

  showBadge(field: HTMLElement) {
    this.attach();
    if (this.anchor !== field) this.closeMenu();
    this.anchor = field;
    if (field.getBoundingClientRect().width < 90) return this.hideBadge();
    if (!this.badgeEl) {
      const b = document.createElement("button");
      b.className = "badge";
      b.title = "OpenPassword";
      b.setAttribute("aria-label", t("Open OpenPassword menu"));
      b.append(logo(22));
      b.addEventListener("click", (e) => {
        if (!e.isTrusted || !this.anchor) return;
        if (this.menu) this.closeMenu();
        else this.onBadgeClick?.(this.anchor);
      });
      this.wrap.append(b);
      this.badgeEl = b;
    }
    this.position();
    this.track();
  }

  hideBadge() {
    this.badgeEl?.remove();
    this.badgeEl = null;
  }

  hideFieldUi() {
    this.hideBadge();
    this.closeMenu();
    this.anchor = null;
  }

  // ───────────── inline menu ─────────────

  get menuOpen() {
    return !!this.menu;
  }

  openMenu(field: HTMLElement, rows: MenuRow[], opts: { emptyText?: string; host?: string } = {}) {
    this.closeMenu();
    this.anchor = field;
    this.menuCount = rows.length;
    const spec: UiSpec = {
      type: "menu",
      host: opts.host ?? location.hostname,
      emptyText: opts.emptyText ?? t("No logins for this site"),
      rows: rows.map((r, i) => ({ id: i, kind: r.kind, title: r.title, subtitle: r.subtitle, iconDomain: r.iconDomain ?? null, color: r.color, letter: r.letter, itemId: r.itemId, accountId: r.accountId })),
    };
    this.menuSpecRows = (spec as { rows: UiRow[] }).rows;
    const rowsNow = rows;
    this.menu = this.openFrame(
      "menu",
      spec,
      (res) => {
        if ("escape" in res) {
          const a = this.anchor;
          this.closeMenu();
          a?.focus({ preventScroll: true });
        } else if ("row" in res) {
          const row = rowsNow[res.row];
          this.closeMenu();
          row?.onChoose();
        }
      },
      () => {
        this.closeMenu();
        this.toast(t("OpenPassword can't show its menu on this page. Use the OpenPassword toolbar button."));
      },
    );
    this.track();
  }

  /** typing in the field narrows the open menu to the logins that contain it; it closes when none do */
  filterMenu(typed: string) {
    const m = this.menu;
    if (!m || m.spec.type !== "menu") return;
    const q = typed.trim().toLowerCase();
    const rows = this.menuSpecRows.filter((r) => !q || `${r.title}\n${r.subtitle ?? ""}`.toLowerCase().includes(q));
    if (!rows.length) return this.closeMenu();
    if (rows.length === m.spec.rows.length && rows.every((r, i) => r === (m.spec as { rows: UiRow[] }).rows[i])) return;
    this.menuSel = -1;
    this.menuCount = rows.length;
    m.spec = { ...m.spec, rows };
    this.pushSpec(m);
  }

  closeMenu() {
    const v = this.menu;
    this.menu = null;
    this.menuSpecRows = [];
    this.menuCount = 0;
    this.menuSel = -1;
    this.dropFrame(v);
  }

  /**
   * Keyboard in the page's field while the menu is open. The focus stays in the field (browsers don't all let
   * an extension move it into the frame); arrows and Enter go to the frame, which moves its selection and
   * reports the choice itself. Enter with nothing selected is left to the page (submits its form).
   */
  menuKey(e: KeyboardEvent): boolean {
    const m = this.menu;
    if (!m) return false;
    if (e.key === "Escape") {
      this.closeMenu();
      return true;
    }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      const n = this.menuCount;
      if (n) {
        this.menuSel = e.key === "ArrowDown" ? (this.menuSel + 1) % n : (this.menuSel - 1 + n) % n;
        this.post(m, { t: "key", key: e.key });
      }
      return true;
    }
    if (e.key === "Enter" && this.menuSel >= 0) {
      this.post(m, { t: "key", key: "Enter" });
      return true;
    }
    return false;
  }

  // ───────────── dialogs (prompts, passkeys) ─────────────

  private dialog(spec: DialogSpec | Extract<UiSpec, { type: "done" }>, onAction: (a: DialogAction) => void, onCancel?: () => void): Dialog {
    const prev = this.dialogView;
    const prevCancel = this.cardCancel;
    this.dialogView = null;
    this.cardCancel = onCancel ?? null;
    this.dropFrame(prev);
    prevCancel?.();
    const view = this.openFrame(
      "dialog",
      spec,
      (res) => "action" in res && onAction(res),
      () => {
        if (this.dialogView !== view) return;
        const c = this.cardCancel;
        this.cardCancel = null;
        this.dialogView = null;
        this.dropFrame(view);
        this.toast(t("OpenPassword can't show its window on this page. Use the OpenPassword toolbar button."));
        c?.();
      },
    );
    this.dialogView = view;
    const mine = () => this.dialogView === view;
    const close = () => {
      if (!mine()) return;
      this.cardCancel = null;
      this.dialogView = null;
      this.dropFrame(view);
    };
    return {
      update: (patch) => {
        if (!mine() || view.spec.type !== "dialog") return;
        view.spec = { ...view.spec, ...patch };
        this.pushSpec(view);
      },
      done: (text, after) => {
        if (!mine()) return;
        this.cardCancel = null;
        view.spec = { type: "done", text };
        this.pushSpec(view);
        setTimeout(() => {
          close();
          after?.();
        }, 1600);
      },
      close,
    };
  }

  closeCard() {
    const c = this.cardCancel;
    this.cardCancel = null;
    const v = this.dialogView;
    this.dialogView = null;
    this.dropFrame(v);
    c?.();
  }

  /**
   * "Save login in OpenPassword?" / "Update password?" / "Save card?" / "Update address?"… `act` returns an
   * error to show, or the next prompt of the tab (shown once this one is done).
   */
  showPrompt<P extends PromptView>(p: P, act: (a: "save" | "update" | "dismiss" | "never" | "unlock", prompt: P, extra: { account?: string }) => Promise<{ error: string } | { next: P | null }>) {
    if (p.type === "social") return this.showSocialPrompt(p, act as unknown as Act);
    if (p.locked) return this.showLockedPrompt(p, act as unknown as Act);
    const save = p.kind === "save";
    const type = p.type ?? "login";
    const title = save
      ? type === "card" ? t("Save card in OpenPassword?") : type === "identity" ? t("Save address in OpenPassword?") : type === "apiKey" ? t("Save API key in OpenPassword?") : t("Save login in OpenPassword?")
      : type === "card" ? t("Update card in OpenPassword?") : type === "identity" ? t("Update address in OpenPassword?") : t("Update password in OpenPassword?");
    // names the dialog for screen readers
    const label = type === "card" ? t("OpenPassword save card prompt") : type === "identity" ? t("OpenPassword save address prompt") : type === "apiKey" ? t("OpenPassword save API key prompt") : t("OpenPassword save login prompt");
    const sub = save || !p.itemTitle || p.itemTitle === p.host ? p.host : `${p.itemTitle} · ${p.host}`;
    const kv: [string, string, boolean?][] =
      type === "login" ? [...(p.username ? [[t("username"), p.username] as [string, string]] : []), [t("password"), "••••••••••", true]] : (p.rows ?? []).map((r) => [r.label, r.value]);
    const doneText = save ? t("Saved in OpenPassword") : type === "login" ? t("Password updated") : type === "card" ? t("Card updated") : t("Address updated");
    const d = this.dialog(
      {
        type: "dialog",
        label,
        title,
        sub,
        closable: true,
        kv: p.accountName ? [...kv, [t("account"), p.accountName]] : kv,
        accountId: p.accountId,
        offline: p.offline ? t(OFFLINE_NOTE) : undefined,
        actions: save ? [["never", t("Never for this site"), "link"], ["dismiss", t("Not now")], [p.kind, t("Save"), "primary"]] : [["dismiss", t("Not now")], [p.kind, t("Update"), "primary"]],
      },
      async ({ action }) => {
        const a = (action === "close" ? "dismiss" : action) as "save" | "update" | "dismiss" | "never";
        d.update({ busy: true, error: undefined });
        const r = await act(a, p, {});
        if ("error" in r) return d.update({ busy: false, error: r.error });
        const next = () => (r.next ? this.showPrompt(r.next, act) : undefined);
        if (a === "save" || a === "update") d.done(doneText, next);
        else {
          d.close();
          next();
        }
      },
    );
  }

  private lockedPrompt: { id: string; close: () => void } | null = null;

  /**
   * A login was submitted while OpenPassword was locked. It keeps what was typed for a few minutes; once unlocked, the
   * background shows the real prompt in its place (or takes this one away, when the login is already saved).
   */
  private showLockedPrompt(p: PromptView, act: Act) {
    const apiKey = p.type === "apiKey";
    const d = this.dialog(
      {
        type: "dialog",
        label: apiKey ? t("OpenPassword save API key prompt") : t("OpenPassword save login prompt"),
        title: apiKey ? t("Save API key in OpenPassword?") : t("Save login in OpenPassword?"),
        sub: p.host,
        closable: true,
        kv: [...(p.username ? [[t("username"), p.username] as [string, string]] : []), [apiKey ? t("credential") : t("password"), "••••••••••", true]],
        note: apiKey ? t("OpenPassword is locked. Unlock it to save this API key.") : t("OpenPassword is locked. Unlock it to save this login."),
        actions: [["dismiss", t("Not now")], ["unlock", t("Unlock OpenPassword"), "primary"]],
      },
      async ({ action }) => {
        const unlock = action === "unlock";
        const r = await act(unlock ? "unlock" : "dismiss", p, {});
        if ("error" in r) return d.update({ error: r.error });
        if (unlock) d.update({ actions: [["dismiss", t("Not now")], ["unlock", t("Waiting for unlock…"), "primary"]] });
        else d.close();
      },
    );
    this.lockedPrompt = { id: p.id, close: d.close };
  }

  /** nothing to save after all */
  hidePrompt(id: string) {
    if (this.lockedPrompt?.id !== id) return;
    this.lockedPrompt.close();
    this.lockedPrompt = null;
  }

  /**
   * "Save sign-in method? You signed in to figma.com with Google": the account comes from the provider's page
   * when OpenPassword could read it there, else the person picks one of their provider accounts, types one, or
   * saves the method without an account. (Typing happens in the frame: the page never sees it.)
   */
  private showSocialPrompt(p: PromptView, act: Act) {
    const name = p.provider?.name ?? t("another account");
    const accounts = p.accounts ?? [];
    const d = this.dialog(
      {
        type: "dialog",
        label: t("OpenPassword save sign-in method prompt"),
        title: t("Save sign-in method?"),
        sub: t("You signed in to {host} with {provider}", { host: p.host, provider: name }),
        closable: true,
        kv: [
          [t("with"), name],
          [t("save in"), p.itemTitle ? t("{title} (existing login)", { title: p.itemTitle }) : t("New login")],
          ...(p.accountName ? [[t("account"), p.accountName] as [string, string]] : []),
        ],
        accountId: p.accountId,
        choicesLabel: t("{provider} account", { provider: name }),
        choices: accounts.length ? [...accounts.map((a) => ({ id: a, title: a })), { id: "", title: t("Another account"), sub: t("Type it, or leave it empty") }] : undefined,
        selected: p.account ?? accounts[0] ?? null,
        input: { label: t("{provider} account", { provider: name }), placeholder: t("{provider} account (optional)", { provider: name }) },
        offline: p.offline ? t(OFFLINE_NOTE) : undefined,
        actions: [["never", t("Never for this site"), "link"], ["dismiss", t("Not now")], ["save", t("Save"), "primary"]],
      },
      async ({ action, choice, input }) => {
        const a = (action === "close" ? "dismiss" : action) as "save" | "dismiss" | "never";
        d.update({ busy: true, error: undefined });
        const r = await act(a, p, { account: choice || input || "" });
        if ("error" in r) return d.update({ busy: false, error: r.error });
        const next = () => (r.next ? this.showPrompt(r.next, act) : undefined);
        if (a === "save") d.done(t("{provider} sign-in saved", { provider: name }), next);
        else {
          d.close();
          next();
        }
      },
    );
  }

  /** Passkey registration: resolves "save", "fallback" (use another device) or "cancel". */
  askSavePasskey(o: { host: string; userName: string; targetTitle: string | null }): Promise<"save" | "fallback" | "cancel"> {
    return new Promise((resolve) => {
      const d = this.dialog(
        {
          type: "dialog",
          label: t("OpenPassword passkey"),
          title: t("Save passkey?"),
          sub: t("Save a passkey for {host} in OpenPassword?", { host: o.host }),
          closable: true,
          kv: [
            [t("account"), o.userName || "—"],
            [t("save in"), o.targetTitle ? t("{title} (existing login)", { title: o.targetTitle }) : t("New login")],
          ],
          actions: [["fallback", t("Use another device"), "link"], ["cancel", t("Cancel")], ["save", t("Save passkey"), "primary"]],
        },
        ({ action }) => {
          d.close();
          resolve(action === "save" ? "save" : action === "fallback" ? "fallback" : "cancel");
        },
        () => resolve("cancel"),
      );
    });
  }

  /** a pasted password belongs to another website: resolves true to paste it anyway */
  askPaste(o: { host: string; savedFor: string }): Promise<boolean> {
    return new Promise((resolve) => {
      const d = this.dialog(
        {
          type: "dialog",
          label: t("OpenPassword warning"),
          title: t("This password is for another website"),
          sub: t("You saved it for {saved}, but this page is {host}. A fake page may be trying to get it.", { saved: o.savedFor, host: o.host }),
          closable: true,
          actions: [["paste", t("Paste anyway"), "link"], ["stop", t("Don't paste"), "primary"]],
        },
        ({ action }) => {
          d.close();
          resolve(action === "paste");
        },
        () => resolve(false),
      );
    });
  }

  /** Offline (read-only): a passkey can't be saved. Resolves "fallback" (use another device) or "cancel". */
  passkeyOffline(o: { host: string; reconnect: boolean }): Promise<"fallback" | "cancel"> {
    return new Promise((resolve) => {
      const why = o.reconnect
        ? t("OpenPassword can reach your server again, but you need to unlock it again to reconnect. Until then it can't save passkeys.")
        : t("OpenPassword can't reach your server, so it can't save a passkey right now. Nothing was saved.");
      const d = this.dialog(
        {
          type: "dialog",
          label: t("OpenPassword passkey"),
          title: t("You're offline"),
          sub: t("Can't save a passkey for {host}", { host: o.host }),
          closable: true,
          offline: why,
          actions: [["fallback", t("Use another device"), "link"], ["cancel", t("OK"), "primary"]],
        },
        ({ action }) => {
          d.close();
          resolve(action === "fallback" ? "fallback" : "cancel");
        },
        () => resolve("cancel"),
      );
    });
  }

  /** Passkey sign-in: resolves the chosen credential id, "fallback" or "cancel". */
  choosePasskey(o: { host: string; candidates: { credentialId: string; userName: string; userDisplayName: string; itemTitle: string }[] }): Promise<string | "fallback" | "cancel"> {
    return new Promise((resolve) => {
      const d = this.dialog(
        {
          type: "dialog",
          label: t("OpenPassword passkey"),
          title: t("Sign in with a passkey"),
          sub: t("Choose a passkey for {host}", { host: o.host }),
          closable: true,
          choices: o.candidates.map((c) => ({ id: c.credentialId, title: c.userName || c.userDisplayName || t("Passkey"), sub: c.itemTitle, key: true })),
          selected: o.candidates[0]?.credentialId ?? null,
          actions: [["fallback", t("Use another device"), "link"], ["cancel", t("Cancel")], ["go", t("Sign in"), "primary"]],
        },
        ({ action, choice }) => {
          d.close();
          if (action === "go" && choice) resolve(choice);
          else resolve(action === "fallback" ? "fallback" : "cancel");
        },
        () => resolve("cancel"),
      );
    });
  }

  /**
   * Vault locked during a passkey request. `waitUnlocked` resolves when the vault is unlocked.
   * Resolves "unlocked", "fallback" or "cancel".
   */
  askUnlock(o: { host: string; purpose: "save" | "use"; onUnlock: () => void; waitUnlocked: (isOpen: () => boolean) => Promise<boolean> }): Promise<"unlocked" | "fallback" | "cancel"> {
    return new Promise((resolve) => {
      let open = true;
      const finish = (r: "unlocked" | "fallback" | "cancel") => {
        if (!open) return;
        open = false;
        d.close();
        resolve(r);
      };
      const d = this.dialog(
        {
          type: "dialog",
          label: t("OpenPassword locked"),
          title: t("OpenPassword is locked"),
          sub: o.purpose === "save" ? t("Unlock OpenPassword to save a passkey for {host}.", { host: o.host }) : t("Unlock OpenPassword to sign in to {host} with your passkey.", { host: o.host }),
          closable: true,
          actions: [["fallback", t("Use another device"), "link"], ["unlock", t("Unlock OpenPassword"), "primary"]],
        },
        ({ action }) => {
          if (action === "unlock") {
            o.onUnlock();
            d.update({ actions: [["fallback", t("Use another device"), "link"], ["unlock", t("Waiting for unlock…"), "primary"]] });
          } else finish(action === "fallback" ? "fallback" : "cancel");
        },
        () => {
          open = false;
          resolve("cancel");
        },
      );
      void o.waitUnlocked(() => open).then((ok) => ok && finish("unlocked"));
    });
  }

  notice(title: string, text: string): Promise<void> {
    return new Promise((resolve) => {
      const d = this.dialog(
        { type: "dialog", label: "OpenPassword", title, sub: text, closable: false, actions: [["ok", t("OK"), "primary"]] },
        () => {
          d.close();
          resolve();
        },
        resolve,
      );
    });
  }

  passkeyDone(text: string) {
    const d = this.dialog({ type: "done", text }, () => {});
    setTimeout(() => d.close(), 1600);
  }


  // ───────────── sign-in bar, "finish signing in", what's new ─────────────

  /**
   * A bar at the top of a login page: the login that matches, a Sign in button, and the other matching logins under
   * "Other logins". Like the badge it only reacts to real clicks.
   */
  signInBar(spec: { title: string; username: string; bottom?: boolean; others: { id: string; title: string; username: string }[]; onSignIn: (id: string | null) => void; onClose: () => void }): { close: () => void } {
    this.attach();
    const trusted = (fn: () => void) => (e: Event) => {
      if (e.isTrusted) fn();
    };
    const wrap = h("div", { class: spec.bottom ? "bar-wrap bottom" : "bar-wrap", role: "region", "aria-label": t("OpenPassword sign-in") });
    const go = h("button", { class: "go", type: "button" }, icon("user", 16), t("Sign in"));
    const x = h("button", { class: "x", type: "button", "aria-label": t("Close") }, icon("close", 14));
    const bar = h("div", { class: "bar" }, logo(24), h("div", { class: "txt" }, h("div", { class: "t1" }, spec.title), h("div", { class: "t2" }, spec.username)), go, x);
    wrap.append(bar);
    const close = () => {
      wrap.remove();
    };
    go.addEventListener("click", trusted(() => (close(), spec.onSignIn(null))));
    x.addEventListener("click", trusted(() => (close(), spec.onClose())));
    if (spec.others.length) {
      const tab = h("button", { class: "bar-tab", type: "button", "aria-expanded": "false" }, t("Other logins"), icon("chevron", 12));
      let list: HTMLElement | null = null;
      tab.addEventListener(
        "click",
        trusted(() => {
          if (list) {
            list.remove();
            list = null;
            tab.setAttribute("aria-expanded", "false");
            return;
          }
          list = h("div", { class: "bar-list" }, ...spec.others.map((o) => {
            const row = h("button", { class: "row", type: "button" }, h("div", { class: "avatar accent" }, (o.title[0] ?? "?").toUpperCase()), h("div", { class: "txt" }, h("div", { class: "t1" }, o.title), h("div", { class: "t2" }, o.username)));
            row.addEventListener("click", trusted(() => (close(), spec.onSignIn(o.id))));
            return row;
          }));
          wrap.append(list);
          tab.setAttribute("aria-expanded", "true");
        }),
      );
      wrap.insertBefore(tab, null);
    }
    this.wrap.append(wrap);
    return { close };
  }

  /** "Finish signing in on this page": the next step of a login started on an earlier page */
  finishPill(onClick: () => void, onClose: () => void): { close: () => void } {
    this.attach();
    const go = h("button", { class: "go", type: "button" }, t("Finish signing in on this page"));
    const x = h("button", { class: "x", type: "button", "aria-label": t("Close") }, icon("close", 14));
    const pill = h("div", { class: "pill", role: "status" }, logo(24), go, x);
    const close = () => pill.remove();
    go.addEventListener("click", (e) => e.isTrusted && (close(), onClick()));
    x.addEventListener("click", (e) => e.isTrusted && (close(), onClose()));
    this.wrap.append(pill);
    return { close };
  }

  /** "Save this one-time password?": pick the login (when several match) and save */
  otpCard(spec: { items: { id: string; title: string; username: string; hasOtp: boolean }[]; onSave: (id: string) => Promise<void>; onClose: () => void }): void {
    this.attach();
    let picked = spec.items[0].id;
    const x = h("button", { class: "x", type: "button", "aria-label": t("Close") }, icon("close", 14));
    const save = h("button", { class: "btn primary", type: "button" }, t("Save"));
    const later = h("button", { class: "btn", type: "button" }, t("Not now"));
    const rows = spec.items.slice(0, 6).map((i) => {
      const row = h("button", { class: `row choice${i.id === picked ? " sel" : ""}`, type: "button", role: "radio", "aria-checked": String(i.id === picked) }, h("div", { class: "avatar accent" }, (i.title[0] ?? "?").toUpperCase()), h("div", { class: "txt" }, h("div", { class: "t1" }, i.title), h("div", { class: "t2" }, i.hasOtp ? `${i.username} · ${t("replaces its code")}` : i.username)));
      row.addEventListener("click", (e) => {
        if (!e.isTrusted) return;
        picked = i.id;
        for (const r of rows) {
          r.classList.toggle("sel", r === row);
          r.setAttribute("aria-checked", String(r === row));
        }
      });
      return row;
    });
    const card = h("div", { class: "news", role: "dialog", "aria-label": t("Save this one-time password?") }, h("div", { class: "card-head" }, logo(24), h("div", { class: "card-title" }, t("Save this one-time password?")), x), h("p", {}, t("Add it to a login for this site, and OpenPassword will fill the code in for you.")), h("div", { class: "choices" }, ...rows), h("div", { class: "actions" }, later, save));
    const close = () => card.remove();
    x.addEventListener("click", (e) => e.isTrusted && (close(), spec.onClose()));
    later.addEventListener("click", (e) => e.isTrusted && (close(), spec.onClose()));
    save.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      save.setAttribute("disabled", "");
      void spec.onSave(picked).then(close, () => save.removeAttribute("disabled"));
    });
    this.wrap.append(card);
  }

  /** a one-time card about something new */
  announce(spec: { title: string; body: string; primary: string; onPrimary: () => void }): void {
    this.attach();
    const x = h("button", { class: "x", type: "button", "aria-label": t("Close") }, icon("close", 14));
    const got = h("button", { class: "btn primary", type: "button" }, t("Got it"));
    const more = h("button", { class: "btn", type: "button" }, spec.primary);
    const card = h("div", { class: "news", role: "dialog", "aria-label": spec.title }, h("div", { class: "card-head" }, logo(24), h("div", { class: "card-title" }, spec.title), x), h("p", {}, spec.body), h("div", { class: "actions" }, more, got));
    const close = () => card.remove();
    x.addEventListener("click", (e) => e.isTrusted && close());
    got.addEventListener("click", (e) => e.isTrusted && close());
    more.addEventListener("click", (e) => e.isTrusted && (close(), spec.onPrimary()));
    this.wrap.append(card);
  }

  // ───────────── toast + fill highlight ─────────────

  toast(text: string) {
    this.attach();
    const t = document.createElement("div");
    t.className = "toast";
    t.append(logo(16), h("span", {}, text));
    this.wrap.append(t);
    setTimeout(() => t.remove(), 2600);
  }

  flash(el: HTMLElement) {
    this.attach();
    const r = el.getBoundingClientRect();
    if (!r.width) return;
    const f = document.createElement("div");
    f.className = "flash";
    Object.assign(f.style, { left: `${r.left - 2}px`, top: `${r.top - 2}px`, width: `${r.width + 4}px`, height: `${r.height + 4}px` });
    this.wrap.append(f);
    setTimeout(() => f.remove(), 800);
  }
}
