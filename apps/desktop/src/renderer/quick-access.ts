import "./i18n.ts";
import { t } from "@openpassword/core/i18n/index";
import type { QuickAccessActionResult, QuickAccessField, QuickAccessInfo, QuickAccessItem, QuickAccessSearch, QuickAccessSignIn, SaveLoginResult, UnlockResult } from "../shared/protocol.ts";

interface QuickAccessApi {
  info(): Promise<QuickAccessInfo>;
  search(query: string): Promise<QuickAccessSearch>;
  copy(itemId: string, fieldId: string): Promise<QuickAccessActionResult>;
  type(itemId: string, fieldId: string): Promise<QuickAccessActionResult>;
  fill(itemId: string): Promise<QuickAccessActionResult>;
  openWebsite(itemId: string): Promise<QuickAccessActionResult>;
  openItem(itemId: string): Promise<void>;
  generatePassword(): Promise<string>;
  saveLogin(login: { title: string; url: string; username: string; password: string }): Promise<SaveLoginResult>;
  unlockWithPassword(password: string): Promise<UnlockResult>;
  unlockWithBiometrics(): Promise<UnlockResult>;
  openApp(): Promise<void>;
  hide(): Promise<void>;
  openAccessibilitySettings(): Promise<void>;
  onShown(fn: () => void): void;
  onStateChanged(fn: () => void): void;
  icons(hosts: string[]): Promise<Record<string, string | null>>;
}
declare global {
  interface Window {
    quickAccess: QuickAccessApi;
  }
}

const api = window.quickAccess;
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const q = $<HTMLInputElement>("q");
const list = $<HTMLUListElement>("list");
const detail = $("detail");
const views = ["results", "empty", "locked", "loading", "unavailable", "new"] as const;
type View = (typeof views)[number];

let info: QuickAccessInfo = { platform: "darwin", shortcut: "", fillPressEnter: false };
let items: QuickAccessItem[] = [];
let sel = 0;
let view: View = "loading";
/** it's taking long: maybe the server can't be reached, which the app's own window explains */
let slow: ReturnType<typeof setTimeout> | null = null;
let searchSeq = 0;
let lastQuery = "";
/** the person moved the selection since the window opened: only then does a refresh keep it */
let moved = false;
let statusTimer: ReturnType<typeof setTimeout> | null = null;

const mac = () => info.platform === "darwin";
/** which quick unlock the lock view offers */
let bioKind: "touchid" | "hello" = "touchid";
const bioName = () => (bioKind === "hello" ? "Windows Hello" : "Touch ID");
const mod = (e: KeyboardEvent) => (mac() ? e.metaKey : e.ctrlKey);
const modLabel = () => (mac() ? "⌘" : "Ctrl+");
const shiftLabel = () => (mac() ? "⇧" : "Shift+");
const altLabel = () => (mac() ? "⌥" : "Alt+");
const modKey = () => (mac() ? "⌘" : "Ctrl");
const shiftKey = () => (mac() ? "⇧" : "Shift");
const altKey = () => (mac() ? "⌥" : "Alt");

const CATEGORY_COLORS: Record<string, string> = {
  LOGIN: "#4f7cff",
  PASSWORD: "#8e4ec6",
  CREDIT_CARD: "#f76b15",
  IDENTITY: "#30a46c",
  SECURE_NOTE: "#d6a000",
  BANK_ACCOUNT: "#12a594",
  SSH_KEY: "#6b7280",
  API_CREDENTIAL: "#0091ff",
};

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> & { className?: string } = {}, ...children: (Node | string)[]) {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...children);
  return n;
}

// ── icons: the website's logo from the server (via the main process), else a letter tile ──

const icons = new Map<string, string | null>();
const waiting = new Set<string>();
let iconTimer: ReturnType<typeof setTimeout> | null = null;

function requestIcons(hosts: string[]) {
  for (const h of hosts) if (h && !icons.has(h)) waiting.add(h);
  if (!waiting.size || iconTimer) return;
  iconTimer = setTimeout(async () => {
    iconTimer = null;
    const batch = [...waiting];
    waiting.clear();
    const got = await api.icons(batch).catch(() => ({}) as Record<string, string | null>);
    for (const h of batch) icons.set(h, got[h] ?? null);
    for (const img of document.querySelectorAll<HTMLElement>(".tile[data-host]")) applyIcon(img);
  }, 30);
}

function applyIcon(tile: HTMLElement) {
  const src = icons.get(tile.dataset.host ?? "");
  if (!src || tile.classList.contains("has-img")) return;
  const img = el("img", { alt: "", src });
  img.addEventListener("error", () => (img.remove(), tile.classList.remove("has-img")));
  tile.replaceChildren(img);
  tile.classList.add("has-img");
}

function tile(letter: string, color: string, host: string | null, size: "" | "lg" | "sm" = "") {
  const t = el("span", { className: `tile${size ? ` ${size}` : ""}` }, letter.toUpperCase());
  t.style.setProperty("--tile", color);
  t.setAttribute("aria-hidden", "true");
  if (host) {
    t.dataset.host = host;
    if (icons.has(host)) applyIcon(t);
    else requestIcons([host]);
  }
  return t;
}

const badge = (item: QuickAccessItem, large = false) => tile(item.title.trim()[0] ?? "?", CATEGORY_COLORS[item.category] ?? "#6b7280", item.host || null, large ? "lg" : "");
const providerTile = (m: QuickAccessSignIn) => tile(m.name[0] ?? "?", /^#[0-9a-f]{3,8}$/i.test(m.color) ? m.color : "#6b7280", m.iconDomain ?? null, "sm");
const signInLabel = (m: QuickAccessSignIn) => `${t("Sign in with {provider}", { provider: m.name })}${m.account ? ` · ${m.account}` : ""}`;

function setView(v: View) {
  view = v;
  for (const name of views) $(`view-${name}`).hidden = name !== v;
  if (v !== "loading") {
    if (slow) clearTimeout(slow);
    slow = null;
    $("loading-open").hidden = true;
  } else slow ??= setTimeout(() => ($("loading-open").hidden = false), 5000);
  renderHints();
}

function status(msg: string, kind: "ok" | "err" | "" = "", ms = 4000) {
  const s = $("status");
  s.textContent = msg;
  s.className = kind;
  if (statusTimer) clearTimeout(statusTimer);
  if (ms) statusTimer = setTimeout(() => (s.textContent = ""), ms);
}

function permissionBanner(text: string | null) {
  $("permission").hidden = !text;
  $("permission-text").textContent = text ?? "";
}

function renderHints() {
  const h = $("hints");
  if (view === "results") {
    const it = items[sel];
    const text = it && (byKind(it, "username") ?? it.fields.find((f) => f.kind === "text"));
    const secret = it && [byKind(it, "password"), byKind(it, "concealed")].find((f) => f && !f.fillOnly);
    const parts: [string[], string][] = [];
    if (it?.canFill) parts.push([["↵"], t("Fill")]);
    if (text) parts.push([[modKey(), "C"], text.label]);
    if (secret) parts.push([[shiftKey(), modKey(), "C"], secret.label]);
    if (it && byKind(it, "otp") && !byKind(it, "otp")!.fillOnly) parts.push([[altKey(), modKey(), "C"], t("code")]);
    if (it?.hasWebsite) parts.push([[modKey(), "O"], t("website")]);
    parts.push([[modKey(), "N"], t("new login")]);
    h.replaceChildren(...parts.map(([keys, label]) => el("span", {}, ...keys.map((k) => el("kbd", {}, k)), label)));
  } else if (view === "new") h.replaceChildren(el("span", {}, el("kbd", {}, "↵"), t("save")), el("span", {}, el("kbd", {}, "esc"), t("back")));
  else h.textContent = info.shortcut ? t("{shortcut} opens Quick Access", { shortcut: info.shortcut.replace(/CommandOrControl|CmdOrCtrl/, mac() ? "⌘" : "Ctrl").replace(/\+/g, mac() ? "" : "+").replace("Shift", mac() ? "⇧" : "Shift").replace("Space", " Space") }) : "";
}

// ── results ────────────────────────────────────────────

function fieldRow(item: QuickAccessItem, f: QuickAccessField) {
  const secret = f.kind === "password" || f.kind === "concealed" || f.kind === "otp";
  const value = el("div", { className: `f-value${secret ? " dots" : ""}` }, secret ? (f.kind === "otp" ? "••• •••" : "••••••••••") : (f.preview ?? ""));
  if (f.fillOnly) {
    // the vault allows filling but not copying or viewing passwords ("View and copy passwords" is off)
    const note = el("span", { className: "fill-only", textContent: item.canFill ? t("Fill only") : t("Can't copy") });
    note.title = t("Your access to this vault lets you fill this, not copy or view it.");
    const row = el("div", { className: "field" }, el("div", { className: "f-texts" }, el("div", { className: "f-label" }, f.label), value), note);
    row.dataset.fieldId = f.id;
    return row;
  }
  const copy = el("button", { type: "button", className: "sm", textContent: t("Copy"), title: t("Copy {field}", { field: f.label }) });
  copy.addEventListener("click", () => void copyField(item, f));
  const type = el("button", { type: "button", className: "sm", textContent: t("Type"), title: t("Type {field} into the app you were using", { field: f.label }) });
  type.addEventListener("click", () => void typeField(item, f));
  const row = el("div", { className: "field" }, el("div", { className: "f-texts" }, el("div", { className: "f-label" }, f.label), value), el("div", { className: "f-btns" }, copy, type));
  row.dataset.fieldId = f.id;
  return row;
}

function renderDetail() {
  const it = items[sel];
  detail.replaceChildren();
  if (!it) return;
  const actions = el("div", { className: "d-actions" });
  if (it.canFill) {
    const fill = el("button", { className: "primary", type: "button", textContent: t("Fill") });
    fill.title = t("Type the username, Tab and password into the app you were using");
    fill.addEventListener("click", () => void fillItem(it));
    actions.append(fill);
  }
  if (it.hasWebsite) {
    const open = el("button", { type: "button", textContent: t("Open Website") });
    open.addEventListener("click", () => void openWebsite(it));
    actions.append(open);
  }
  const inApp = el("button", { type: "button", textContent: t("Open in OpenPassword") });
  inApp.addEventListener("click", () => void api.openItem(it.id));
  actions.append(inApp);
  const chips = el("div", { className: "chips" }, ...[it.vault, it.host].filter(Boolean).map((text) => el("span", { className: "chip" }, text)));
  detail.append(el("div", { className: "d-head" }, badge(it, true), el("div", { className: "texts" }, el("div", { className: "title" }, it.title || t("Untitled")), chips)), actions);
  if (it.signIn?.length) {
    detail.append(
      el("div", { className: "section-label" }, t("Sign-in methods")),
      el(
        "div",
        { className: "fields" },
        ...it.signIn.map((m) => {
          const row = el("div", { className: "signin" }, providerTile(m), el("div", { className: "s-texts" }, el("div", {}, t("Sign in with {provider}", { provider: m.name })), ...(m.account ? [el("div", { className: "s-account" }, m.account)] : [])));
          if (m.ref) {
            const open = el("button", { type: "button", className: "sm", textContent: t("Open {provider} login", { provider: m.name }) });
            open.addEventListener("click", () => void api.openItem(m.ref!));
            row.append(open);
          }
          return row;
        }),
      ),
    );
  }
  if (it.fields.length) detail.append(...(it.signIn?.length ? [el("div", { className: "section-label" }, t("Fields"))] : []), el("div", { className: "fields" }, ...it.fields.map((f) => fieldRow(it, f))));
}

function renderList() {
  list.replaceChildren(
    ...items.map((it, i) => {
      const sub = it.subtitle || (it.signIn?.[0] ? signInLabel(it.signIn[0]) : "") || it.host || it.vault;
      const title = el("div", { className: "title" }, it.title || t("Untitled"), ...(it.favorite ? [el("span", { className: "fav", title: t("Favorite") }, "★")] : []), ...(it.reason === "front" ? [el("span", { className: "suggested" }, t("Suggested"))] : []));
      const li = el("li", { className: i === sel ? "sel" : "" }, badge(it), el("div", { className: "texts" }, title, el("div", { className: "sub" }, sub)));
      li.setAttribute("role", "option");
      li.setAttribute("aria-selected", String(i === sel));
      li.dataset.id = it.id;
      li.addEventListener("click", () => select(i));
      li.addEventListener("dblclick", () => (it.canFill ? void fillItem(it) : void api.openItem(it.id)));
      return li;
    }),
  );
  renderDetail();
  renderHints();
}

function select(i: number) {
  if (!items.length) return;
  moved = true;
  sel = Math.max(0, Math.min(items.length - 1, i));
  renderList();
  list.children[sel]?.scrollIntoView({ block: "nearest" });
}

async function refresh() {
  if (view === "new") return;
  const seq = ++searchSeq;
  const query = q.value;
  const r = await api.search(query);
  if (seq !== searchSeq || (view as View) === "new") return;
  if (r.state === "locked") {
    setView("locked");
    $("locked-email").textContent = r.email ?? "";
    $("unlock-bio").hidden = !r.biometric;
    bioKind = r.biometric ?? bioKind;
    $("unlock-bio").textContent = t("Unlock with {method}", { method: bioName() });
    if (!r.biometric) $<HTMLInputElement>("unlock-pw").focus();
    return;
  }
  if (r.state === "loading") return setView("loading");
  if (r.state === "unavailable") {
    setView("unavailable");
    $("unavailable-text").textContent = r.message;
    return;
  }
  // a new search selects the best match; refreshing the same search keeps the selection
  const prevId = moved && query === lastQuery ? items[sel]?.id : undefined;
  lastQuery = query;
  items = r.items;
  const keep = items.findIndex((i) => i.id === prevId);
  sel = keep >= 0 ? keep : 0;
  if (!items.length) {
    setView("empty");
    $("empty-text").textContent = q.value.trim() ? t("No items match your search.") : t("Your vault is empty.");
  } else setView("results");
  renderList();
  if (r.offline) status(t("Offline — showing this device's copy"), "", 0);
}

let debounce: ReturnType<typeof setTimeout> | null = null;
q.addEventListener("input", () => {
  if (debounce) clearTimeout(debounce);
  debounce = setTimeout(() => void refresh(), 60);
});

// ── actions ────────────────────────────────────────────

function afterAction(r: QuickAccessActionResult, okMsg: string) {
  if (r.ok) {
    permissionBanner(null);
    status(r.clearsIn ? t("{action} — clears in {seconds}s", { action: okMsg, seconds: r.clearsIn }) : okMsg, "ok");
  } else if (r.needsPermission) {
    permissionBanner(r.error ?? t("OpenPassword needs permission to type into other apps."));
  } else status(r.error ?? t("Something went wrong"), "err", 6000);
}

const byKind = (it: QuickAccessItem | undefined, kind: QuickAccessField["kind"]) => it?.fields.find((f) => f.kind === kind);

async function copyField(it: QuickAccessItem, f: QuickAccessField) {
  if (f.fillOnly) return status(t("Your access to this vault lets you fill this, not copy it."), "err", 5000);
  afterAction(await api.copy(it.id, f.id), t("{field} copied", { field: `${f.label[0].toUpperCase()}${f.label.slice(1)}` }));
}

async function typeField(it: QuickAccessItem, f: QuickAccessField) {
  if (f.fillOnly) return status(t("Your access to this vault lets you fill this, not type it."), "err", 5000);
  afterAction(await api.type(it.id, f.id), t("Typed {field}", { field: f.label }));
}

async function fillItem(it: QuickAccessItem) {
  status(t("Filling…"), "", 0);
  afterAction(await api.fill(it.id), t("Filled"));
}

async function openWebsite(it: QuickAccessItem) {
  afterAction(await api.openWebsite(it.id), t("Opened"));
}

// ── unlock ─────────────────────────────────────────────

async function unlockResult(r: UnlockResult) {
  if (!r.ok) return status(r.error ?? t("Couldn't unlock"), "err", 6000);
  $<HTMLInputElement>("unlock-pw").value = "";
  status("");
  await refresh();
  q.focus();
}

$("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $<HTMLInputElement>("unlock-pw");
  if (!pw.value) return;
  const btn = $<HTMLButtonElement>("unlock-go");
  btn.disabled = true;
  status(t("Unlocking…"), "", 0);
  try {
    await unlockResult(await api.unlockWithPassword(pw.value));
  } finally {
    btn.disabled = false;
  }
});

$("unlock-bio").addEventListener("click", async () => {
  status(t("Waiting for {method}…", { method: bioName() }), "", 0);
  await unlockResult(await api.unlockWithBiometrics());
});

// ── new login ──────────────────────────────────────────

async function openNew() {
  setView("new");
  permissionBanner(null);
  status("");
  const title = $<HTMLInputElement>("new-title");
  title.value = q.value.trim();
  $<HTMLInputElement>("new-url").value = "";
  $<HTMLInputElement>("new-username").value = "";
  const pw = $<HTMLInputElement>("new-password");
  pw.type = "password";
  $("new-show").textContent = t("Show");
  pw.value = await api.generatePassword().catch(() => "");
  title.focus();
}

function closeNew() {
  for (const id of ["new-title", "new-url", "new-username", "new-password"]) $<HTMLInputElement>(id).value = "";
  setView("results");
  void refresh();
  q.focus();
}

$("new").addEventListener("click", () => void openNew());
$("new-cancel").addEventListener("click", closeNew);
$("new-generate").addEventListener("click", async () => {
  $<HTMLInputElement>("new-password").value = await api.generatePassword().catch(() => "");
});
$("new-show").addEventListener("click", () => {
  const pw = $<HTMLInputElement>("new-password");
  pw.type = pw.type === "password" ? "text" : "password";
  $("new-show").textContent = pw.type === "password" ? t("Show") : t("Hide");
});
$("new-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $<HTMLButtonElement>("new-save");
  btn.disabled = true;
  try {
    const r = await api.saveLogin({
      title: $<HTMLInputElement>("new-title").value,
      url: $<HTMLInputElement>("new-url").value,
      username: $<HTMLInputElement>("new-username").value,
      password: $<HTMLInputElement>("new-password").value,
    });
    if (!r.ok) return status(r.error ?? t("Couldn't save"), "err", 6000);
    const title = $<HTMLInputElement>("new-title").value || $<HTMLInputElement>("new-url").value;
    closeNew();
    q.value = title;
    await refresh();
    status(t("Login saved"), "ok");
  } finally {
    btn.disabled = false;
  }
});

// ── keyboard & window ──────────────────────────────────

$("open-app").addEventListener("click", () => void api.openApp());
$("unavailable-open").addEventListener("click", () => void api.openApp());
$("loading-open").addEventListener("click", () => void api.openApp());
$("permission-open").addEventListener("click", () => void api.openAccessibilitySettings());

window.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    e.preventDefault();
    if (view === "new") return closeNew();
    return void api.hide();
  }
  if (mod(e) && e.key.toLowerCase() === "n" && !e.shiftKey) {
    e.preventDefault();
    return void openNew();
  }
  if (view !== "results") return;
  const it = items[sel];
  const inputSelection = q.selectionStart !== q.selectionEnd;
  if (e.key === "ArrowDown") return e.preventDefault(), select(sel + 1);
  if (e.key === "ArrowUp") return e.preventDefault(), select(sel - 1);
  if (!it) return;
  if (e.key === "Enter" && mod(e)) return e.preventDefault(), void api.openItem(it.id);
  if (e.key === "Enter") {
    e.preventDefault();
    if (it.canFill) return void fillItem(it);
    const first = it.fields.find((f) => f.kind !== "text") ?? it.fields[0];
    if (first) void copyField(it, first);
    return;
  }
  if (mod(e) && e.code === "KeyO") return e.preventDefault(), it.hasWebsite && void openWebsite(it);
  if (mod(e) && e.code === "KeyC") {
    const f = e.altKey ? byKind(it, "otp") : e.shiftKey ? byKind(it, "password") ?? byKind(it, "concealed") : inputSelection ? undefined : byKind(it, "username") ?? it.fields.find((x) => x.kind === "text");
    if (!f) return;
    e.preventDefault();
    void copyField(it, f);
  }
});

api.onShown(() => {
  moved = false;
  permissionBanner(null);
  if (view === "new") return;
  q.select();
  q.focus();
  void refresh();
});
api.onStateChanged(() => {
  // e.g. Travel Mode turned on: forget logos of sites that may now be hidden
  icons.clear();
  void refresh();
});

void api.info().then((i) => {
  info = i;
  renderHints();
  void refresh();
});

export {};
