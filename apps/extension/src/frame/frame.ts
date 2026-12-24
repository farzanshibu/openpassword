/**
 * OpenPassword's UI inside web pages: an extension page shown in an iframe the content script places over the
 * page (frame.html#<session>), so the page can't read it, restyle it or send it events — the inline menu,
 * save / update prompts and passkey dialogs. The same page is the confirmation window for filling a card
 * or identity, for "Ask before filling" and for the browser's sign-in pop-up (frame.html?confirm=<id>, opened with
 * windows.create), and the window that connects this browser to the desktop app (frame.html?desktop=1).
 *
 * What to show comes from the background (ui:get); choices go back to it (ui:result) with whether this
 * frame could verify it was fully visible and on top (IntersectionObserver v2: opacity, filters, transforms
 * and anything covering it, in this frame and every page above it). Browsers without IOv2 report "not
 * verified", and the background then asks for confirmation in a separate window for cards and identities.
 *
 * Keyboard: the content script moves the focus here on ArrowDown; arrows, Enter, Space and Escape are
 * handled below (Escape hands the focus back to the page's field). Rows are buttons with listbox / option
 * roles, dialogs have role="dialog" and a label, for screen readers.
 */
import { send, type ConfirmView, type DesktopPairView, type UiResult, type UiRow, type UiSpec } from "../shared/messages.ts";
import { UI_CSS, h, icon, logo } from "../content/ui.ts";
import { t } from "@openpassword/core/i18n/index";
import { initI18n } from "../shared/i18n.ts";

const params = new URLSearchParams(location.search);
const confirmId = params.get("confirm");
const desktop = params.has("desktop");
const sid = location.hash.slice(1);

const style = document.createElement("style");
style.textContent =
  UI_CSS +
  `
html, body { margin: 0; background: transparent; overflow: hidden; }
body > .vars { background: var(--bg); min-height: 100vh; }
.menu, .card { position: static; box-shadow: none; animation: none; border: 0; border-radius: 0; width: auto; min-width: 0; max-width: none; }
/* a long menu scrolls inside the frame (the content script caps the frame's height) */
.menu { max-height: 338px; overflow: auto; }
.row:focus-visible, .btn:focus-visible, .x:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
.confirm { padding: 18px; }
.confirm .choices { max-height: 190px; }
.pair { font: 600 30px/1.3 ui-monospace, "SF Mono", Menlo, Consolas, monospace; letter-spacing: .06em; text-align: center; margin: 14px 0; }
.confirm .origins { margin-top: 8px; color: var(--fg2); font-size: 12px; word-break: break-all; }
`;
document.head.append(style);
const root = h("div", { class: "vars" });
document.body.append(root);

// ───────────────────────────── visibility (IntersectionObserver v2) ─────────────────────────────

let verified = false;
let visible = false;
let visibleSince = 0;
try {
  const io = new IntersectionObserver(
    (entries) => {
      const e = entries[entries.length - 1] as IntersectionObserverEntry & { isVisible?: boolean };
      if (typeof e.isVisible !== "boolean") return; // no v2: stays "not verified"
      verified = true;
      if (e.isVisible && !visible) visibleSince = performance.now();
      visible = e.isVisible;
    },
    { threshold: [1], trackVisibility: true, delay: 100 } as IntersectionObserverInit,
  );
  io.observe(root);
} catch {
  /* not supported */
}
/** visible and on top, and for long enough that the person could see what they clicked */
const seen = () => verified && visible && performance.now() - visibleSince > 250;

// ───────────────────────────── rendering ─────────────────────────────

let spec: UiSpec | null = null;
let selected: string | null = null;
/** the menu row selected with the arrow keys */
let sel = -1;
let input: HTMLInputElement | null = null;

/**
 * A mouse click counts as seen only after the frame has been fully visible for a moment; a key press on one of
 * our focused buttons is the person's (a page can't move the focus onto a button inside this frame).
 */
const result = (r: UiResult, viaKeyboard = false) =>
  void send("ui:result", { sid, result: r, visible: viaKeyboard ? verified && visible : seen(), verified }).catch(() => {});

function logoAvatar(src: string, letter: string): HTMLElement {
  const img = h("img", { src, alt: "" });
  const av = h("div", { class: "avatar logo" }, img);
  img.addEventListener("error", () => {
    av.className = "avatar";
    av.replaceChildren(letter);
  });
  return av;
}

function avatar(row: UiRow): HTMLElement {
  const letter = ((row.letter ?? row.title).trim()[0] ?? "?").toUpperCase();
  if (row.kind === "passkey") return h("div", { class: "avatar accent" }, icon("key"));
  if (row.kind === "generate") return h("div", { class: "avatar accent" }, icon("wand"));
  if (row.kind === "unlock") return h("div", { class: "avatar accent" }, icon("lock"));
  if (row.kind === "card") return h("div", { class: "avatar" }, icon("card"));
  if (row.kind === "sshKey") return h("div", { class: "avatar" }, icon("key"));
  if (row.kind === "identity") return h("div", { class: "avatar" }, icon("home"));
  const av = h("div", { class: row.color ? "avatar brand" : "avatar" }, letter);
  if (row.color && /^#[0-9a-f]{3,8}$/i.test(row.color)) av.style.background = row.color;
  return av;
}

function renderMenu(m: Extract<UiSpec, { type: "menu" }>) {
  const menu = h("div", { class: "menu", role: "listbox", "aria-label": `OpenPassword · ${m.host}` });
  menu.append(h("div", { class: "menu-head" }, logo(14), h("span", {}, `OpenPassword · ${m.host}`)));
  let last = "";
  for (const row of m.rows) {
    if (row.kind !== last && (row.kind === "passkey" || row.kind === "social" || (row.kind === "login" && (last === "passkey" || last === "social")))) {
      menu.append(h("div", { class: "section" }, row.kind === "passkey" ? t("Passkeys") : row.kind === "social" ? t("Sign in with") : t("Logins")));
    }
    last = row.kind;
    const b = h(
      "button",
      { class: "row", role: "option", "data-i": String(row.id), "aria-selected": "false" },
      avatar(row),
      h("div", { class: "txt" }, h("div", { class: "t1" }, row.title), row.subtitle ? h("div", { class: row.kind === "generate" ? "t2 mono" : "t2" }, row.subtitle) : null),
    );
    b.addEventListener("click", (e) => e.isTrusted && result({ row: row.id }));
    b.addEventListener("focus", () => menu.querySelectorAll(".row").forEach((r) => r.setAttribute("aria-selected", String(r === b))));
    menu.append(b);
  }
  if (!m.rows.length) menu.append(h("div", { class: "empty" }, m.emptyText));
  root.replaceChildren(menu);
  // logos from the server's icon service (through the background's cache)
  const domains = [...new Set(m.rows.map((r) => r.iconDomain).filter((d): d is string => !!d))];
  if (domains.length)
    void send("icons", { domains })
      .then(({ icons }) => {
        for (const row of m.rows) {
          const src = row.iconDomain && icons[row.iconDomain];
          const av = src ? root.querySelector(`.row[data-i="${row.id}"] .avatar`) : null;
          if (src && av && row.kind !== "card" && row.kind !== "identity") av.replaceWith(logoAvatar(src, av.textContent || "?"));
        }
      })
      .catch(() => {});
}

function renderDialog(d: Extract<UiSpec, { type: "dialog" }>) {
  const keepInput = input?.value ?? "";
  const card = h("div", { class: "card", role: "dialog", "aria-label": d.label });
  card.append(
    h(
      "div",
      { class: "card-head" },
      logo(28),
      h("div", { class: "txt" }, h("div", { class: "card-title" }, d.title), h("div", { class: "card-sub" }, d.sub)),
      d.closable ? h("button", { class: "x", "data-a": "close", "aria-label": t("Close") }, icon("close")) : null,
    ),
  );
  if (d.kv?.length) card.append(h("div", { class: "kv" }, ...d.kv.map(([k, v, mono]) => h("div", {}, h("span", { class: "k" }, k), h("span", { class: mono ? "v mono" : "v" }, v)))));
  if (d.choicesLabel) card.append(h("div", { class: "lbl" }, d.choicesLabel));
  if (d.choices?.length) {
    const list = h("div", { class: d.input ? "choices accounts" : "choices", role: "listbox", "aria-label": d.choicesLabel ?? t("Choices") });
    for (const c of d.choices) {
      const b = h(
        "button",
        { class: c.id === (selected ?? "") ? "row choice sel" : "row choice", "data-c": c.id, role: "option", "aria-selected": String(c.id === (selected ?? "")) },
        c.key ? h("div", { class: "avatar accent" }, icon("key")) : h("div", { class: "avatar" }, c.id ? (c.title[0] ?? "?").toUpperCase() : "…"),
        h("div", { class: "txt" }, h("div", { class: "t1" }, c.title), c.sub ? h("div", { class: "t2" }, c.sub) : null),
      );
      b.addEventListener("click", () => {
        selected = c.id || null;
        renderDialog(d);
        if (!c.id) input?.focus();
        else root.querySelector<HTMLElement>(`[data-c="${CSS.escape(c.id)}"]`)?.focus();
      });
      list.append(b);
    }
    card.append(list);
  }
  input = null;
  if (d.input && (!d.choices?.length || !selected)) {
    input = h("input", { class: "field-in", type: "email", placeholder: d.input.placeholder, "aria-label": d.input.label, autocomplete: "off", spellcheck: "false" });
    input.value = keepInput;
    card.append(input);
  }
  if (d.note) card.append(h("div", { class: "note" }, d.note));
  if (d.offline) card.append(h("div", { class: "note offline", "data-offline": "" }, d.offline));
  const actions = h("div", { class: "actions" });
  for (const [a, text, styleName] of d.actions) {
    const b = h("button", { class: styleName ? `btn ${styleName}` : "btn", "data-a": a }, text);
    if (d.busy) b.disabled = true;
    actions.append(b);
  }
  card.append(actions);
  if (d.error) card.append(h("div", { class: "error", role: "alert" }, d.error));
  for (const b of Array.from(card.querySelectorAll<HTMLButtonElement>("[data-a]"))) b.addEventListener("click", (e) => e.isTrusted && act(b.dataset.a!));
  root.replaceChildren(card);
}

function act(action: string, viaKeyboard = false) {
  if (spec?.type !== "dialog" || spec.busy) return;
  // a click the frame can tell wasn't seen (covered / see-through, or it only just appeared): ignore it
  if (!viaKeyboard && verified && !seen()) return;
  result({ action, choice: selected, input: input?.value.trim() ?? "" }, viaKeyboard);
}

function render(next: UiSpec) {
  const focusedKey = (document.activeElement as HTMLElement | null)?.dataset;
  // a new dialog starts from its own default choice; updates of the same dialog keep the person's choice
  if (next.type === "dialog" && (spec?.type !== "dialog" || spec.label !== next.label || spec.title !== next.title)) selected = next.selected ?? null;
  spec = next;
  if (next.type === "menu") {
    sel = -1; // typing narrowed the list
    renderMenu(next);
  }
  else if (next.type === "dialog") renderDialog(next);
  else root.replaceChildren(h("div", { class: "card" }, h("div", { class: "ok", role: "status" }, icon("check", 18), h("span", {}, next.text))));
  // keep the keyboard focus where it was across updates
  if (focusedKey?.a) root.querySelector<HTMLElement>(`[data-a="${CSS.escape(focusedKey.a)}"]`)?.focus();
  else if (focusedKey?.i) root.querySelector<HTMLElement>(`[data-i="${CSS.escape(focusedKey.i)}"]`)?.focus();
  remeasure();
}

let lastSize = "";
function reportSize() {
  const w = Math.ceil(root.scrollWidth);
  const hgt = Math.ceil((root.firstElementChild as HTMLElement | null)?.getBoundingClientRect().height ?? root.scrollHeight);
  const key = `${w}x${hgt}`;
  // nothing rendered yet (or a 0-height frame not laid out yet): don't report, try again shortly
  if (!hgt || !w) return;
  if (key === lastSize || !sid) return;
  lastSize = key;
  void send("ui:size", { sid, w, h: hgt }).catch(() => {});
}
new ResizeObserver(reportSize).observe(root);
/** hidden / tiny cross-origin frames get few rendering updates: measure again after rendering */
const remeasure = () => [0, 60, 250, 800].forEach((ms) => setTimeout(reportSize, ms));

// ───────────────────────────── keyboard ─────────────────────────────

const rows = () => Array.from(root.querySelectorAll<HTMLElement>(".menu .row"));
window.addEventListener("focus", () => {
  // the content script moved the focus here (ArrowDown in the page's field): select the first row
  if (spec?.type === "menu" && !root.contains(document.activeElement)) rows()[0]?.focus();
});
document.addEventListener("keydown", (e) => {
  if (spec?.type === "menu") {
    const list = rows();
    const i = list.indexOf(document.activeElement as HTMLElement);
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const n = list.length;
      if (n) list[i < 0 ? 0 : (i + (e.key === "ArrowDown" ? 1 : n - 1)) % n].focus();
    } else if (e.key === "Escape" || e.key === "Tab") {
      e.preventDefault();
      result({ escape: true });
    } else if ((e.key === "Enter" || e.key === " ") && i >= 0) {
      e.preventDefault();
      result({ row: Number(list[i].dataset.i) }, true);
    }
    return;
  }
  if (spec?.type === "dialog") {
    const t = document.activeElement as HTMLElement | null;
    if ((e.key === "Enter" || e.key === " ") && t?.dataset.a) {
      e.preventDefault();
      act(t.dataset.a, true);
    } else if ((e.key === "Enter" || e.key === " ") && t?.dataset.c !== undefined) {
      e.preventDefault();
      t.click();
    } else if (e.key === "Enter" && t === input) {
      e.preventDefault();
      const primary = spec.actions.find(([, , st]) => st === "primary");
      if (primary) act(primary[0], true);
    } else if (e.key === "Escape" && spec.closable) {
      e.preventDefault();
      act("close", true);
    }
  }
});

// ───────────────────────────── start ─────────────────────────────

/** arrow keys typed in the page's field (relayed: the focus stays in the page) */
function keyFromPage(key: string) {
  if (spec?.type !== "menu") return;
  const list = rows();
  const n = list.length;
  if (!n) return;
  if (key === "ArrowDown" || key === "ArrowUp") {
    sel = key === "ArrowDown" ? (sel + 1) % n : (sel - 1 + n) % n;
    list.forEach((r, i) => {
      r.classList.toggle("sel", i === sel);
      r.setAttribute("aria-selected", String(i === sel));
    });
    list[sel].scrollIntoView({ block: "nearest" });
  } else if (key === "Enter" && sel >= 0) result({ row: Number(list[sel].dataset.i) }, true);
}

/** the session secret (from the background): only the content script that opened this frame has it */
let token = "";
window.addEventListener("message", (e) => {
  const d = e.data as { tp?: unknown; t?: string; spec?: UiSpec; key?: string } | null;
  if (!token || !d || typeof d !== "object" || d.tp !== token) return;
  if (d.t === "update" && d.spec) render(d.spec);
  else if (d.t === "key" && typeof d.key === "string") keyFromPage(d.key);
});

async function startConfirm(cid: string) {
  document.title = t("OpenPassword — confirm");
  const d = await send("ui:confirmGet", { cid }).catch(() => null);
  if (!d) {
    root.replaceChildren(h("div", { class: "card confirm" }, h("div", { class: "card-title" }, t("This request has expired."))));
    return;
  }
  const { title, sub, what } = confirmText(d);
  let choice = d.choices?.[0]?.id;
  const list = d.choices?.length
    ? h("div", { class: "choices", role: "radiogroup", "aria-label": t("Login") }, ...d.choices.map((c) =>
        h("button", { class: c.id === choice ? "row choice sel" : "row choice", role: "radio", "data-c": c.id, "aria-checked": String(c.id === choice) }, h("div", { class: "avatar" }, (c.title[0] ?? "?").toUpperCase()), h("div", { class: "txt" }, h("div", { class: "t1" }, c.title), c.sub ? h("div", { class: "t2" }, c.sub) : null)),
      ))
    : null;
  const rows = Array.from(list?.children ?? []) as HTMLElement[];
  const pick = (b: HTMLElement) => {
    choice = b.dataset.c;
    for (const r of rows) {
      r.classList.toggle("sel", r === b);
      r.setAttribute("aria-checked", String(r === b));
    }
    b.focus();
  };
  rows.forEach((b, i) => {
    b.addEventListener("click", () => pick(b));
    b.addEventListener("keydown", (e) => {
      const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
      if (!step) return;
      e.preventDefault();
      pick(rows[(i + step + rows.length) % rows.length]);
    });
  });
  const card = h(
    "div",
    { class: "card confirm", role: "dialog", "aria-label": title },
    h("div", { class: "card-head" }, logo(28), h("div", { class: "txt" }, h("div", { class: "card-title" }, title), h("div", { class: "card-sub" }, sub))),
    list ?? h("div", { class: "kv" }, h("div", {}, h("span", { class: "k" }, what), h("span", { class: "v" }, d.title)), d.subtitle ? h("div", {}, h("span", { class: "k" }, d.kind === "login" ? t("username") : t("details")), h("span", { class: "v" }, d.subtitle)) : null),
    h("div", { class: "origins" }, (d.kind === "signin" ? t("Sends it to: {sites}", { sites: d.origins.join(", ") }) : t("Fills fields on: {sites}", { sites: d.origins.join(", ") || d.host }))),
    h("div", { class: "actions" }, h("button", { class: "btn", "data-a": "cancel" }, t("Cancel")), h("button", { class: "btn primary", "data-a": "fill" }, d.kind === "signin" ? t("Sign in") : t("Fill"))),
  );
  root.replaceChildren(card);
  // the window can open while someone is typing in the page: keys and clicks of the first moment aren't an answer
  const shown = performance.now();
  const done = async (ok: boolean) => {
    if (ok && performance.now() - shown < 500) return;
    await send("ui:confirm", { cid, ok, choice }).catch(() => {});
    window.close();
  };
  card.querySelector<HTMLButtonElement>('[data-a="fill"]')!.addEventListener("click", (e) => e.isTrusted && void done(true));
  card.querySelector<HTMLButtonElement>('[data-a="cancel"]')!.addEventListener("click", () => void done(false));
  document.addEventListener("keydown", (e) => e.key === "Escape" && void done(false));
  card.querySelector<HTMLButtonElement>('[data-a="fill"]')!.focus();
}

function confirmText(d: ConfirmView): { title: string; sub: string; what: string } {
  const covered = t("OpenPassword couldn't check that its menu was fully visible on the page, so it asks here.");
  const setting = t("You asked OpenPassword to check with you before filling. You can change this in its settings.");
  if (d.kind === "signin") return { title: t("Sign in to {host}?", { host: d.host }), sub: t("This website asks for a login in your browser's own sign-in window. Cancel to type one there instead."), what: "" };
  const sub = d.why === "covered" ? covered : setting;
  if (d.kind === "login") return { title: t("Fill login on {host}?", { host: d.host }), sub, what: t("login") };
  return d.kind === "card" ? { title: t("Fill card on {host}?", { host: d.host }), sub, what: t("card") } : { title: t("Fill identity on {host}?", { host: d.host }), sub, what: t("identity") };
}

/** "Unlock with the desktop app": shows the code to compare with the app's question. */
async function startDesktop() {
  document.title = t("OpenPassword — connect to the desktop app");
  let last = "";
  const draw = (v: DesktopPairView) => {
    const key = JSON.stringify(v);
    if (key === last) return;
    last = key;
    const button = (text: string, primary: boolean, run: () => void) => {
      const b = h("button", { class: primary ? "btn primary" : "btn" }, text);
      b.addEventListener("click", run);
      return b;
    };
    const close = button(v.step === "done" ? t("Done") : t("Cancel"), v.step === "done", () => window.close());
    const body =
      v.step === "code"
        ? [h("div", { class: "pair", role: "status", id: "pair-code" }, v.code), h("div", { class: "note" }, t("The desktop app is asking whether to connect this browser. Choose “The Codes Match” there only if it shows this same code."))]
        : v.step === "done"
          ? [h("div", { class: "ok", role: "status", style: "margin-top: 14px" }, icon("check", 18), h("span", {}, t("Connected. You can now unlock OpenPassword here with the desktop app.")))]
          : v.step === "failed"
            ? [h("div", { class: "error", role: "alert" }, v.message)]
            : [h("div", { class: "note", role: "status" }, t("Looking for the desktop app…"))];
    root.replaceChildren(
      h(
        "div",
        { class: "card confirm", role: "dialog", "aria-label": t("Connect to the desktop app") },
        h("div", { class: "card-head" }, logo(28), h("div", { class: "txt" }, h("div", { class: "card-title" }, t("Connect to the desktop app")), h("div", { class: "card-sub" }, t("Unlock OpenPassword in this browser with the desktop app, for example with Touch ID.")))),
        ...body,
        h("div", { class: "actions" }, close, v.step === "failed" ? button(t("Try again"), true, () => void poll(true)) : null),
      ),
    );
  };
  const poll = async (start = false) => {
    const v = await send("ui:desktopPair", { start }).catch((e): DesktopPairView => ({ step: "failed", message: e instanceof Error ? e.message : String(e) }));
    draw(v);
    if (v.step === "connecting" || v.step === "code") setTimeout(() => void poll(), 400);
  };
  await poll(true);
}

void initI18n()
  .catch(() => {})
  .then(() => {
    if (confirmId) void startConfirm(confirmId);
    else if (desktop) void startDesktop();
    else if (sid)
      void send("ui:get", { sid })
        .then(({ spec: s, token: secret }) => {
          token = secret;
          render(s);
        })
        .catch(() => {
          // expired: nothing to show (the content script closes this frame)
          void send("ui:size", { sid, w: 0, h: 0 }).catch(() => {});
        });
  });
