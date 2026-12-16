/**
 * The page script of the password changer. Like the sign-in script (mcp/signin/page.ts) it runs in an isolated
 * world of the tab's main document, so the page's own scripts can't wrap what it calls or read its variables, and it
 * is sent to the browser as source text: it must not use anything from outside the function.
 *
 * - "outline": what the page shows, for the rules (rules.ts) and, sanitized (outline.ts), for a model: headings,
 *   messages, form controls and buttons/links, each with an element id ("e12") that stays the same for the same
 *   element while the document lives. The ids are kept in this world only, not in the DOM, so the page can't move
 *   them to another element. Never a field's value: only whether it has one.
 * - "fill": values into elements by id, after checking every element is a field of the right kind (a password only
 *   ever goes into a password field), in the document of the origin the policy checked.
 * - "target": where an element's form would be sent, and whether a value OpenPassword filled is in it, so a form
 *   that sends elsewhere is refused before a password goes into it or it is submitted.
 * - "click", "href", "submit", "clear".
 */

export type Placeholder = "USERNAME" | "CURRENT_PASSWORD" | "NEW_PASSWORD" | "CONFIRM_NEW_PASSWORD" | "OTP";

export interface ChangeRequest {
  op: "outline" | "fill" | "click" | "href" | "submit" | "clear" | "target";
  /** fill, click, submit: the origin the policy checked; nothing happens in a document of another origin */
  origin?: string;
  /** click, href, submit: the element */
  id?: string;
  fills?: { id: string; kind: Placeholder; value: string }[];
}

export interface OutlineControl {
  id: string;
  tag: "input" | "select" | "textarea";
  type: string;
  label: string;
  name: string;
  htmlId: string;
  autocomplete: string;
  placeholder: string;
  /** element id of its form, if any */
  form: string | null;
  required: boolean;
  /** it has a value (never the value itself) */
  filled: boolean;
  invalid: boolean;
  /** the text of its aria-describedby elements (hints, errors) */
  hint: string;
  maxLength: number;
  inputMode: string;
}

export interface OutlineAction {
  id: string;
  kind: "button" | "link";
  text: string;
  /** links: the absolute URL */
  href: string | null;
  form: string | null;
  submit: boolean;
  disabled: boolean;
}

export interface Outline {
  url: string;
  origin: string;
  ready: boolean;
  /** HTTP status of the document (0 when unknown) */
  status: number;
  title: string;
  headings: string[];
  /** alerts, status lines, error and success messages */
  messages: string[];
  /** other short visible texts, those in forms first */
  texts: string[];
  controls: OutlineControl[];
  actions: OutlineAction[];
  /** a CAPTCHA widget or challenge frame is shown */
  captcha: boolean;
  /** hosts of the frames shown in the page */
  frames: string[];
}

export interface FillResult {
  ok: boolean;
  problem?: "origin" | "missing" | "type";
  /** the element the problem is with */
  at?: string;
  filled: string[];
}

export interface ClickResult {
  ok: boolean;
  problem?: "origin" | "missing" | "disabled" | "link";
  /** a link: where it goes, for the policy to decide (the caller navigates) */
  href?: string;
}

export interface TargetResult {
  ok: boolean;
  problem?: "origin" | "missing";
  /** the URL the element's form is sent to (its button's formaction, else the form's action); none outside a form */
  url?: string;
  /** a password or code OpenPassword filled is in that form */
  secret?: boolean;
}

export async function changePageScript(req: ChangeRequest): Promise<unknown> {
  const g = globalThis as unknown as Record<string, unknown>;
  const ids = (g.__opwChangeIds ??= new WeakMap<Element, string>()) as WeakMap<Element, string>;
  const byId = (g.__opwChangeById ??= new Map<string, WeakRef<Element>>()) as Map<string, WeakRef<Element>>;
  const idOf = (el: Element) => {
    let id = ids.get(el);
    if (!id) {
      g.__opwChangeNext = ((g.__opwChangeNext as number | undefined) ?? 0) + 1;
      id = `e${g.__opwChangeNext as number}`;
      ids.set(el, id);
      byId.set(id, new WeakRef(el));
    }
    return id;
  };
  const find = (id: string | undefined) => (id ? (byId.get(id)?.deref() ?? null) : null);
  const squash = (s: string | null | undefined, max = 200) => {
    const t = (s ?? "").replace(/\s+/g, " ").trim();
    return t.length > max ? t.slice(0, max - 1) + "…" : t;
  };
  const isVisible = (el: Element) => {
    if (!el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
  };
  const textOf = (el: Element, max = 200) => squash((el as HTMLElement).innerText ?? el.textContent, max);
  const byIds = (list: string | null) =>
    (list ?? "")
      .split(/\s+/)
      .filter(Boolean)
      .map((i) => document.getElementById(i))
      .filter((x): x is HTMLElement => !!x)
      .map((x) => textOf(x, 200))
      .join(" ");
  const labelOf = (el: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement) => {
    const parts: string[] = [];
    for (const l of Array.from(el.labels ?? [])) parts.push(textOf(l, 120));
    parts.push(byIds(el.getAttribute("aria-labelledby")));
    parts.push(el.getAttribute("aria-label") ?? "", el.getAttribute("title") ?? "");
    return squash(parts.filter(Boolean).join(" "), 160);
  };
  const formOf = (el: Element) => {
    const f = (el as HTMLInputElement).form ?? el.closest("form");
    return f ? idOf(f) : null;
  };
  const STASH = "__opwChangeFilled";
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  const setValue = (el: HTMLInputElement, value: string) => {
    el.focus({ preventScroll: true });
    el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, composed: true, key: "Unidentified" }));
    setter.call(el, value);
    el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
    el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Unidentified" }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.blur();
  };
  const usable = (el: Element) => isVisible(el) && !(el as HTMLInputElement).disabled && !(el as HTMLInputElement).readOnly;

  if (req.op === "clear") {
    let cleared = 0;
    for (const el of (g[STASH] as HTMLInputElement[] | undefined) ?? []) {
      if (el.isConnected && el.value) {
        setValue(el, "");
        cleared++;
      }
    }
    g[STASH] = [];
    return { cleared };
  }

  if (req.op === "outline") {
    const CAPTCHA_SRC = /recaptcha|hcaptcha|turnstile|challenges\.cloudflare|captcha|arkoselabs|funcaptcha/i;
    const frames = Array.from(document.querySelectorAll("iframe")).filter(isVisible);
    const frameHosts: string[] = [];
    let captcha = !!document.querySelector(".g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey], [data-hcaptcha-widget-id], input[name*=captcha i]");
    for (const f of frames) {
      try {
        const u = new URL(f.src, location.href);
        if (CAPTCHA_SRC.test(u.href)) captcha = true;
        if (/^https?:$/.test(u.protocol) && !frameHosts.includes(u.host)) frameHosts.push(u.host);
      } catch {
        /* no src */
      }
    }

    const headings: string[] = [];
    for (const h of Array.from(document.querySelectorAll("h1, h2, h3, [role=heading]"))) {
      if (headings.length >= 12) break;
      const t = isVisible(h) ? textOf(h, 120) : "";
      if (t && !headings.includes(t)) headings.push(t);
    }

    const MESSAGE =
      '[role=alert], [role=status], [aria-live]:not([aria-live=off]), .error, .errors, .alert, .flash, .notice, .message, .success, .invalid-feedback, .help-block, .field-error, .toast, [class*="error" i], [class*="alert" i], [class*="success" i], [class*="flash" i], [id*="error" i]';
    const messages: string[] = [];
    for (const m of Array.from(document.querySelectorAll(MESSAGE))) {
      if (messages.length >= 10) break;
      if (!isVisible(m) || m.matches("input, select, textarea, button, form, body, html")) continue;
      const t = textOf(m, 300);
      if (t && !messages.some((x) => x.includes(t) || t.includes(x))) messages.push(t);
    }

    const controls: OutlineControl[] = [];
    const SKIP_TYPES = new Set(["hidden", "submit", "button", "image", "reset", "file"]);
    for (const el of Array.from(document.querySelectorAll<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>("input, select, textarea"))) {
      if (controls.length >= 40) break;
      const tag = el.tagName.toLowerCase() as OutlineControl["tag"];
      const type = tag === "input" ? (el as HTMLInputElement).type : tag;
      if (SKIP_TYPES.has(type) || !isVisible(el)) continue;
      controls.push({
        id: idOf(el),
        tag,
        type,
        label: labelOf(el),
        name: squash(el.getAttribute("name"), 80),
        htmlId: squash(el.id, 80),
        autocomplete: squash(el.getAttribute("autocomplete"), 60),
        placeholder: squash(el.getAttribute("placeholder"), 80),
        form: formOf(el),
        required: el.required,
        filled: tag === "input" && (type === "checkbox" || type === "radio") ? (el as HTMLInputElement).checked : !!el.value,
        invalid: el.getAttribute("aria-invalid") === "true",
        hint: squash(byIds(el.getAttribute("aria-describedby")), 200),
        maxLength: tag === "input" ? (el as HTMLInputElement).maxLength : -1,
        inputMode: squash(el.getAttribute("inputmode"), 20),
      });
    }

    // buttons, then links; links about passwords, security and accounts first when there are many
    const actions: (OutlineAction & { order: number; score: number })[] = [];
    const all = Array.from(document.querySelectorAll<HTMLElement>('button, input[type=submit], input[type=button], [role=button], a[href], [role=link]'));
    const KEY = /password|passwort|contraseña|mot de passe|security|sécurité|sicherheit|account|konto|compte|setting|einstellung|paramètre|profile|profil|sign|log ?in|credential/i;
    all.forEach((el, order) => {
      if (!isVisible(el)) return;
      const isLink = el.tagName === "A" || el.getAttribute("role") === "link";
      const input = el as HTMLInputElement;
      const text = squash(el.tagName === "INPUT" ? input.value || el.getAttribute("aria-label") : textOf(el, 100) || el.getAttribute("aria-label") || el.getAttribute("title"), 100);
      if (!text && !isLink) return;
      const href = el.tagName === "A" ? (el as HTMLAnchorElement).href || null : null;
      const submit = el.tagName === "INPUT" ? input.type === "submit" : el.tagName === "BUTTON" ? (el as HTMLButtonElement).type === "submit" : false;
      actions.push({
        id: idOf(el),
        kind: isLink && !(el.tagName === "BUTTON") ? "link" : "button",
        text,
        href,
        form: formOf(el),
        submit,
        disabled: !!(el as HTMLButtonElement).disabled || el.getAttribute("aria-disabled") === "true",
        order,
        score: (isLink ? 0 : 2) + (KEY.test(text + " " + (href ?? "")) ? 1 : 0),
      });
    });
    const kept = actions
      .sort((a, b) => b.score - a.score || a.order - b.order)
      .slice(0, 80)
      .sort((a, b) => a.order - b.order)
      .map(({ order: _o, score: _s, ...a }) => (void _o, void _s, a));

    // short texts: those in forms with fields first, then the page's paragraphs
    const texts: string[] = [];
    const pushText = (el: Element) => {
      if (texts.length >= 20 || !isVisible(el) || el.closest("nav, header, footer, script, style, noscript, button, a, label")) return;
      if (el.querySelector("p, li, div, form, input, button")) return;
      const t = textOf(el, 160);
      if (t.length >= 3 && !texts.includes(t) && !headings.includes(t) && !messages.some((m) => m.includes(t))) texts.push(t);
    };
    const scopes = new Set<Element>();
    for (const c of controls) {
      const el = find(c.id);
      const scope = el?.closest("form") ?? el?.parentElement?.parentElement;
      if (scope) scopes.add(scope);
    }
    for (const s of scopes) for (const el of Array.from(s.querySelectorAll("p, li, small, span, div"))) pushText(el);
    for (const el of Array.from(document.querySelectorAll("main p, body p, main li"))) pushText(el);

    const nav = performance.getEntriesByType("navigation")[0] as (PerformanceEntry & { responseStatus?: number }) | undefined;
    return {
      url: location.href,
      origin: location.origin,
      ready: document.readyState !== "loading",
      status: nav?.responseStatus ?? 0,
      title: squash(document.title, 120),
      headings,
      messages,
      texts,
      controls,
      actions: kept,
      captcha,
      frames: frameHosts.slice(0, 5),
    } satisfies Outline;
  }

  if (location.origin !== req.origin) return { ok: false, problem: "origin", filled: [] };

  if (req.op === "fill") {
    const fills = req.fills ?? [];
    const els: HTMLInputElement[] = [];
    // every element is checked before anything is filled
    for (const f of fills) {
      const el = find(f.id);
      if (!(el instanceof HTMLInputElement) || !usable(el)) return { ok: false, problem: "missing", at: f.id, filled: [] } satisfies FillResult;
      const type = el.type;
      const fits = f.kind === "USERNAME" ? ["text", "email", "tel"].includes(type) : f.kind === "OTP" ? ["text", "tel", "number", "password"].includes(type) : type === "password";
      if (!fits) return { ok: false, problem: "type", at: f.id, filled: [] } satisfies FillResult;
      els.push(el);
    }
    const stash = ((g[STASH] as HTMLInputElement[] | undefined) ??= []);
    fills.forEach((f, i) => {
      setValue(els[i], f.value);
      if (f.kind !== "USERNAME") stash.push(els[i]);
    });
    return { ok: true, filled: fills.map((f) => f.id) } satisfies FillResult;
  }

  const el = find(req.id) as HTMLElement | null;
  if (!el || !isVisible(el)) return { ok: false, problem: "missing" } satisfies ClickResult;

  if (req.op === "href") return { ok: el instanceof HTMLAnchorElement && !!el.href, href: el instanceof HTMLAnchorElement ? el.href : undefined } satisfies ClickResult;

  if (req.op === "target") {
    const form = (el as HTMLInputElement).form ?? el.closest("form");
    if (!form) return { ok: true } satisfies TargetResult;
    // the prototype's getters: a field named "action" would shadow form.action
    const action = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")!.get!.call(form) as string;
    const own = (el instanceof HTMLButtonElement || el instanceof HTMLInputElement) && el.hasAttribute("formaction") ? el.formAction : "";
    const secret = ((g[STASH] as HTMLInputElement[] | undefined) ?? []).some((input) => input.isConnected && !!input.value && (input.form ?? input.closest("form")) === form);
    return { ok: true, url: own || action || location.href, secret } satisfies TargetResult;
  }

  if (req.op === "submit") {
    const form = (el as HTMLInputElement).form ?? el.closest("form");
    if (!form) return { ok: false, problem: "missing" } satisfies ClickResult;
    form.requestSubmit();
    return { ok: true } satisfies ClickResult;
  }

  // click: a link that goes somewhere is followed by the caller, after the policy has seen where
  if ((el as HTMLButtonElement).disabled || el.getAttribute("aria-disabled") === "true") return { ok: false, problem: "disabled" } satisfies ClickResult;
  if (el instanceof HTMLAnchorElement && el.href && !/^javascript:/i.test(el.href) && !(el.getAttribute("href") ?? "").startsWith("#")) {
    return { ok: false, problem: "link", href: el.href } satisfies ClickResult;
  }
  el.click();
  return { ok: true } satisfies ClickResult;
}

/** The script as the browser receives it. */
export const CHANGE_PAGE_SCRIPT = changePageScript.toString();
