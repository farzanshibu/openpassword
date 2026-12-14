/**
 * Test helper (not bundled): a tiny HTML reader that turns realistic form markup into `FieldDesc`s the
 * way the content script does in a browser — label[for], wrapping <label>, aria-labelledby, the text
 * right before a field, <select> options — so the classifier can be tested on real-looking forms
 * without a DOM. Only what forms need; not a general HTML parser.
 */
import type { FieldDesc } from "./formfields.ts";

interface Tok {
  close: boolean;
  tag: string;
  attrs: Record<string, string>;
  text?: string;
}

function tokens(html: string): Tok[] {
  const out: Tok[] = [];
  const re = /<!--[\s\S]*?-->|<(\/?)([a-zA-Z][a-zA-Z0-9-]*)([^>]*)>|([^<]+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html))) {
    if (m[4] !== undefined) {
      out.push({ close: false, tag: "#text", attrs: {}, text: m[4].replace(/&amp;/g, "&").replace(/&nbsp;/g, " ") });
      continue;
    }
    if (!m[2]) continue;
    const attrs: Record<string, string> = {};
    const ar = /([a-zA-Z_:][-a-zA-Z0-9_:.$[\]]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
    let a: RegExpExecArray | null;
    while ((a = ar.exec(m[3]))) attrs[a[1].toLowerCase()] = a[2] ?? a[3] ?? a[4] ?? "";
    out.push({ close: m[1] === "/", tag: m[2].toLowerCase(), attrs });
  }
  return out;
}

export interface ParsedDoc {
  /** fields of each <form>, then the fields outside any form (if any) */
  forms: FieldDesc[][];
  /** every field in document order */
  all: FieldDesc[];
}

const clean = (s: string) => s.replace(/\s+/g, " ").trim();

export function parseForms(html: string): ParsedDoc {
  const toks = tokens(html);
  // first pass: text of elements with an id (for label[for] and aria-labelledby)
  const idText = new Map<string, string>();
  const labelFor = new Map<string, string>();
  {
    const stack: { id?: string; tag: string; text: string; isLabel: boolean; forId?: string }[] = [];
    for (const t of toks) {
      if (t.tag === "#text") {
        for (const s of stack) s.text += t.text;
        continue;
      }
      if (["input", "br", "img", "meta", "link", "hr"].includes(t.tag)) continue;
      if (!t.close) stack.push({ id: t.attrs.id, tag: t.tag, text: "", isLabel: t.tag === "label", forId: t.attrs.for });
      else {
        const i = stack.map((s) => s.tag).lastIndexOf(t.tag);
        if (i < 0) continue;
        const [s] = stack.splice(i, 1);
        stack.length = i;
        if (s.id) idText.set(s.id, clean(s.text));
        if (s.isLabel && s.forId) labelFor.set(s.forId, (labelFor.get(s.forId) ?? "") + " " + clean(s.text));
        // a closed child's text already went to its ancestors
      }
    }
  }

  const forms: FieldDesc[][] = [];
  const loose: FieldDesc[] = [];
  let form: FieldDesc[] | null = null;
  let wrapLabel: { text: string; fields: FieldDesc[] } | null = null;
  let lastText = "";
  let select: { f: FieldDesc; opt: { value: string; text: string; selected: boolean } | null } | null = null;
  let textarea: FieldDesc | null = null;

  const push = (f: FieldDesc) => (form ?? loose).push(f);
  const describe = (tag: FieldDesc["tag"], a: Record<string, string>): FieldDesc => {
    const id = a.id ?? "";
    let label = clean(labelFor.get(id) ?? "");
    if (a["aria-labelledby"]) label = clean(`${label} ${a["aria-labelledby"].split(/\s+/).map((x) => idText.get(x) ?? "").join(" ")}`);
    if (!label && !wrapLabel && lastText.length <= 60) label = lastText;
    return {
      tag,
      type: tag === "input" ? (a.type ?? "text").toLowerCase() : tag === "select" ? "select-one" : "textarea",
      name: a.name ?? "",
      id,
      autocomplete: a.autocomplete ?? "",
      placeholder: a.placeholder ?? "",
      ariaLabel: a["aria-label"] ?? "",
      title: a.title ?? "",
      label,
      maxLength: a.maxlength ? Number(a.maxlength) : -1,
      options: [],
      value: a.value ?? "",
    };
  };

  for (const t of toks) {
    if (t.tag === "#text") {
      const s = clean(t.text ?? "");
      if (select?.opt) select.opt.text += t.text;
      else if (textarea) textarea.value += t.text;
      else if (s) {
        lastText = s;
        if (wrapLabel) wrapLabel.text += ` ${s}`;
      }
      continue;
    }
    if (t.tag === "form") {
      if (!t.close) forms.push((form = []));
      else form = null;
      continue;
    }
    if (t.tag === "label") {
      if (!t.close) wrapLabel = { text: "", fields: [] };
      else if (wrapLabel) {
        for (const f of wrapLabel.fields) f.label = clean(`${f.label} ${wrapLabel.text}`);
        wrapLabel = null;
      }
      continue;
    }
    if (t.tag === "input" && !t.close) {
      const f = describe("input", t.attrs);
      if (["hidden", "submit", "button"].includes(f.type)) continue;
      push(f);
      wrapLabel?.fields.push(f);
      lastText = "";
      continue;
    }
    if (t.tag === "textarea") {
      if (!t.close) {
        textarea = describe("textarea", t.attrs);
        push(textarea);
        wrapLabel?.fields.push(textarea);
      } else textarea = null;
      lastText = "";
      continue;
    }
    if (t.tag === "select") {
      if (!t.close) {
        const f = describe("select", t.attrs);
        push(f);
        wrapLabel?.fields.push(f);
        select = { f, opt: null };
      } else if (select) {
        const opts = select.f.options;
        const sel = (select.f as FieldDesc & { _sel?: number })._sel;
        const i = sel ?? 0;
        select.f.value = opts[i]?.value ?? "";
        select.f.selectedText = opts[i]?.text ?? "";
        select = null;
      }
      lastText = "";
      continue;
    }
    if (t.tag === "option" && select) {
      if (!t.close) {
        const opt = { value: t.attrs.value ?? "\u0000", text: "", selected: "selected" in t.attrs };
        select.opt = opt;
        const f = select.f as FieldDesc & { _sel?: number };
        if (opt.selected) f._sel = select.f.options.length;
        select.f.options.push(opt);
      } else if (select.opt) {
        select.opt.text = clean(select.opt.text);
        if (select.opt.value === "\u0000") select.opt.value = select.opt.text;
        const o = select.f.options[select.f.options.length - 1];
        select.f.options[select.f.options.length - 1] = { value: o.value === "\u0000" ? select.opt.text : o.value, text: select.opt.text };
        select.opt = null;
      }
      continue;
    }
  }
  for (const f of [...forms.flat(), ...loose]) delete (f as FieldDesc & { _sel?: number })._sel;
  return { forms: loose.length ? [...forms, loose] : forms, all: [...forms.flat(), ...loose] };
}
