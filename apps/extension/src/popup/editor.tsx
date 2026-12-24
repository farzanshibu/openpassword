import {
  CATEGORY_MAP,
  buildTagTree,
  categoryName,
  detectCardType,
  isEnvName,
  newId,
  newItem,
  newWebsite,
  normalizeUrl,
  parseDotenv,
  primaryUrl,
  securityAnswer,
  setEnvironmentVariables,
  signInWithField,
  templateText,
  type AutofillBehavior,
  type CategoryId,
  type Field,
  type FieldType,
  type Item,
  type Section,
  type TagNode,
  type Website,
} from "@openpassword/core";
import { msg, t } from "@openpassword/core/i18n/index";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { categoriesByUse, isDirty, isVariableField, variableProblems, vaultChoices, type ItemDraft } from "../shared/itemdraft.ts";
import { displayHost, websiteFor } from "../shared/match.ts";
import { ExtError, HIDDEN_VALUE, send, type PublicState, type VaultSummary } from "../shared/messages.ts";
import { saveVaultOf } from "../shared/vaultrules.ts";
import { CategoryGlyph } from "./category.tsx";
import { FieldInput, TemplateInput, type EditContext } from "./editfields.tsx";
import { Icon, Spinner, toast, type IconName } from "./ui.tsx";
import type { ActiveTab } from "./vault.tsx";

// ───────────── drafts ─────────────

/** A new item's draft: in the default vault, and for a login opened from a website, with that website filled in. */
export function newDraft(category: CategoryId, vaults: VaultSummary[], defaultVaultId: string, tab: ActiveTab | null): ItemDraft | null {
  const vault = saveVaultOf(vaults, defaultVaultId);
  if (!vault) return null;
  const item = newItem(category, vault.id);
  if (category === "LOGIN" && tab && /^https?:/i.test(tab.url)) {
    item.title = displayHost(tab.url);
    item.websites = [websiteFor(new URL(tab.url).origin)];
  }
  return { mode: "new", item, initial: structuredClone(item), vaultId: vault.id, accountId: vault.accountId };
}

export const editDraft = (item: Item, accountId?: string): ItemDraft => ({ mode: "edit", item: structuredClone(item), initial: structuredClone(item), vaultId: item.vaultId, accountId });

/** a vault's name, with its account's when several are signed in */
export const vaultLabel = (v: VaultSummary, vaults: VaultSummary[]) => (vaults.some((x) => x.accountId !== v.accountId) ? `${v.name} · ${v.accountName}` : v.name);

export const draftTitle = (d: ItemDraft) => d.item.title.trim() || categoryName(CATEGORY_MAP[d.item.category]);

// ───────────── choosing a category ─────────────

export function CategoryPicker({ items, templates, onPick, onTemplate, onBack, onSaveLogin }: { items: Item[]; templates: Item[]; onPick: (c: CategoryId) => void; onTemplate: (template: Item) => void; onBack: () => void; onSaveLogin?: () => void }) {
  const order = useMemo(() => categoriesByUse(items), [items]);
  return (
    <>
      <div className="header">
        <button className="iconbtn" title={t("Back")} aria-label={t("Back")} onClick={onBack}>
          <Icon name="back" />
        </button>
        <h1 className="ed-heading">{t("New item")}</h1>
      </div>
      <div className="scroll">
        {templates.length > 0 && (
          <>
            <div className="section-label">{t("Templates")}</div>
            <div className="cats" id="templates">
              {templates.map((tpl) => (
                <button key={tpl.id} data-template={tpl.id} onClick={() => onTemplate(tpl)}>
                  <CategoryGlyph category={tpl.category} size={26} />
                  <span>{tpl.title || t("Untitled")}</span>
                </button>
              ))}
            </div>
            <div className="section-label">{t("Categories")}</div>
          </>
        )}
        <div className="cats" id="categories">
          {order.map((c, i) => (
            <button key={c} data-category={c} autoFocus={i === 0} onClick={() => onPick(c)}>
              <CategoryGlyph category={c} size={26} />
              <span>{categoryName(CATEGORY_MAP[c])}</span>
            </button>
          ))}
        </div>
        {onSaveLogin && (
          <button className="linkbtn ed-pad" onClick={onSaveLogin}>
            {t("Save login for this page")}
          </button>
        )}
      </div>
    </>
  );
}

// ───────────── small parts ─────────────

type MenuItem = { label: string; note?: string; checked?: boolean; run: () => void } | "line";

/** a button with a list of choices under it */
export function MenuButton({ items, className, label, children, up }: { items: MenuItem[]; className: string; label?: string; children: ReactNode; up?: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    ref.current?.querySelector<HTMLElement>(".pop")?.scrollIntoView({ block: "nearest" });
    const away = (e: Event) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      setOpen(false);
    };
    addEventListener("mousedown", away);
    addEventListener("keydown", key);
    return () => {
      removeEventListener("mousedown", away);
      removeEventListener("keydown", key);
    };
  }, [open]);
  return (
    <div className="pop-wrap" ref={ref}>
      <button type="button" className={className} title={label} aria-label={label} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)}>
        {children}
      </button>
      {open && (
        <div className={up ? "pop up" : "pop"} role="menu">
          {items.map((it, i) =>
            it === "line" ? (
              <hr key={i} />
            ) : (
              <button key={i} type="button" role="menuitem" onClick={() => (setOpen(false), it.run())}>
                <span className="grow">
                  {it.label}
                  {it.note && <small>{it.note}</small>}
                </span>
                {it.checked && <Icon name="check" size={14} />}
              </button>
            ),
          )}
        </div>
      )}
    </div>
  );
}

const RemoveButton = ({ label, onClick }: { label: string; onClick: () => void }) => (
  <button type="button" className="iconbtn small remove" title={label} aria-label={label} onClick={onClick}>
    <Icon name="minus" />
  </button>
);

const NEW_FIELDS: [name: string, type: FieldType, label: string][] = [
  [msg("Text"), "text", "text"],
  [msg("Password"), "concealed", "password"],
  [msg("One-Time Password"), "otp", "one-time password"],
  [msg("URL"), "url", "website"],
  [msg("Email"), "email", "email"],
  [msg("Phone"), "phone", "phone"],
  [msg("Address"), "address", "address"],
  [msg("Date"), "date", "date"],
];

function makeField(type: FieldType, label: string, value = ""): Field {
  return { id: newId(), type, label, value, ...(type === "address" ? { address: { street: "", city: "", state: "", zip: "", country: "" } } : {}) };
}

const newFieldMenu = (add: (f: Field) => void): MenuItem[] => NEW_FIELDS.map(([name, type, label]) => ({ label: t(name), run: () => add(makeField(type, label)) }));

function Fields({ section, ctx, removable, onChange }: { section: Section; ctx: EditContext; removable: (f: Field) => boolean; onChange: (change: (s: Section) => Section) => void }) {
  const set = (f: Field) =>
    onChange((s) => {
      const fields = s.fields.map((x) => (x.id === f.id ? f : x));
      // a card's type follows from its number
      const type = f.type === "creditCardNumber" ? detectCardType(f.value) : null;
      return { ...s, fields: type ? fields.map((x) => (x.type === "creditCardType" && !x.value ? { ...x, value: type } : x)) : fields };
    });
  return section.fields.map((f) => (
    <div className="ed-field" key={f.id} data-field={f.label}>
      <div className="fbody">
        <TemplateInput className="ed-label" aria-label={t("Field label")} placeholder={t("label")} value={f.label} onChange={(label) => set({ ...f, label })} />
        <FieldInput field={f} ctx={ctx} onChange={set} />
      </div>
      {removable(f) && <RemoveButton label={t("Remove {field}", { field: f.label ? templateText(f.label) : t("field") })} onClick={() => onChange((s) => ({ ...s, fields: s.fields.filter((x) => x.id !== f.id) }))} />}
    </div>
  ));
}

const BEHAVIOUR: [AutofillBehavior, string, string][] = [
  ["default", msg("Fill anywhere on this website"), msg("Including subdomains")],
  ["exact", msg("Only fill on this exact host"), msg("Matches the full domain and port")],
  ["never", msg("Never fill on this website"), msg("The website is kept for reference")],
];

function Websites({ websites, onChange }: { websites: Website[]; onChange: (w: Website[]) => void }) {
  const patch = (id: string, p: Partial<Website>) => onChange(websites.map((w) => (w.id === id ? { ...w, ...p } : w)));
  return (
    <div className="card">
      {websites.map((w) => (
        <div className="ed-field" key={w.id} data-website>
          <div className="fbody">
            <TemplateInput className="ed-label" aria-label={t("Website label")} value={w.label} onChange={(label) => patch(w.id, { label })} />
            <input
              className="ed-in"
              type="url"
              spellCheck={false}
              autoComplete="off"
              placeholder="https://example.com"
              aria-label={t("Website")}
              value={w.url}
              onChange={(e) => patch(w.id, { url: e.target.value })}
              onBlur={() => w.url.trim() && normalizeUrl(w.url) !== w.url && patch(w.id, { url: normalizeUrl(w.url) })}
            />
            {w.autofill !== "default" && <div className="note">{t(BEHAVIOUR.find(([v]) => v === w.autofill)![1])}</div>}
          </div>
          <MenuButton className="iconbtn small" label={t("Autofill behavior")} items={BEHAVIOUR.map(([v, label, note]) => ({ label: t(label), note: t(note), checked: w.autofill === v, run: () => patch(w.id, { autofill: v }) }))}>
            <Icon name="sliders" />
          </MenuButton>
          <RemoveButton label={t("Remove website")} onClick={() => onChange(websites.filter((x) => x.id !== w.id))} />
        </div>
      ))}
      <button type="button" className="ed-add" onClick={() => onChange([...websites, newWebsite()])}>
        <Icon name="plus" size={13} /> {websites.length ? t("add another website") : t("add website")}
      </button>
    </div>
  );
}

export const allTags = (items: Pick<Item, "tags">[]): string[] => {
  const walk = (nodes: TagNode[]): string[] => nodes.flatMap((n) => [n.path, ...walk(n.children)]);
  return walk(buildTagTree(items));
};

function Tags({ tags, known, onChange }: { tags: string[]; known: string[]; onChange: (tags: string[]) => void }) {
  const [text, setText] = useState("");
  const add = (value: string) => {
    const v = value.trim().replace(/\/+/g, "/").replace(/^\/|\/$/g, "");
    if (v && !tags.includes(v)) onChange([...tags, v]);
    setText("");
  };
  const q = text.trim().toLowerCase();
  const suggested = q ? known.filter((k) => !tags.includes(k) && k.toLowerCase().includes(q)).slice(0, 5) : [];
  return (
    <div className="card ed-block">
      <div className="ed-label">{t("tags")}</div>
      <div className="ed-tags">
        {tags.map((tag) => (
          <span className="tag" key={tag}>
            {tag}
            <button type="button" aria-label={t("Remove tag {tag}", { tag })} onClick={() => onChange(tags.filter((x) => x !== tag))}>
              <Icon name="close" size={11} />
            </button>
          </span>
        ))}
        <input
          className="ed-in"
          aria-label={t("Add a tag")}
          placeholder={tags.length ? "" : t("Add tags (use / to nest)")}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onBlur={(e) => !(e.relatedTarget as HTMLElement | null)?.closest(".ed-suggest") && add(text)}
          onKeyDown={(e) => {
            if ((e.key === "Enter" || e.key === ",") && text.trim() && !e.nativeEvent.isComposing) {
              e.preventDefault();
              add(text);
            } else if (e.key === "Backspace" && !text && tags.length) onChange(tags.slice(0, -1));
          }}
        />
      </div>
      {suggested.length > 0 && (
        <div className="ed-suggest">
          {suggested.map((s) => (
            <button type="button" key={s} className="tag" onClick={() => add(s)}>
              {s}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

// ───────────── environments ─────────────

function Variables({ item, onChange }: { item: Item; onChange: (change: (i: Item) => Item) => void }) {
  const problems = variableProblems(item);
  const [shown, setShown] = useState<ReadonlySet<string>>(new Set());
  const text = { missing: t("Enter a name for this value."), invalid: t("Use letters, numbers, _ . or -, and don't start with a number."), duplicate: t("This name is used twice. Only the first one counts.") };
  const setFields = (fn: (fields: Field[], section: number) => Field[]) => onChange((i) => ({ ...i, sections: i.sections.map((s, n) => ({ ...s, fields: fn(s.fields, n) })) }));
  const set = (f: Field) => setFields((fields) => fields.map((x) => (x.id === f.id ? f : x)));
  /** a pasted .env file becomes variables */
  const paste = (text: string): boolean => {
    let vars: { name: string; value: string }[];
    try {
      vars = Object.entries(parseDotenv(text)).map(([name, value]) => ({ name, value }));
    } catch {
      return false;
    }
    if (!vars.length || !vars.every((v) => isEnvName(v.name))) return false;
    onChange((i) => setEnvironmentVariables({ ...i, sections: i.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => !isVariableField(f) || f.label || f.value) })) }, vars));
    return true;
  };
  return (
    <>
      <div className="card">
        {item.sections.flatMap((s) => s.fields.filter(isVariableField)).map((f) => {
          const secret = !["text", "url", "email", "phone", "menu", "date", "monthYear"].includes(f.type);
          const hiddenHere = f.value === HIDDEN_VALUE;
          const visible = !secret || shown.has(f.id);
          const lines = f.value.includes("\n");
          return (
            <div className="ed-field" key={f.id} data-variable>
              <div className="fbody">
                <input
                  className="ed-label mono"
                  aria-label={t("Variable name")}
                  aria-invalid={problems.has(f.id)}
                  placeholder={t("NAME")}
                  spellCheck={false}
                  autoComplete="off"
                  value={f.label}
                  onChange={(e) => set({ ...f, label: e.target.value })}
                  onPaste={(e) => {
                    const text = e.clipboardData.getData("text");
                    if (text.includes("=") && paste(text)) e.preventDefault();
                  }}
                />
                {lines && visible ? (
                  <textarea className="ed-in mono" rows={4} spellCheck={false} aria-label={t("Value of {name}", { name: f.label })} value={f.value} onChange={(e) => set({ ...f, value: e.target.value })} />
                ) : (
                  // a hidden value with several lines can't be typed into: an input would drop its line breaks
                  <input className="ed-in mono" type={visible ? "text" : "password"} autoComplete="new-password" spellCheck={false} placeholder={hiddenHere ? t("Hidden. Type to replace it.") : t("value")} aria-label={t("Value of {name}", { name: f.label })} readOnly={lines} value={hiddenHere ? "" : f.value} onChange={(e) => set({ ...f, value: e.target.value })} />
                )}
                {problems.has(f.id) && <div className="ed-error">{text[problems.get(f.id)!]}</div>}
              </div>
              {secret && !hiddenHere && (
                <button type="button" className="iconbtn small" title={visible ? t("Hide") : t("Reveal")} aria-label={visible ? t("Hide") : t("Reveal")} onClick={() => setShown((s) => new Set(visible ? [...s].filter((x) => x !== f.id) : [...s, f.id]))}>
                  <Icon name={visible ? "eyeOff" : "eye"} />
                </button>
              )}
              {!hiddenHere && (
                <button type="button" className={secret ? "iconbtn small link" : "iconbtn small"} aria-pressed={secret} title={secret ? t("Secret: click to show it like plain text") : t("Not secret: click to hide it like a password")} aria-label={secret ? t("Secret: click to show it like plain text") : t("Not secret: click to hide it like a password")} onClick={() => set({ ...f, type: secret ? "text" : "concealed" })}>
                  <Icon name="lock" />
                </button>
              )}
              <RemoveButton label={t("Remove {field}", { field: f.label || t("Variable") })} onClick={() => setFields((fields) => fields.filter((x) => x.id !== f.id))} />
            </div>
          );
        })}
        <button type="button" className="ed-add" onClick={() => setFields((fields, n) => (n ? fields : [...fields, makeField("concealed", "")]))}>
          <Icon name="plus" size={13} /> {t("Add variable")}
        </button>
      </div>
      <div className="note ed-pad">{t("Paste a .env file into a name to add all of its variables.")}</div>
    </>
  );
}

// ───────────── the editor ─────────────

export function ItemEditor({
  draft: start,
  items,
  vaults,
  tab,
  state,
  offline,
  ownWindow,
  onOwnWindow,
  onSaved,
  onClose,
}: {
  draft: ItemDraft;
  items: Item[];
  vaults: VaultSummary[];
  tab: ActiveTab | null;
  state: PublicState;
  /** the item's account can't reach its server */
  offline: boolean;
  ownWindow: boolean;
  /** goes on in a window of its own, from the draft stored in the background */
  onOwnWindow: (itemId: string) => void;
  onSaved: (itemId: string, title: string) => void;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState(start);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<{ text: string; conflict: boolean } | null>(null);
  const [discard, setDiscard] = useState(false);
  const { item, mode } = draft;
  const def = CATEGORY_MAP[item.category];
  const dirty = isDirty(draft);
  const change = (fn: (i: Item) => Item) => setDraft((d) => ({ ...d, item: fn(d.item) }));
  const update = (patch: Partial<Item>) => change((i) => ({ ...i, ...patch }));
  const setSection = (id: string, fn: (s: Section) => Section) => change((i) => ({ ...i, sections: i.sections.map((s) => (s.id === id ? fn(s) : s)) }));
  const addToMain = (f: Field) => change((i) => ({ ...i, sections: i.sections.map((s, n) => (n ? s : { ...s, fields: [...s.fields, f] })) }));

  // The popup closes as soon as something else gets the focus: what's typed is kept in the background (in memory).
  const latest = useRef({ draft, dirty, done: false });
  latest.current = { ...latest.current, draft, dirty };
  const keep = useCallback(async () => {
    const { draft, dirty, done } = latest.current;
    if (!done) await send("drafts", dirty ? { op: "set", draft } : { op: "clear", itemId: draft.item.id }).catch(() => {});
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => void keep(), 250);
    return () => clearTimeout(timer);
  }, [draft, keep]);
  useEffect(() => {
    const now = () => void keep();
    addEventListener("pagehide", now);
    return () => removeEventListener("pagehide", now);
  }, [keep]);

  const close = async () => {
    latest.current.done = true;
    await send("drafts", { op: "clear", itemId: item.id }).catch(() => {});
    onClose();
  };
  const cancel = () => (dirty ? setDiscard(true) : void close());

  const save = async (overwrite = false) => {
    if (saving) return;
    if (item.category === "ENVIRONMENT" && variableProblems(item).size) return setError({ text: t("Fix the variable names marked in red first."), conflict: false });
    if (mode === "edit" && !dirty) return void close();
    setSaving(true);
    setError(null);
    try {
      latest.current.done = true; // no draft of what's being saved (the background clears the stored one)
      const r = await send("saveItem", { draft, overwrite });
      onSaved(r.itemId, r.title);
    } catch (e) {
      latest.current.done = false;
      void keep();
      setError({ text: e instanceof Error ? e.message : t("Couldn't save"), conflict: e instanceof ExtError && e.code === "conflict" });
      setSaving(false);
    }
  };
  const saveRef = useRef(save);
  saveRef.current = save;
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== "s") return;
      e.preventDefault();
      void saveRef.current();
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, []);

  const openOwnWindow = async () => {
    // also when nothing has changed yet: the new window starts from this draft
    await send("drafts", { op: "set", draft: latest.current.draft }).catch(() => {});
    latest.current.done = true;
    onOwnWindow(item.id);
  };
  const ctx: EditContext = { item, accountId: draft.accountId, items, tab, hideGenerated: state.settings.hideGenerated, url: primaryUrl(item) ? normalizeUrl(primaryUrl(item)) : undefined, ownWindow, onOwnWindow: () => void openOwnWindow() };
  const main = item.sections[0];
  /** the category's own fields stay; a second one with the same label was added */
  const template = new Set(def.fields.map((f) => main.fields.find((x) => x.label === f.label)?.id));
  const choices = vaultChoices(vaults, draft);
  const known = useMemo(() => allTags(items), [items]);
  const addMore: MenuItem[] = [
    ...newFieldMenu(addToMain),
    { label: t("File"), run: () => addToMain(makeField("file", "file")) },
    { label: t("Sign-in Method"), note: t("Sign in with Google, Apple, GitHub…"), run: () => addToMain(signInWithField("google")) },
    "line",
    { label: t("Section"), run: () => change((i) => ({ ...i, sections: [...i.sections, { id: newId(), title: "", fields: [makeField("text", "text")] }] })) },
    {
      label: t("Security Questions"),
      note: t("Generate unique answers for extra security"),
      run: () => change((i) => ({ ...i, sections: [...i.sections, { id: newId(), title: t("Security Questions"), fields: [makeField("text", "question"), makeField("concealed", "answer", securityAnswer())] }] })),
    },
  ];
  const others = item.category === "ENVIRONMENT" ? item.sections.map((s) => ({ ...s, fields: s.fields.filter((f) => !isVariableField(f)) })).filter((s) => s.fields.length) : [];

  return (
    <>
      <div className="header">
        <button className="iconbtn" title={t("Back")} aria-label={t("Back")} onClick={cancel}>
          <Icon name="back" />
        </button>
        <h1 className="ed-heading">{mode === "new" ? t("New {category}", { category: categoryName(def) }) : t("Edit {category}", { category: categoryName(def) })}</h1>
        <button className={item.favorite ? "iconbtn on" : "iconbtn"} aria-pressed={item.favorite} title={t("Favorite")} aria-label={t("Favorite")} onClick={() => update({ favorite: !item.favorite })}>
          <Icon name="star" className={item.favorite ? "filled" : undefined} />
        </button>
        {!ownWindow && (
          <button className="iconbtn" id="own-window" title={t("Open in its own window, which stays open")} aria-label={t("Open in its own window, which stays open")} onClick={() => void openOwnWindow()}>
            <Icon name="window" />
          </button>
        )}
      </div>
      <form
        className="scroll editor"
        id="editor"
        autoComplete="off"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <div className="ed-title">
          <CategoryGlyph category={item.category} size={40} />
          <input className="input" aria-label={t("Title")} placeholder={t("Enter a title")} autoFocus={mode === "new"} value={item.title} onChange={(e) => update({ title: e.target.value })} />
        </div>
        {offline && (
          <div className="wt bad">
            <strong>{t("You're offline.")}</strong> {t("Changes can't be saved until OpenPassword reconnects.")}
          </div>
        )}
        {item.category === "ENVIRONMENT" ? (
          <Variables item={item} onChange={change} />
        ) : (
          main.fields.length > 0 && (
            <div className="card">
              <Fields section={main} ctx={ctx} onChange={(fn) => setSection(main.id, fn)} removable={(f) => !template.has(f.id) || !!f.file} />
            </div>
          )
        )}
        {others.map((s) => (
          <div className="card" key={s.id}>
            <Fields section={s} ctx={ctx} onChange={(fn) => setSection(s.id, fn)} removable={() => true} />
          </div>
        ))}
        {item.category !== "ENVIRONMENT" && (
          <>
            {(item.websites.length > 0 || def.website) && <Websites websites={item.websites} onChange={(websites) => update({ websites })} />}
            <MenuButton className="ed-more" items={[...addMore, ...(item.websites.length || def.website ? [] : [{ label: t("Website"), run: () => update({ websites: [newWebsite()] }) }])]}>
              <Icon name="plus" size={14} /> {t("add more")}
            </MenuButton>
            {item.sections.slice(1).map((s) => (
              <div key={s.id} data-section>
                <div className="ed-section">
                  <TemplateInput aria-label={t("Section title")} placeholder={t("Section title")} value={s.title} onChange={(title) => setSection(s.id, (x) => ({ ...x, title }))} />
                  <button type="button" className="linkbtn danger" onClick={() => change((i) => ({ ...i, sections: i.sections.filter((x) => x.id !== s.id) }))}>
                    {t("Remove section")}
                  </button>
                </div>
                <div className="card">
                  <Fields section={s} ctx={ctx} onChange={(fn) => setSection(s.id, fn)} removable={() => true} />
                  <MenuButton className="ed-add" items={newFieldMenu((f) => setSection(s.id, (x) => ({ ...x, fields: [...x.fields, f] })))}>
                    <Icon name="plus" size={13} /> {t("add field")}
                  </MenuButton>
                </div>
              </div>
            ))}
          </>
        )}
        <div className="card ed-block">
          <div className="ed-label">{t("notes")}</div>
          <textarea className="ed-in" rows={item.category === "SECURE_NOTE" ? 9 : 3} aria-label={t("Notes")} placeholder={item.category === "SECURE_NOTE" ? t("Write a note… (Markdown supported)") : t("Add notes")} value={item.notes} onChange={(e) => update({ notes: e.target.value })} />
        </div>
        <Tags tags={item.tags} known={known} onChange={(tags) => update({ tags })} />
        <Places item={item} />
        <button type="submit" hidden />
      </form>
      {error && (
        <div className="ed-alert" role="alert">
          <span className="grow">{error.conflict ? `${error.text} ${t("Saving anyway replaces that version; it stays in the item's history.")}` : error.text}</span>
          {error.conflict && (
            <button className="linkbtn" onClick={() => void save(true)}>
              {t("Save anyway")}
            </button>
          )}
        </div>
      )}
      {discard ? (
        <div className="footer-bar" role="alertdialog" aria-label={t("Discard changes?")}>
          <strong className="grow">{t("Discard changes?")}</strong>
          <button className="btn" autoFocus onClick={() => setDiscard(false)}>
            {t("Keep editing")}
          </button>
          <button className="btn danger" id="discard" onClick={() => void close()}>
            {t("Discard")}
          </button>
        </div>
      ) : (
        <div className="footer-bar">
          <label className="ed-vault" title={t("Save in vault")}>
            <Icon name="vault" size={14} />
            <select aria-label={t("Save in vault")} value={draft.vaultId} disabled={choices.length < 2} onChange={(e) => setDraft((d) => ({ ...d, vaultId: e.target.value }))}>
              {choices.map((v) => (
                <option key={v.id} value={v.id}>
                  {vaultLabel(v, vaults)}
                </option>
              ))}
            </select>
          </label>
          <button className="btn" onClick={cancel}>
            {t("Cancel")}
          </button>
          <button className="btn primary" id="save-item" disabled={saving} onClick={() => void save()}>
            {saving && <Spinner size={13} />} {t("Save")}
          </button>
        </div>
      )}
      {mode === "edit" && draft.vaultId !== draft.initial.vaultId && <div className="note ed-moving">{t("Moving it to another vault leaves its history behind.")}</div>}
    </>
  );
}

/** where the item belongs (set in the other apps; only shown here) */
export function Places({ item }: { item: Item }) {
  if (!item.locations?.length) return null;
  return (
    <div className="card ed-block" data-places>
      <div className="ed-label">{t("location")}</div>
      {item.locations.map((l) => (
        <div key={l.id} className="ed-place">
          <Icon name="pin" size={13} /> {l.name || `${l.lat.toFixed(4)}, ${l.lng.toFixed(4)}`}
        </div>
      ))}
    </div>
  );
}

/** "Unsaved changes to …": the popup closed while something was being edited */
export function DraftBar({ draft, onContinue, onDiscard }: { draft: ItemDraft; onContinue: () => void; onDiscard: () => void }) {
  return (
    <div className="offline-bar draft-bar" role="status">
      <Icon name={"edit" satisfies IconName} size={14} />
      <div className="txt">
        {draft.mode === "new" ? t("You didn't finish a new item: {title}", { title: draftTitle(draft) }) : t("You have unsaved changes to “{title}”", { title: draftTitle(draft) })}
      </div>
      <button className="linkbtn" id="draft-continue" onClick={onContinue}>
        {t("Continue")}
      </button>
      <button className="linkbtn" id="draft-discard" onClick={onDiscard}>
        {t("Discard")}
      </button>
    </div>
  );
}
