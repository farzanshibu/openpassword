"use client";
import { MinusCircle, Plus } from "lucide-react";
import { shortcutProblem, shortcutsClash, snippetFields, snippetsOf, templateText, withSnippets, t, type Item, type Snippet } from "@openpassword/core";
import { SelectMenu, cx } from "@/components/ui";
import { desktopBridge } from "@/lib/desktop";
import { useVault } from "@/lib/vault";
import { isSharedVault, visibleItem } from "@/lib/visible-items";

/** What's wrong with an item's snippets, by position; nothing for one that can be saved. */
function problems(item: Item, vaultId: string): (string | null)[] {
  const mine = snippetsOf(item);
  const { items } = useVault.getState();
  // A shared snippet of someone else's gives way to mine; every other one would be in the way.
  const taken = Object.values(items)
    .filter((i) => i.id !== item.id && visibleItem(i) && !i.archivedAt && (i.vaultId === vaultId || !isSharedVault(i.vaultId)))
    .flatMap((i) => snippetsOf(i).map((s) => ({ shortcut: s.shortcut, title: i.title })));
  return mine.map((s, n) => {
    const bad = shortcutProblem(s.shortcut);
    if (bad) return t(bad);
    if (mine.some((o, m) => m !== n && o.shortcut && shortcutsClash(o.shortcut, s.shortcut))) return t("This item has another shortcut that starts or ends the same way.");
    const other = taken.find((o) => o.shortcut && shortcutsClash(o.shortcut, s.shortcut));
    return other ? t("“{title}” uses {shortcut}. One shortcut can't be part of another.", { title: other.title, shortcut: other.shortcut }) : null;
  });
}

/** For the item editor: the item without unfinished rows, and why it can't be saved yet (null: it can). */
export function checkSnippets(item: Item, vaultId: string): { item: Item; problem: string | null } {
  const rows = snippetsOf(item);
  if (!rows.length) return { item, problem: null };
  const fields = new Set(snippetFields(item).map((f) => f.id));
  const next = withSnippets(item, rows.map((s) => ({ ...s, shortcut: s.shortcut.trim() })).filter((s) => s.shortcut && (s.fieldId === null || fields.has(s.fieldId))));
  return { item: next, problem: problems(next, vaultId).find((p) => p) ?? null };
}

/** Snippets are typed by the macOS app; elsewhere only an item that has some shows them. */
const canAdd = () => !!desktopBridge()?.textSnippets;

/** "When I type ;sig, insert the notes" in the item editor. */
export function SnippetEditor({ item, vaultId, onChange }: { item: Item; vaultId: string; onChange: (item: Item) => void }) {
  const rows = snippetsOf(item);
  if (!rows.length && (item.template || !canAdd())) return null;
  const sources = [{ value: "", label: t("notes") }, ...snippetFields(item).map((f) => ({ value: f.id, label: templateText(f.label) || t("Untitled") }))];
  const free = sources.filter((o) => !rows.some((s) => (s.fieldId ?? "") === o.value));
  const set = (next: Snippet[]) => onChange(withSnippets(item, next));
  // the likely text: the notes when there are some, else the first field with a value
  const add = () => {
    const filled = new Set(snippetFields(item).filter((f) => f.value).map((f) => f.id));
    const o = (item.notes.trim() || !filled.size ? free.find((x) => x.value === "") : undefined) ?? free.find((x) => filled.has(x.value)) ?? free[0];
    if (o) set([...rows, { shortcut: "", fieldId: o.value || null }]);
  };
  if (!rows.length)
    return (
      <button type="button" onClick={add} className="mt-3 flex items-center gap-1.5 px-1 text-[13px] font-medium text-link hover:underline">
        <Plus size={14} /> {" "}{t("add text snippet")}
      </button>
    );
  const wrong = problems(item, vaultId);
  return (
    <div className="mt-3 rounded-xl bg-card px-4 py-2.5 ring-1 ring-line transition-shadow focus-within:ring-accent/60" data-testid="snippets">
      <div className="text-[12px] font-medium text-label">{t("text snippet")}</div>
      {rows.map((s, n) => (
        <div key={n} className="mt-1.5">
          <div className="flex flex-wrap items-center gap-2 text-[13.5px]">
            <span className="text-fg2">{t("When I type")}</span>
            <input
              autoFocus={!s.shortcut}
              aria-label={t("Shortcut")}
              aria-invalid={!!s.shortcut && !!wrong[n]}
              placeholder=";sig"
              maxLength={40}
              spellCheck={false}
              autoCapitalize="none"
              autoComplete="off"
              className={cx("h-8 w-32 rounded-md bg-input px-2 font-mono text-[13px] outline-none ring-1 ring-line-strong/70 focus:ring-2 focus:ring-accent", s.shortcut && wrong[n] && "ring-danger")}
              value={s.shortcut}
              onChange={(e) => set(rows.map((x, m) => (m === n ? { ...x, shortcut: e.target.value } : x)))}
            />
            <span className="text-fg2">{t("insert")}</span>
            <SelectMenu
              size="sm"
              label={t("Text to insert")}
              value={s.fieldId ?? ""}
              options={sources.filter((o) => o.value === (s.fieldId ?? "") || free.includes(o))}
              onChange={(v) => set(rows.map((x, m) => (m === n ? { ...x, fieldId: v || null } : x)))}
            />
            <button type="button" aria-label={t("Remove text snippet")} onClick={() => set(rows.filter((_, m) => m !== n))} className="ml-auto rounded-full text-danger/80 hover:text-danger">
              <MinusCircle size={18} />
            </button>
          </div>
          {s.shortcut && wrong[n] && <div className="mt-1 text-[12px] text-danger">{wrong[n]}</div>}
        </div>
      ))}
      {free.length > 0 && (
        <button type="button" onClick={add} className="mt-2 flex items-center gap-1.5 text-[13px] font-medium text-link hover:underline">
          <Plus size={14} /> {" "}{t("add another shortcut")}
        </button>
      )}
      <p className="mt-2 text-[12.5px] text-fg2">
        {t("The OpenPassword app for Mac replaces the shortcut in the app you're typing in. {date}, {time} and {clipboard} in the text become today's date, the time and what you copied last.", { date: "{date}", time: "{time}", clipboard: "{clipboard}" })}{" "}
        {canAdd() && (
          <button type="button" className="text-link hover:underline" onClick={() => desktopBridge()?.openDesktopSettings?.()}>
            {t("Turn it on in Desktop Settings")}
          </button>
        )}
      </p>
    </div>
  );
}
