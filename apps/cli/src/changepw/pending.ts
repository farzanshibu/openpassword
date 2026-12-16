/**
 * How a password change is kept in the vault, so a new password is never lost:
 *
 *  1. Before the new password goes into the site's form, it is saved in the item, in a section "Password change": a
 *     concealed "pending new password" and a "change status" that says the change is unconfirmed. The item's
 *     password stays the old one. (Saved through the normal item update path, without a history entry: nothing the
 *     person would restore.)
 *  2. When the site confirms the change, the new password becomes the item's password, the old one goes into the
 *     item's history (withHistory, as for a change made by hand) and the section is removed.
 *  3. When the run fails or is interrupted after the form was submitted, the section stays, saying it is
 *     unconfirmed and why: the person checks which password the site has, then keeps one (--use-pending,
 *     --discard-pending). If nothing was submitted, the section is removed again: the site never saw it.
 *
 * A site that refuses a new password (too short…) gets another one; every password submitted so far stays in the
 * section ("earlier try") until the change is confirmed, in case the refusal was misread.
 */
import { fieldByPurpose, newId, withHistory, type Field, type GeneratorOptions, type Item, type Section } from "@openpassword/core";

export const PENDING_SECTION = "Password change";
export const PENDING_PASSWORD = "pending new password";
export const PENDING_STATUS = "change status";
export const PENDING_EARLIER = "earlier try";

export interface PendingState {
  /** the password that may now be the site's */
  password: string;
  /** other passwords submitted during the same change, oldest first */
  earlier: string[];
  status: string;
  recipe?: GeneratorOptions;
}

const isPendingSection = (s: Section) => s.title === PENDING_SECTION && s.fields.some((f) => f.label === PENDING_PASSWORD);

/** The unconfirmed change saved in an item, or null. */
export function pendingOf(item: Pick<Item, "sections">): PendingState | null {
  const s = item.sections.find(isPendingSection);
  if (!s) return null;
  const f = s.fields.find((x) => x.label === PENDING_PASSWORD)!;
  return {
    password: f.value,
    earlier: s.fields.filter((x) => x.label.startsWith(PENDING_EARLIER)).map((x) => x.value),
    status: s.fields.find((x) => x.label === PENDING_STATUS)?.value ?? "",
    ...(f.recipe ? { recipe: f.recipe } : {}),
  };
}

export function withoutPending<T extends Pick<Item, "sections">>(item: T): T {
  return { ...item, sections: item.sections.filter((s) => !isPendingSection(s)) };
}

/** The item with this unconfirmed change in it (replacing any other). Its password isn't touched. */
export function withPending(item: Item, p: PendingState, now = Date.now()): Item {
  const fields: Field[] = [
    { id: newId(), type: "concealed", label: PENDING_PASSWORD, value: p.password, ...(p.recipe ? { recipe: p.recipe } : {}) },
    ...p.earlier.map((value, i): Field => ({ id: newId(), type: "concealed", label: `${PENDING_EARLIER} ${i + 1}`, value })),
    { id: newId(), type: "text", label: PENDING_STATUS, value: p.status },
  ];
  const base = withoutPending(item);
  return { ...base, sections: [...base.sections, { id: newId(), title: PENDING_SECTION, fields }], updatedAt: now };
}

/** The item with `password` as its password, the old one in its history, and no pending change. */
export function withChangedPassword(item: Item, password: string, userId: string | undefined, recipe?: GeneratorOptions): Item {
  const prev = withoutPending(item);
  const next = structuredClone(prev);
  const f = fieldByPurpose(next, "PASSWORD");
  if (!f) throw new Error(`"${item.title}" has no password field.`);
  f.value = password;
  if (recipe) f.recipe = recipe;
  else delete f.recipe;
  return withHistory(prev, { ...next, updatedBy: userId }, userId);
}

/** The status line saved with a pending change. It always starts with "unconfirmed". */
export function statusText(o: { site: string; startedAt: number; reason?: string; item: string }): string {
  const when = new Date(o.startedAt).toISOString().replace(/\.\d+Z$/, "Z");
  const head = o.reason ? `unconfirmed: ${o.reason.replace(/\.$/, "")}.` : `unconfirmed: OpenPassword started changing the password on ${o.site} and hasn't seen the site confirm it.`;
  return `${head} Started ${when} on ${o.site}. Check which password ${o.site} accepts, then keep it: opw item change-password ${o.item} --use-pending (the new one works) or --discard-pending (the old one still works).`;
}

/** Saves and settles one change through the normal item update path (Ctx.updateItem). */
export interface ItemStore {
  update(mutate: (current: Item) => Item): Promise<Item>;
}

export type PendingPhase = "idle" | "saved" | "submitted" | "changed" | "dropped" | "unconfirmed";

export class PendingChange {
  private store: ItemStore;
  private o: { site: string; userId?: string; item: string; startedAt: number };
  private candidate: { password: string; recipe: GeneratorOptions } | null = null;
  /** every password the site may have received, in order */
  private sent: string[] = [];
  phase: PendingPhase = "idle";

  constructor(store: ItemStore, o: { site: string; userId?: string; item: string; startedAt?: number }) {
    this.store = store;
    this.o = { ...o, startedAt: o.startedAt ?? Date.now() };
  }

  /** Whether the site may have received a new password. */
  get submitted() {
    return this.sent.length > 0;
  }

  /** the passwords in play, to keep out of everything that leaves (logs, model requests) */
  get secrets(): string[] {
    return [...this.sent, ...(this.candidate ? [this.candidate.password] : [])];
  }

  private status(reason?: string) {
    return statusText({ site: this.o.site, startedAt: this.o.startedAt, reason, item: this.o.item });
  }

  /** Step 1: before `password` goes into the site's form. */
  async save(password: string, recipe: GeneratorOptions) {
    this.candidate = { password, recipe };
    const earlier = this.sent.filter((p) => p !== password);
    await this.store.update((cur) => withPending(cur, { password, earlier, status: this.status(), recipe }));
    this.phase = "saved";
  }

  /** The form with the candidate in it was submitted (or may have been). */
  markSubmitted() {
    if (!this.candidate) throw new Error("No new password was saved before submitting.");
    if (this.sent.at(-1) !== this.candidate.password) this.sent.push(this.candidate.password);
    this.phase = "submitted";
  }

  /** Step 2: the site confirmed the last submitted password. */
  async confirm(): Promise<Item> {
    if (!this.candidate || this.phase !== "submitted") throw new Error("Nothing was submitted to confirm.");
    const { password, recipe } = this.candidate;
    const saved = await this.store.update((cur) => withChangedPassword(cur, password, this.o.userId, recipe));
    this.phase = "changed";
    return saved;
  }

  /**
   * Step 3: it failed or was interrupted. Nothing submitted: the pending change goes (the item is as it was).
   * Otherwise it stays, unconfirmed, with the last submitted password as the pending one.
   */
  async fail(reason: string): Promise<"dropped" | "unconfirmed" | "idle"> {
    if (this.phase === "idle" || this.phase === "changed") return "idle";
    if (!this.sent.length) {
      await this.store.update((cur) => withoutPending(cur));
      this.phase = "dropped";
      return "dropped";
    }
    const password = this.sent.at(-1)!;
    const recipe = this.candidate?.password === password ? this.candidate.recipe : undefined;
    await this.store.update((cur) => withPending(cur, { password, earlier: this.sent.slice(0, -1), status: this.status(reason), ...(recipe ? { recipe } : {}) }));
    this.phase = "unconfirmed";
    return "unconfirmed";
  }
}
