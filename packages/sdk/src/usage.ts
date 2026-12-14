/**
 * Item usage reports from the SDK and the CLI, so that reads by scripts and service accounts show up in usage reports
 * and the Events API like reads in the apps (POST /api/items/usage). Only the item's and vault's ids, the action and
 * the kind of field: never titles, names or values.
 *
 * Reporting is best effort and must never get in the way: events are batched and sent in the background, a send that
 * fails or takes too long is dropped, and nothing is queued for later. The server ignores reports when the account
 * turned "Report item usage" off.
 */
import type { Field, Item, ItemUsageAction, ItemUsageField, ItemUsageReport } from "@openpassword/core";
import { newApi, type FetchOptions } from "./net.ts";

/** how long a report may take, and how long flush() waits for the ones under way */
export const USAGE_TIMEOUT_MS = 800;
/** collect events for this long before sending them */
const BATCH_MS = 250;
/** at most one request this often while a process keeps reading (the server allows 120 a minute) */
const SPACING_MS = 1000;
const PAUSE_AFTER_FAILURE_MS = 60_000;
const MAX_BATCH = 200;
const MAX_PENDING = 2000;

export type UsageSend = (events: ItemUsageReport[]) => Promise<unknown>;

/** Sends reports with the session token of the moment, giving up after USAGE_TIMEOUT_MS. */
export function usageSender(server: string, token: () => string | null, o: FetchOptions = {}): UsageSend {
  return (events) => newApi(server, token(), { ...o, headersTimeoutMs: USAGE_TIMEOUT_MS, totalTimeoutMs: USAGE_TIMEOUT_MS }).reportItemUsage(events);
}

/** The kind of field that was read (never its value), as the apps report it. */
export function usageFieldOf(f: Pick<Field, "type" | "label" | "purpose">): ItemUsageField {
  if (f.purpose === "USERNAME") return "username";
  if (f.purpose === "PASSWORD" || /password/i.test(f.label ?? "")) return "password";
  if (f.type === "otp") return "otp";
  if (f.type === "creditCardNumber") return "card";
  return "other";
}

/**
 * The kind of field an opw:// reference read, for ResolveDeps.used; null when only metadata was read (a title, a
 * website, a field's type or label, a public key).
 */
export function referenceUsage(field: Field | null, attribute: string, name: string): ItemUsageField | null {
  if (!field) return attribute === "value" && /^notes(plain)?$/i.test(name) ? "other" : null;
  if (attribute === "otp" || attribute === "totp") return "otp";
  return attribute === "value" ? usageFieldOf(field) : null;
}

export class UsageReporter {
  private send: UsageSend;
  private pending = new Map<string, ItemUsageReport>();
  private sending = new Set<Promise<void>>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private lastSent = 0;
  private pausedUntil = 0;

  constructor(send: UsageSend) {
    this.send = send;
  }

  record(item: Pick<Item, "id" | "vaultId">, action: ItemUsageAction, field?: ItemUsageField) {
    if (Date.now() < this.pausedUntil || this.pending.size >= MAX_PENDING) return;
    // the same read several times within one batch is one event
    this.pending.set(`${item.id} ${action} ${field ?? ""}`, { itemId: item.id, vaultId: item.vaultId, action, ...(field ? { field } : {}), at: Date.now() });
    // a short timer that keeps the process alive, so a script that exits right away still reports
    this.timer ??= setTimeout(() => this.drain(), Math.max(BATCH_MS, this.lastSent + SPACING_MS - Date.now()));
  }

  private drain() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (!this.pending.size) return;
    const events = [...this.pending.values()];
    this.pending.clear();
    this.lastSent = Date.now();
    const p = (async () => {
      try {
        for (let i = 0; i < events.length; i += MAX_BATCH) await this.send(events.slice(i, i + MAX_BATCH));
      } catch {
        this.pausedUntil = Date.now() + PAUSE_AFTER_FAILURE_MS;
      }
    })();
    this.sending.add(p);
    void p.finally(() => this.sending.delete(p));
  }

  /** Sends what's waiting, and waits a little for it. Never throws. */
  async flush(maxWaitMs = USAGE_TIMEOUT_MS): Promise<void> {
    this.drain();
    if (!this.sending.size) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([Promise.all(this.sending), new Promise<void>((r) => (timer = setTimeout(r, maxWaitMs)))]);
    clearTimeout(timer);
  }
}
