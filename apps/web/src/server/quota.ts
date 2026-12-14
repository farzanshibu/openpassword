import "server-only";
import { one } from "./db";
import { HttpError } from "./http";
import { countQuotaRejection } from "./metrics";

const MB = 1024 * 1024;
const DEFAULT_QUOTA_MB = 1024;

/**
 * Attachment storage limit per account (an individual, family or team account and all its people), from
 * ATTACHMENT_QUOTA_MB: default 1024, 0 = unlimited. Sizes are of the encrypted files as stored.
 */
export function attachmentQuotaBytes(): number | null {
  const raw = process.env.ATTACHMENT_QUOTA_MB;
  const mb = raw === undefined || raw.trim() === "" ? DEFAULT_QUOTA_MB : Number(raw);
  if (!Number.isFinite(mb) || mb < 0) return DEFAULT_QUOTA_MB * MB;
  return mb === 0 ? null : Math.floor(mb * MB);
}

export interface StorageUsage {
  /** bytes used by the account's attachments */
  used: number;
  /** bytes allowed, or null when unlimited */
  limit: number | null;
}

export function storageUsage(accountId: string): StorageUsage {
  const used = one<{ n: number }>("SELECT COALESCE(SUM(size), 0) n FROM files WHERE account_id = ?", accountId)?.n ?? 0;
  return { used, limit: attachmentQuotaBytes() };
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < MB) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * MB) return `${(n / MB).toFixed(n < 10 * MB ? 1 : 0)} MB`;
  return `${(n / 1024 / MB).toFixed(1)} GB`;
}

/** Refuses an upload of `incoming` bytes that would take the account over its limit (413, code quota_exceeded). */
export function assertQuota(accountId: string, incoming: number): StorageUsage {
  const usage = storageUsage(accountId);
  if (usage.limit !== null && usage.used + incoming > usage.limit) {
    countQuotaRejection();
    const left = Math.max(0, usage.limit - usage.used);
    throw new HttpError(
      413,
      "quota_exceeded",
      `Not enough attachment storage: this file needs ${formatBytes(incoming)}, but your account has ${formatBytes(left)} left ` +
        `of ${formatBytes(usage.limit)}. Delete attachments you no longer need, or ask your administrator to raise the limit.`,
      { extra: { storage: usage } },
    );
  }
  return usage;
}
