/**
 * Events API (for SIEM tools) and item-usage reporting, plus the attachment bookkeeping clients do for the server.
 *
 * Events API: an owner or administrator creates a token scoped to some of the streams below, with an expiry; tools
 * call GET /api/events/<stream> with `Authorization: Bearer <token>` and page through events with cursors. See
 * docs/events-api.md.
 *
 * Item usage: apps report when someone opens, reveals, copies, fills, shares, exports or prints an item — the
 * item's and vault's ids, the action and the kind of field, never titles or values (those are encrypted). It's
 * reported by the apps, so a modified app can leave things out; reports say so.
 */
import { msg } from "./i18n/index.ts";
import type { Item } from "./types.ts";

export type EventStream = "signinattempts" | "itemusages" | "auditevents";
export const EVENT_STREAMS: readonly EventStream[] = ["signinattempts", "itemusages", "auditevents"];
export const EVENT_STREAM_LABEL: Record<EventStream, string> = {
  signinattempts: msg("Sign-in attempts"),
  itemusages: msg("Item usage"),
  auditevents: msg("Audit events"),
};

/** What a token may do besides reading events: the Users API (docs/users-api.md). The same tokens carry both. */
export type UsersApiScope = "users:read" | "users:write";
export const USERS_API_SCOPES: readonly UsersApiScope[] = ["users:read", "users:write"];
export type ApiTokenScope = EventStream | UsersApiScope;
export const API_SCOPE_LABEL: Record<ApiTokenScope, string> = {
  ...EVENT_STREAM_LABEL,
  "users:read": msg("Read users"),
  "users:write": msg("Suspend and reactivate users"),
};

export type ItemUsageAction = "open" | "reveal" | "copy" | "fill" | "share" | "export" | "print";
export const ITEM_USAGE_ACTIONS: readonly ItemUsageAction[] = ["open", "reveal", "copy", "fill", "share", "export", "print"];
/** which kind of field was revealed, copied or filled (never its value) */
export type ItemUsageField = "username" | "password" | "otp" | "card" | "other";

export interface ItemUsageReport {
  itemId: string;
  vaultId: string;
  action: ItemUsageAction;
  field?: ItemUsageField;
  /** when it happened (ms); defaults to when the server receives it */
  at?: number;
}

export interface EventTokenInfo {
  id: string;
  name: string;
  scopes: ApiTokenScope[];
  createdAt: number;
  createdBy: string | null;
  /** null: doesn't expire */
  expiresAt: number | null;
  revokedAt: number | null;
  lastUsedAt: number | null;
}

/** One page of a stream. Pass `cursor` back to get the events after these (also once has_more is false, to poll). */
export interface EventPage<T> {
  items: T[];
  cursor: string;
  has_more: boolean;
}

export interface EventActor {
  uuid: string | null;
  name: string | null;
  email: string | null;
}

export interface SignInAttemptEvent {
  uuid: string;
  /** ISO 8601 */
  timestamp: string;
  /** success, credentials_failed, mfa_failed, sso, recovery_cancelled, … */
  category: string;
  type: string;
  target_user: EventActor;
  client: { ip_address: string | null; device: string | null };
  details: Record<string, unknown>;
}

export interface ItemUsageEvent {
  uuid: string;
  timestamp: string;
  action: ItemUsageAction;
  field: ItemUsageField | null;
  vault_uuid: string;
  item_uuid: string;
  user: EventActor;
  client: { app_name: string | null; ip_address: string | null };
}

export interface AuditEvent {
  uuid: string;
  timestamp: string;
  action: string;
  actor: EventActor;
  object_type: string | null;
  object_uuid: string | null;
  aux_info: Record<string, unknown>;
  session: { ip_address: string | null };
}

export interface EventsIntrospection {
  account: { uuid: string; name: string };
  token: EventTokenInfo;
  streams: EventStream[];
  /** days events are kept */
  retentionDays: number;
}

// ───────────────────────────── attachments ─────────────────────────────

/** Ids of the attachments an item uses, in its current version and its history (history keeps old attachments). */
export function itemFileIds(item: Pick<Item, "sections" | "history">): string[] {
  const ids = new Set<string>();
  const add = (sections: Item["sections"]) => {
    for (const s of sections ?? []) for (const f of s.fields ?? []) if (f.file?.fileId) ids.add(f.file.fileId);
  };
  add(item.sections);
  for (const h of item.history ?? []) add(h.snapshot?.sections);
  return [...ids];
}

/** Attachment storage of an account, with the part in each vault I can open. */
export interface StorageDetails {
  used: number;
  limit: number | null;
  /** attachments in the account */
  count: number;
  byVault: { vaultId: string; used: number; count: number }[];
}
