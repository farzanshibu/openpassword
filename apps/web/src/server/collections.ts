import "server-only";
import type { CollectionRecord } from "@openpassword/core";
import { all } from "./db";

interface CollectionRow {
  id: string;
  user_id: string;
  enc: string;
  version: number;
  created_at: number;
  updated_at: number;
}

export const toCollectionRecord = (r: CollectionRow): CollectionRecord => ({ id: r.id, enc: JSON.parse(r.enc), version: r.version, updatedAt: r.updated_at });

/** A person's collections (encrypted with their account key; the server only stores them). */
export const myCollections = (userId: string): CollectionRecord[] =>
  all<CollectionRow>("SELECT * FROM collections WHERE user_id = ? ORDER BY created_at", userId).map(toCollectionRecord);

export type { CollectionRow };
