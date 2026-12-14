import { tn } from "@openpassword/core";
import { formatNumber } from "./locale";

const n = (count: number) => ({ count: formatNumber(count) });

/** "3 items", "1 person"… in the chosen language. */
export const counts = {
  item: (c: number) => tn("{count} item", "{count} items", c, n(c)),
  person: (c: number) => tn("{count} person", "{count} people", c, n(c)),
  member: (c: number) => tn("{count} member", "{count} members", c, n(c)),
  group: (c: number) => tn("{count} group", "{count} groups", c, n(c)),
  vault: (c: number) => tn("{count} vault", "{count} vaults", c, n(c)),
  sharedVault: (c: number) => tn("{count} shared vault", "{count} shared vaults", c, n(c)),
  attachment: (c: number) => tn("{count} attachment", "{count} attachments", c, n(c)),
  file: (c: number) => tn("{count} file", "{count} files", c, n(c)),
  duplicate: (c: number) => tn("{count} duplicate", "{count} duplicates", c, n(c)),
  note: (c: number) => tn("{count} note", "{count} notes", c, n(c)),
  problem: (c: number) => tn("{count} problem", "{count} problems", c, n(c)),
  groupKey: (c: number) => tn("{count} group key", "{count} group keys", c, n(c)),
  device: (c: number) => tn("{count} device", "{count} devices", c, n(c)),
  passkey: (c: number) => tn("{count} passkey", "{count} passkeys", c, n(c)),
  shareLink: (c: number) => tn("{count} share link", "{count} share links", c, n(c)),
  contact: (c: number) => tn("{count} contact", "{count} contacts", c, n(c)),
  minute: (c: number) => tn("{count} minute", "{count} minutes", c, n(c)),
  hour: (c: number) => tn("{count} hour", "{count} hours", c, n(c)),
  day: (c: number) => tn("{count} day", "{count} days", c, n(c)),
};
