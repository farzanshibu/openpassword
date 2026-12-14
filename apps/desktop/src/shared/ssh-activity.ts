/**
 * The SSH agent's activity log: who asked to sign with which key, for what, and the answer. Kept on this computer
 * only (<userData>/ssh-activity.json); it holds key titles and public fingerprints, never key material. Pure.
 */
export interface SshActivity {
  /** ms since the epoch */
  at: number;
  /** the process asking, e.g. "ssh" */
  client: string;
  /** the app it runs in, e.g. "Terminal" */
  app?: string;
  /** the key's title and public fingerprint */
  key: string;
  fingerprint: string;
  /** "sign in to an SSH server as “git”", "sign a Git commit or tag" */
  purpose: string;
  /** "failed": approved, but the key couldn't be read or used */
  result: "allowed" | "denied" | "failed";
  /** allowed because this app was approved earlier, without asking again */
  remembered?: boolean;
}

export const ACTIVITY_LIMIT = 500;

const text = (v: unknown, max = 300) => (typeof v === "string" ? v.slice(0, max) : "");

/** Reads the file back; entries that don't look right are dropped. Newest last. */
export function sanitizeActivity(raw: unknown): SshActivity[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .flatMap((r): SshActivity[] => {
      if (!r || typeof r !== "object") return [];
      const e = r as Record<string, unknown>;
      if (typeof e.at !== "number" || !Number.isFinite(e.at) || (e.result !== "allowed" && e.result !== "denied" && e.result !== "failed")) return [];
      return [{
        at: e.at,
        client: text(e.client),
        ...(typeof e.app === "string" ? { app: text(e.app) } : {}),
        key: text(e.key),
        fingerprint: text(e.fingerprint, 80),
        purpose: text(e.purpose),
        result: e.result,
        ...(e.remembered === true ? { remembered: true } : {}),
      }];
    })
    .slice(-ACTIVITY_LIMIT);
}

export const addActivity = (log: readonly SshActivity[], entry: SshActivity) => sanitizeActivity([...log, entry]);
