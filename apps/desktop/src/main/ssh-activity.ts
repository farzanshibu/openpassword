/** The SSH agent's activity log on disk (see shared/ssh-activity.ts). */
import { EventEmitter } from "node:events";
import { addActivity, sanitizeActivity, type SshActivity } from "../shared/ssh-activity.ts";
import { readJson, writeJson } from "./store.ts";

const FILE = "ssh-activity.json";
export const activityEvents = new EventEmitter();

export const sshActivity = (): SshActivity[] => sanitizeActivity(readJson(FILE));

export function recordSshActivity(entry: SshActivity) {
  try {
    writeJson(FILE, addActivity(sshActivity(), entry));
    activityEvents.emit("change");
  } catch (e) {
    // a full disk mustn't stop signing
    console.warn("OpenPassword SSH agent: couldn't write the activity log", e);
  }
}

export function clearSshActivity() {
  if (!sshActivity().length) return;
  writeJson(FILE, []);
  activityEvents.emit("change");
}
