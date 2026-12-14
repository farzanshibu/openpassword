import { EventEmitter } from "node:events";
import { DEFAULT_SETTINGS, applySettingsPatch, sanitizeSettings, type DesktopSettings } from "../shared/settings.ts";
import { readJson, writeJson } from "./store.ts";

const FILE = "desktop-settings.json";
let current: DesktopSettings = DEFAULT_SETTINGS;

/** Fires "change" (next, previous) whenever settings are saved. */
export const settingsEvents = new EventEmitter();

export function loadSettings(): DesktopSettings {
  current = sanitizeSettings(readJson(FILE));
  return current;
}

export const settings = () => current;

export function saveSettings(next: DesktopSettings) {
  const prev = current;
  current = sanitizeSettings(next);
  writeJson(FILE, current);
  settingsEvents.emit("change", current, prev);
}

/** `allowed`: the keys this caller may change (the vault page: PAGE_SETTINGS). */
export function patchSettings(patch: unknown, allowed?: readonly string[]): DesktopSettings {
  saveSettings(applySettingsPatch(current, patch, allowed));
  return current;
}
