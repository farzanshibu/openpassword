"use client";
import { ApiClient } from "@openpassword/core";
import { t } from "@openpassword/core";

/** API calls give up after this long, so a server that stops answering counts as unreachable (offline mode). */
const API_TIMEOUT_MS = 20_000;

export const api = new ApiClient({
  fetch: (input, init) => {
    // attachments can be large and slow: no timeout for file transfers
    if (String(input).includes("/api/files") || init?.signal) return fetch(input, init);
    return fetch(input, { ...init, signal: AbortSignal.timeout(API_TIMEOUT_MS) });
  },
});

export function deviceName(): string {
  if (typeof navigator === "undefined") return "Web";
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Mac OS X/.test(ua) ? (/(iPhone|iPad)/.test(ua) ? "iOS" : "macOS") : /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /Linux/.test(ua) ? "Linux" : "Unknown OS";
  return t("{browser} on {os}", { browser, os });
}
