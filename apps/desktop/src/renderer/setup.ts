import { rich } from "./i18n.ts";
import { t } from "@openpassword/core/i18n/index";
import type { ClipboardSetup, SetupInfo, SetupResult } from "../shared/protocol.ts";

interface SetupApi {
  info(): Promise<SetupInfo>;
  useServer(url: string): Promise<SetupResult>;
  useCode(code: string | null): Promise<SetupResult>;
  readClipboard(): Promise<ClipboardSetup>;
  cancel(): Promise<void>;
}
declare global {
  interface Window {
    setup: SetupApi;
  }
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const api = window.setup;
const error = $<HTMLParagraphElement>("error");

function showError(msg: string | null) {
  error.textContent = msg ?? "";
  error.hidden = !msg;
}

async function busy<T>(btn: HTMLButtonElement, fn: () => Promise<T>): Promise<T> {
  const label = btn.textContent;
  btn.disabled = true;
  btn.replaceChildren(Object.assign(document.createElement("span"), { className: "spinner" }));
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

function showFound(server: string, email: string) {
  $("found-server").textContent = server;
  $("found-email").textContent = email;
  $("found").hidden = false;
  $<HTMLButtonElement>("found-go").focus();
}

$<HTMLFormElement>("server-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError(null);
  const value = $<HTMLInputElement>("server").value.trim();
  if (!value) return showError(t("Enter your server's address."));
  const r = await busy($<HTMLButtonElement>("server-go"), () => api.useServer(value));
  if (!r.ok) showError(r.error);
});

$<HTMLButtonElement>("paste").addEventListener("click", async (e) => {
  showError(null);
  $("found").hidden = true;
  const r = await busy(e.currentTarget as HTMLButtonElement, () => api.readClipboard());
  if (!r.ok) return showError(r.error);
  showFound(r.server, r.email);
});

$<HTMLButtonElement>("manual-toggle").addEventListener("click", () => {
  const m = $<HTMLFormElement>("manual");
  m.hidden = !m.hidden;
  if (!m.hidden) $<HTMLTextAreaElement>("code").focus();
});

$<HTMLFormElement>("manual").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError(null);
  const code = $<HTMLTextAreaElement>("code");
  const btn = (e.currentTarget as HTMLFormElement).querySelector("button") as HTMLButtonElement;
  const r = await busy(btn, () => api.useCode(code.value));
  if (!r.ok) showError(r.error);
  else code.value = "";
});

$<HTMLButtonElement>("found-go").addEventListener("click", async (e) => {
  showError(null);
  const r = await busy(e.currentTarget as HTMLButtonElement, () => api.useCode(null));
  if (!r.ok) showError(r.error);
});

$<HTMLButtonElement>("cancel").addEventListener("click", () => void api.cancel());

const path = document.createElement("b");
path.textContent = t("Settings → Devices → Show setup code");
rich($("code-help"), t("On a device where you're signed in, open {path}. Copy the code — or a screenshot of its QR code — then:"), { path });

void api.info().then((info) => {
  if (info.currentServer) {
    $("title").textContent = t("Change server");
    $("lead").textContent = t("OpenPassword is using {server}.", { server: info.currentServer });
    $<HTMLInputElement>("server").value = info.currentServer.replace(/^https:\/\//, "");
    $("cancel").hidden = false;
  }
  if (info.pending) showFound(info.pending.server, info.pending.email);
});

export {};
