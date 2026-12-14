import { rich } from "./i18n.ts";
import { t } from "@openpassword/core/i18n/index";
const q = new URLSearchParams(location.search);
const server = q.get("server") ?? "";
const retry = q.get("retry") ?? "";
const sameOrigin = (u: string) => {
  try {
    return new URL(u).origin === server;
  } catch {
    return false;
  }
};
const bold = (id: string, text: string) => Object.assign(document.createElement("b"), { id, textContent: text });
const byId = (id: string) => document.getElementById(id) as HTMLElement;
const reason = q.get("error");
rich(byId("why"), t("{server} didn't answer{reason}."), { server: bold("server", server) }, { reason: reason ? ` (${reason})` : "" });
(document.getElementById("retry") as HTMLAnchorElement).href = sameOrigin(retry) ? retry : `${server}/app`;
const menu = navigator.userAgent.includes("Mac") ? "OpenPassword" : t("File");
rich(byId("switch"), t("To use a different server, choose {path}"), { path: bold("menu-path", `${menu} → ${t("Change Server…")}`) });
export {};
