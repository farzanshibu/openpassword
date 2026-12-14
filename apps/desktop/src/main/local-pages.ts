import { readFile } from "node:fs/promises";
import { protocol } from "electron";
import { appFile } from "./paths.ts";
import { getLocale } from "@openpassword/core/i18n/index";

/**
 * The app's own pages (first run, Quick Access, offline) are served from app.asar through a dedicated scheme,
 * opw-local://renderer/<file>, instead of file:// — packaged builds turn off file:// privileges (fuse
 * grantFileProtocolExtraPrivileges), and this way the pages can't reach any other local file either.
 */
export const LOCAL_SCHEME = "opw-local";
export const LOCAL_ORIGIN = `${LOCAL_SCHEME}://renderer`;

const TYPES: Record<string, string> = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8", svg: "image/svg+xml" };
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/** Must run before the app is ready. */
export function registerLocalScheme() {
  protocol.registerSchemesAsPrivileged([{ scheme: LOCAL_SCHEME, privileges: { standard: true, secure: true } }]);
}

export function serveLocalPages() {
  protocol.handle(LOCAL_SCHEME, async (req) => {
    const u = new URL(req.url);
    const name = u.pathname.replace(/^\/+/, "");
    const ext = name.split(".").pop() ?? "";
    if (u.host !== "renderer" || !/^[\w-]+\.(html|js|css|svg)$/.test(name) || req.method !== "GET") return new Response("Not found", { status: 404 });
    try {
      const body = await readFile(appFile("dist", "renderer", name));
      return new Response(new Uint8Array(body), { headers: { "content-type": TYPES[ext], "content-security-policy": CSP, "x-content-type-options": "nosniff", "cache-control": "no-store" } });
    } catch {
      return new Response("Not found", { status: 404 });
    }
  });
}

/** URL of a local page, e.g. localPage("quick-access") → opw-local://renderer/quick-access.html */
export function localPage(name: string, query?: Record<string, string>): string {
  const params = new URLSearchParams(query);
  if (getLocale() !== "en") params.set("lang", getLocale()); // renderer/i18n.ts
  const q = params.size ? `?${params}` : "";
  return `${LOCAL_ORIGIN}/${name}.html${q}`;
}
