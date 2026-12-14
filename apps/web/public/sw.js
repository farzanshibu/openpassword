/*
 * OpenPassword service worker: lets the web app load when the server can't be reached, so a device's offline
 * copy (encrypted, in IndexedDB) can be unlocked. It caches only the app's code and page shells — never API
 * responses, so no account data passes through these caches.
 *
 *  - /_next/static/* (content-hashed build files): cache first.
 *  - page navigations: network first (fresh when online); offline, or when a proxy reports the server down
 *    (502/503/504), the last cached /app or /signin page.
 *  - /api/*: never handled here.
 *
 * Cached pages keep their response headers, the Content-Security-Policy included. The policy carries a per-request
 * nonce that matches the script elements of that very page (src/lib/csp.ts, src/proxy.ts), so a page must always be
 * cached and served as the whole response — never its HTML under another response's headers. Offline it then runs
 * under the same policy it was served with.
 */
const SHELL = "opw-shell-v1";
const STATIC = "opw-static-v1";
const SHELL_PAGES = ["/app", "/signin"];
const MAX_STATIC_ENTRIES = 400;
const NAVIGATION_TIMEOUT_MS = 5000;

const staticUrls = (text) => [...new Set(text.match(/\/_next\/static\/[^"'\s)\\<>]+/g) ?? [])];

/** Caches a page and the build files it (and its stylesheets) reference. */
async function cacheShell(path, response) {
  const html = await response.clone().text();
  await (await caches.open(SHELL)).put(path, response);
  const statics = await caches.open(STATIC);
  const assets = staticUrls(html);
  // fonts and images are referenced from the stylesheets, not the page
  for (const css of assets.filter((u) => u.endsWith(".css"))) {
    try {
      const res = (await statics.match(css)) ?? (await fetch(css));
      if (res.ok) assets.push(...staticUrls(await res.clone().text()));
    } catch {
      /* offline: cached later */
    }
  }
  await Promise.all(
    [...new Set(assets)].map(async (u) => {
      if (!(await statics.match(u))) await statics.add(u).catch(() => {});
    }),
  );
}

async function trimStatic() {
  const cache = await caches.open(STATIC);
  const keys = await cache.keys(); // insertion order: oldest first
  await Promise.all(keys.slice(0, Math.max(0, keys.length - MAX_STATIC_ENTRIES)).map((k) => cache.delete(k)));
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      for (const path of SHELL_PAGES) {
        try {
          const res = await fetch(path, { cache: "no-store", redirect: "follow" });
          if (res.ok && !res.redirected) await cacheShell(path, res);
        } catch {
          /* offline while installing: the next online visit fills the cache */
        }
      }
      await self.skipWaiting();
    })(),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      for (const key of await caches.keys()) if (key.startsWith("opw-") && key !== SHELL && key !== STATIC) await caches.delete(key);
      await trimStatic();
      await self.clients.claim();
    })(),
  );
});

async function cacheFirst(request) {
  const hit = await caches.match(request);
  if (hit) return hit;
  const res = await fetch(request);
  if (res.ok && res.type === "basic") {
    const copy = res.clone();
    caches.open(STATIC).then((c) => c.put(request, copy));
  }
  return res;
}

const serverDown = (res) => res.status === 502 || res.status === 503 || res.status === 504;

async function cachedShell(path) {
  const cache = await caches.open(SHELL);
  if (SHELL_PAGES.includes(path)) return cache.match(path);
  // other pages (admin console, share links…) need the server; offline, open the vault instead
  if (await cache.match("/app")) return Response.redirect(new URL("/app", self.location.origin).href, 302);
  return undefined;
}

async function navigate(event, url) {
  const path = url.pathname;
  const network = fetch(event.request);
  network.catch(() => {}); // a late failure after showing the cached page isn't an error
  const fallback = async () => (await cachedShell(path)) ?? Response.error();
  // Don't make people wait for a server that doesn't answer when there's a cached copy to show.
  const timeout = new Promise((resolve) => setTimeout(() => resolve("timeout"), NAVIGATION_TIMEOUT_MS));
  try {
    const res = await Promise.race([network, timeout]);
    if (res === "timeout") {
      const cached = await cachedShell(path);
      if (cached) return cached;
      return await network;
    }
    if (serverDown(res)) return (await cachedShell(path)) ?? res;
    if (res.ok && !res.redirected && SHELL_PAGES.includes(path)) event.waitUntil(cacheShell(path, res.clone()).catch(() => {}));
    return res;
  } catch {
    return fallback();
  }
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith("/api/")) return;
  if (url.pathname.startsWith("/_next/static/")) return event.respondWith(cacheFirst(req));
  if (req.mode === "navigate") return event.respondWith(navigate(event, url));
});
