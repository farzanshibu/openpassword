"use client";
import { useEffect } from "react";

/**
 * Registers the service worker that lets the app load without the server (public/sw.js), in production
 * builds only. Development builds change constantly, so there any earlier registration is removed instead.
 */
export function ServiceWorker() {
  useEffect(() => {
    if (!("serviceWorker" in navigator)) return;
    if (process.env.NODE_ENV !== "production") {
      void navigator.serviceWorker.getRegistrations().then((regs) => regs.forEach((r) => void r.unregister()));
      return;
    }
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch((e) => console.warn("OpenPassword: offline loading unavailable", e));
  }, []);
  return null;
}

/**
 * Puts the build files this page has loaded into the offline cache. The service worker only sees what is fetched
 * after it takes over, and lazily loaded files (a language's catalog) aren't named in the cached page.
 */
export async function keepLoadedFiles() {
  if (process.env.NODE_ENV !== "production" || !("serviceWorker" in navigator) || typeof caches === "undefined") return;
  try {
    await navigator.serviceWorker.ready;
    const cache = await caches.open("opw-static-v1"); // public/sw.js
    const loaded = performance.getEntriesByType("resource").map((e) => e.name).filter((u) => u.startsWith(`${location.origin}/_next/static/`));
    await Promise.all(loaded.map(async (u) => ((await cache.match(u)) ? undefined : cache.add(u))));
  } catch {
    /* offline or storage refused: the next online visit fills the cache */
  }
}
