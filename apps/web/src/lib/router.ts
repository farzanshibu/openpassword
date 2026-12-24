"use client";
import { useSyncExternalStore } from "react";
import type { CategoryId, WatchtowerKind } from "@openpassword/core";

export type View =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "watchtower"; issue?: WatchtowerKind }
  | { kind: "environments" }
  | { kind: "templates" }
  | { kind: "vault"; id: string }
  | { kind: "tag"; path: string }
  | { kind: "archive" }
  | { kind: "trash" };

export interface Route {
  view: View;
  itemId: string | null;
  category: CategoryId | null;
}

const VIEW_PATHS: Record<string, View["kind"]> = {
  AllItems: "all",
  Favorites: "favorites",
  Watchtower: "watchtower",
  Environments: "environments",
  Templates: "templates",
  Vault: "vault",
  Tag: "tag",
  Archive: "archive",
  RecentlyDeleted: "trash",
};

export function parseHash(hash: string): Route {
  const h = hash.replace(/^#\/?/, "");
  const [path, query = ""] = h.split("?");
  const q = new URLSearchParams(query);
  const [seg, ...rest] = path.split("/");
  const kind = VIEW_PATHS[seg] ?? "all";
  let view: View = { kind: "all" };
  if (kind === "vault" && rest[0]) view = { kind, id: rest[0] };
  else if (kind === "tag" && rest.length) view = { kind, path: rest.map(decodeURIComponent).join("/") };
  else if (kind === "watchtower") view = { kind, issue: (rest[0] as WatchtowerKind) || undefined };
  else if (kind !== "vault" && kind !== "tag") view = { kind } as View;
  return { view, itemId: q.get("itemId"), category: (q.get("category") as CategoryId) || null };
}

export function routeToHash(r: Route): string {
  const v = r.view;
  const path =
    v.kind === "all" ? "AllItems"
    : v.kind === "favorites" ? "Favorites"
    : v.kind === "environments" ? "Environments"
    : v.kind === "templates" ? "Templates"
    : v.kind === "watchtower" ? `Watchtower${v.issue ? "/" + v.issue : ""}`
    : v.kind === "vault" ? `Vault/${v.id}`
    : v.kind === "tag" ? `Tag/${v.path.split("/").map(encodeURIComponent).join("/")}`
    : v.kind === "archive" ? "Archive"
    : "RecentlyDeleted";
  const q = new URLSearchParams();
  if (r.category) q.set("category", r.category);
  if (r.itemId) q.set("itemId", r.itemId);
  const qs = q.toString();
  return `#/${path}${qs ? "?" + qs : ""}`;
}

let cached: { hash: string; route: Route } | null = null;
function snapshot(): Route {
  const hash = typeof window === "undefined" ? "" : window.location.hash;
  if (!cached || cached.hash !== hash) cached = { hash, route: parseHash(hash) };
  return cached.route;
}

function subscribe(cb: () => void) {
  window.addEventListener("hashchange", cb);
  return () => window.removeEventListener("hashchange", cb);
}

const SERVER_ROUTE: Route = { view: { kind: "all" }, itemId: null, category: null };

export function useRoute(): Route {
  return useSyncExternalStore(subscribe, snapshot, () => SERVER_ROUTE);
}

export function getRoute(): Route {
  return snapshot();
}

export function navigate(patch: Partial<Route>, opts: { replace?: boolean } = {}) {
  const cur = snapshot();
  const next = { ...cur, ...patch };
  // switching views clears the selected item and category filter unless given
  if (patch.view && !("itemId" in patch)) next.itemId = null;
  if (patch.view && !("category" in patch)) next.category = null;
  const hash = routeToHash(next);
  if (hash === window.location.hash) return;
  if (opts.replace) {
    history.replaceState(null, "", hash);
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  } else window.location.hash = hash;
}

export const sameView = (a: View, b: View) => JSON.stringify(a) === JSON.stringify(b);
