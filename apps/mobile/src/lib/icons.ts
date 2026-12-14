/**
 * Website logos from the account's own server (GET /api/icons?domain=…, bearer token) — the server fetches and
 * caches them, so the phone never contacts the websites themselves. Cached on the device in the cache directory
 * (opw-icons/), with "no icon" answers remembered for a day; turned off for the session when the account policy
 * disables icons (403 icons_disabled). Deleted when the account signs out.
 */
import { Directory, File, Paths } from "expo-file-system";
import { useEffect, useState } from "react";
import { iconDomain } from "@openpassword/core";
import { getState, onForgetAccount, onTravelModeStarted, session } from "./vault";

const DAY = 86_400_000;
const mem = new Map<string, string | null>();
const inflight = new Map<string, Promise<string | null>>();
let disabled = false;

const dir = () => {
  const d = new Directory(Paths.cache, "opw-icons");
  if (!d.exists) d.create({ intermediates: true });
  return d;
};

async function fetchIcon(domain: string): Promise<string | null> {
  const s = session();
  if (!s?.token || getState().offline) return null;
  const file = new File(dir(), domain.replace(/[^a-z0-9.-]/gi, "_"));
  const none = new File(dir(), file.name + ".none");
  if (file.exists) return file.uri;
  if (none.exists && Date.now() - (none.info().modificationTime ?? 0) < DAY) return null;
  try {
    const res = await fetch(`${s.serverUrl}/api/icons?domain=${encodeURIComponent(domain)}`, { headers: { authorization: `Bearer ${s.token}`, "x-opw-client": "1" } });
    if (res.status === 403) {
      disabled = true;
      return null;
    }
    if (!res.ok) {
      if (res.status === 404) {
        if (none.exists) none.delete();
        none.create();
      }
      return null;
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (!bytes.length) return null;
    file.create({ overwrite: true });
    await file.write(bytes);
    return file.uri;
  } catch {
    return null;
  }
}

export function iconUri(domain: string): Promise<string | null> {
  if (disabled) return Promise.resolve(null);
  if (mem.has(domain)) return Promise.resolve(mem.get(domain)!);
  let p = inflight.get(domain);
  if (!p) {
    p = fetchIcon(domain).then((uri) => {
      mem.set(domain, uri);
      inflight.delete(domain);
      return uri;
    });
    inflight.set(domain, p);
  }
  return p;
}

/** The cached logo for a URL or domain (null while loading, when there's none, or when icons are off). */
export function useSiteIcon(urlOrDomain: string | null | undefined): string | null {
  const domain = urlOrDomain ? iconDomain(urlOrDomain) : null;
  const [loaded, setLoaded] = useState<{ domain: string; uri: string | null } | null>(null);
  useEffect(() => {
    let alive = true;
    if (domain) void iconUri(domain).then((uri) => alive && setLoaded({ domain, uri }));
    return () => {
      alive = false;
    };
  }, [domain]);
  if (!domain) return null;
  return loaded?.domain === domain ? loaded.uri : (mem.get(domain) ?? null);
}

function clearIconCache() {
  mem.clear();
  try {
    const d = new Directory(Paths.cache, "opw-icons");
    if (d.exists) d.delete();
  } catch {
    /* nothing cached */
  }
}

// Travel Mode: logos could tell which sites the hidden vaults had logins for
onTravelModeStarted(clearIconCache);

onForgetAccount(async () => {
  mem.clear();
  disabled = false;
  try {
    const d = new Directory(Paths.cache, "opw-icons");
    if (d.exists) d.delete();
  } catch {
    /* nothing cached */
  }
});
