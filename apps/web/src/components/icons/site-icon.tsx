"use client";
import { useState, type ReactNode } from "react";
import { iconDomain } from "@openpassword/core";
import { cn } from "cn";
import { usePrefs } from "@/lib/prefs";
import { useVault } from "@/lib/vault";

// Domains this page already tried: logos stay drawn across re-renders, and a missing one isn't asked for again.
const loaded = new Set<string>();
const missing = new Set<string>();

/** Whether website logos may be fetched: the person's setting, the account policy, and a signed-in session. */
export function useWebsiteIcons(): boolean {
  const pref = usePrefs((p) => p.websiteIcons);
  const policy = useVault((s) => s.policies.websiteIcons);
  const signedIn = useVault((s) => !!s.me && !s.offline);
  return pref && policy !== false && signedIn;
}

export const iconUrl = (domain: string) => `/api/icons?domain=${encodeURIComponent(domain)}`;

/**
 * A website's logo from this server's icon service (`/api/icons`), drawn on a white tile. While it loads, and
 * when there's none, `fallback` shows in the same box, so nothing moves.
 */
export function SiteLogo({ url, domain: d, size = 32, fallback, className }: { url?: string; domain?: string | null; size?: number; fallback: ReactNode; className?: string }) {
  const enabled = useWebsiteIcons();
  const domain = d ?? (url ? iconDomain(url) : null);
  const [state, setState] = useState<"loading" | "ok" | "missing">(() => (domain && loaded.has(domain) ? "ok" : domain && missing.has(domain) ? "missing" : "loading"));
  const [prev, setPrev] = useState(domain);
  if (prev !== domain) {
    setPrev(domain);
    setState(domain && loaded.has(domain) ? "ok" : domain && missing.has(domain) ? "missing" : "loading");
  }
  if (!enabled || !domain || state === "missing") return <>{fallback}</>;
  return (
    <span className={cn("relative inline-flex shrink-0", className)} style={{ width: size, height: size }} aria-hidden>
      {state !== "ok" && <span className="absolute inset-0 flex">{fallback}</span>}
      <span
        className={cn(
          "absolute inset-0 flex items-center justify-center overflow-hidden rounded-[22%] bg-white ring-1 ring-black/10 ring-inset transition-opacity duration-200 motion-reduce:transition-none",
          state === "ok" ? "opacity-100" : "opacity-0",
        )}
      >
        {/* eslint-disable-next-line @next/next/no-img-element -- same-origin icon service; next/image isn't used in this app */}
        <img
          src={iconUrl(domain)}
          alt=""
          width={Math.round(size * 0.66)}
          height={Math.round(size * 0.66)}
          loading="lazy"
          decoding="async"
          draggable={false}
          className="object-contain"
          style={{ width: Math.round(size * 0.66), height: Math.round(size * 0.66) }}
          onLoad={(e) => {
            // some sites answer with a 1×1 placeholder
            if ((e.currentTarget.naturalWidth || 0) < 8) {
              missing.add(domain);
              setState("missing");
              return;
            }
            loaded.add(domain);
            setState("ok");
          }}
          onError={() => {
            missing.add(domain);
            setState("missing");
          }}
        />
      </span>
    </span>
  );
}
