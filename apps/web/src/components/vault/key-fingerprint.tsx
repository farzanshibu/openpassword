"use client";

import { useEffect, useState } from "react";
import { publicKeyFingerprint, type KeyStatus, type PublicKeyJwk } from "@openpassword/core";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { keyTrust, onPinsChanged } from "@/lib/key-trust";
import { useVault } from "@/lib/vault";
import { cx } from "@/components/ui";
import { t } from "@openpassword/core";

/**
 * Someone's public key fingerprint, with what this browser knows about it, and a way to mark it verified after
 * comparing it with them. Without `subject` (your own key) it only shows the fingerprint.
 */
export function KeyFingerprint({ publicKey, subject, name, className }: { publicKey: PublicKeyJwk; subject?: string; name?: string; className?: string }) {
  const userId = useVault((s) => s.me?.id);
  const keys = useVault((s) => s.keys);
  const [state, setState] = useState<{ fingerprint: string; status?: KeyStatus } | null>(null);
  const pub = publicKey.pub;

  useEffect(() => {
    let current = true;
    const load = async () => {
      const key: PublicKeyJwk = { kty: "AKP", alg: "X-Wing", pub };
      const status = subject && userId && keys ? await keyTrust({ userId, keys }).status(subject, key) : undefined;
      const fingerprint = status?.fingerprint ?? (await publicKeyFingerprint(key));
      if (current) setState({ fingerprint, status });
    };
    const run = () => void load().catch(() => current && setState(null));
    run();
    const off = onPinsChanged(run);
    return () => {
      current = false;
      off();
    };
  }, [pub, subject, userId, keys]);

  if (!state) return null;
  const { fingerprint, status } = state;
  const changed = status?.state === "changed";
  const verified = !!status?.verified;
  const mark = (value: boolean) => (subject && userId && keys ? void keyTrust({ userId, keys }).set(subject, publicKey, value) : undefined);
  return (
    <div className={cx("text-[12px] text-fg2", className)}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
        <span>{t("Key fingerprint")}</span>
        <code className="font-mono text-[11.5px] text-fg" data-testid="key-fingerprint">
          {fingerprint}
        </code>
        {verified && (
          <span className="inline-flex items-center gap-1 text-success">
            <ShieldCheck size={13} /> {" "}{t("Verified")}
          </span>
        )}
        {subject && !changed && (
          <button type="button" className="text-accent hover:underline" aria-label={verified ? t("Remove verification of {name}", { name: name ?? t("this key") }) : t("Mark as verified: {name}", { name: name ?? t("this key") })} onClick={() => mark(!verified)}>
            {verified ? t("Remove verification") : t("Mark as verified")}
          </button>
        )}
      </div>
      {changed && (
        <div role="alert" className="mt-1 flex flex-wrap items-center gap-x-2 text-danger">
          <span className="inline-flex items-center gap-1">
            <ShieldAlert size={13} /> {" "}{t("Changed since you last saw it (was {fingerprint}).", { fingerprint: status.previous!.fingerprint })}
          </span>
          <button type="button" className="underline" aria-label={t("The new key of {name} matches: mark as verified", { name: name ?? t("this person") })} onClick={() => mark(true)}>
            {t("I compared it: mark as verified")}
          </button>
        </div>
      )}
    </div>
  );
}
