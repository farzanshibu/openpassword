"use client";
import { useEffect, useRef, useState } from "react";
import { Fingerprint } from "lucide-react";
import { Button } from "@/components/ui";
import { desktopBridge } from "@/lib/desktop";
import { useVault } from "@/lib/vault";
import { biometricName, biometricUnlock, lockedAt } from "./biometric";
import { t } from "@openpassword/core";

/**
 * Lock screen, desktop app only: "Unlock with Touch ID" (or Windows Hello) when it's turned on for this account on
 * this computer. Asks by itself when the locked window is in front — right away when the app starts locked, and
 * on the next return to the window after it locked (not the moment it auto-locks under the person's eyes).
 * Renders nothing in a browser.
 */
export function BiometricUnlockButton({ userId, onError }: { userId: string; onError: (message: string | null) => void }) {
  const [enabled, setEnabled] = useState(false);
  const [name, setName] = useState("Touch ID");
  const [busy, setBusy] = useState(false);
  const prompted = useRef(false);

  const run = async () => {
    setBusy(true);
    onError(null);
    const r = await biometricUnlock();
    setBusy(false);
    if (!r.ok && !r.cancelled) onError(r.error ?? t("Couldn't unlock."));
  };

  useEffect(() => {
    const b = desktopBridge();
    if (!b) return;
    let alive = true;
    prompted.current = false;
    const auto = () => {
      if (!alive || prompted.current || useVault.getState().phase !== "locked") return;
      if (!document.hasFocus() || document.visibilityState !== "visible") return;
      prompted.current = true;
      void run();
    };
    const onFocus = () => auto();
    void b.biometrics
      .status(userId)
      .then((s) => {
        if (!alive) return;
        const on = s.available && s.enabled;
        setEnabled(on);
        setName(biometricName(s.kind));
        if (!on) return;
        window.addEventListener("focus", onFocus);
        if (Date.now() - lockedAt() > 2000) auto();
      })
      .catch(() => {});
    return () => {
      alive = false;
      window.removeEventListener("focus", onFocus);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once per account shown
  }, [userId]);

  if (!enabled) return null;
  return (
    <Button type="button" size="lg" className="mt-3 w-full" icon={<Fingerprint size={17} />} loading={busy} onClick={run}>
      {t("Unlock with {name}", { name })}
    </Button>
  );
}
