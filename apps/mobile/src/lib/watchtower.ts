import { useEffect, useMemo, useState } from "react";
import { analyzeWatchtower, estimateBits, strengthFromBits, type Breach, type WatchtowerKind } from "@openpassword/core";
import { breaches, useVault } from "./vault";

export const KINDS: WatchtowerKind[] = ["compromised", "vulnerable", "reused", "weak", "unsecured", "twoFactor", "expiring", "duplicate"];
let breachCache: Breach[] | null = null;

/** Watchtower report for the unlocked account (password strength from core's estimator, breaches from the server). */
export function useReport() {
  const items = useVault((s) => s.items);
  const [list, setList] = useState<Breach[]>(breachCache ?? []);
  useEffect(() => {
    if (!breachCache) void breaches().then((b) => setList((breachCache = b)));
  }, []);
  return useMemo(
    () => analyzeWatchtower(Object.values(items), { strengthOf: (pw) => strengthFromBits(estimateBits(pw)), breaches: list, checkTwoFactor: true, checkUnsecured: true }),
    [items, list],
  );
}
