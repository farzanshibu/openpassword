"use client";
import { useEffect, useReducer } from "react";
import { STRENGTH_COLORS, t } from "@openpassword/core";
import { loadZxcvbn, onStrengthReady, strengthOf } from "@/lib/strength";

export function StrengthMeter({ password, compact }: { password: string; compact?: boolean }) {
  const [, rerender] = useReducer((x: number) => x + 1, 0);
  useEffect(() => {
    loadZxcvbn();
    return onStrengthReady(rerender) as () => void;
  }, []);
  if (!password) return null;
  const s = strengthOf(password);
  const color = STRENGTH_COLORS[s.label];
  return (
    <div className={compact ? "mt-1.5" : "mt-2"}>
      <div className="h-1 w-full overflow-hidden rounded-full bg-line">
        <div className="h-full rounded-full transition-all" style={{ width: `${s.percent}%`, background: color }} />
      </div>
      <div className="mt-1 text-[11.5px] font-medium" style={{ color }}>
        {t(s.label)}
      </div>
    </div>
  );
}
