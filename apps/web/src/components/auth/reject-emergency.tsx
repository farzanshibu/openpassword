"use client";
import { useRouter } from "next/navigation";
import { useState, useSyncExternalStore } from "react";
import { Button } from "@/components/ui";
import { rejectByLink } from "@/lib/recovery-api";
import { AuthShell } from "./auth-shell";
import { t } from "@openpassword/core";

const subscribe = (cb: () => void) => {
  window.addEventListener("hashchange", cb);
  return () => window.removeEventListener("hashchange", cb);
};

/** /recover/emergency#id.token — "reject" from the request email, for someone who can't sign in. */
export function RejectEmergency() {
  const router = useRouter();
  const hash = useSyncExternalStore(subscribe, () => window.location.hash, () => "");
  const [state, setState] = useState<"ask" | "busy" | "done">("ask");
  const [error, setError] = useState<string | null>(null);
  const [id = "", token = ""] = hash.slice(1).split(".");
  return (
    <AuthShell>
      <h1 className="text-[22px] font-semibold">{state === "done" ? t("Request rejected") : t("Reject this emergency access request?")}</h1>
      <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">
        {state === "done" ? t("Your emergency contact was told. To stop them asking again, remove them in Settings → Recovery.") : t("Your emergency contact won't get into your account.")}
      </p>
      {error && (
        <p role="alert" className="mt-3 rounded-md bg-danger/10 px-3 py-2 text-[13px] text-danger">
          {error}
        </p>
      )}
      {state !== "done" && (
        <Button
          variant="primary"
          size="lg"
          className="mt-5 w-full"
          loading={state === "busy"}
          disabled={!token}
          onClick={async () => {
            setState("busy");
            setError(null);
            try {
              await rejectByLink(id, token);
              setState("done");
            } catch (e) {
              setError(e instanceof Error ? e.message : t("Something went wrong"));
              setState("ask");
            }
          }}
        >
          {t("Reject Request")}
        </Button>
      )}
      <Button size="lg" className="mt-3 w-full" onClick={() => router.push("/app")}>
        {t("Open OpenPassword")}
      </Button>
    </AuthShell>
  );
}
