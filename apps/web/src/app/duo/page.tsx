import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { AuthShell } from "@/components/auth/auth-shell";

export const generateMetadata = () => pageMetadata(msg("Duo"), { referrer: "no-referrer" });

const MESSAGES: Record<string, [string, string]> = {
  allow: ["Approved by Duo", "Return to OpenPassword to finish. You can close this window."],
  deny: ["Duo didn't approve this", "Return to OpenPassword and try again. You can close this window."],
  expired: ["This Duo prompt expired", "Return to OpenPassword and start again. You can close this window."],
};

/** Where the Duo callback lands. The app that started the prompt collects the result itself. */
export default function Page({ searchParams }: PageProps<"/duo">) {
  return (
    <Suspense fallback={<Splash />}>
      {searchParams.then(({ result }) => {
        const [title, text] = MESSAGES[String(result)] ?? MESSAGES.expired;
        return (
          <AuthShell>
            <h1 className="text-[20px] font-semibold" data-testid="duo-result">
              {title}
            </h1>
            <p className="mt-2 text-[14px] text-fg2">{text}</p>
          </AuthShell>
        );
      })}
    </Suspense>
  );
}
