import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { RecoverWithCode } from "@/components/auth/recover-with-code";

export const generateMetadata = () => pageMetadata(msg("Use a recovery code"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <RecoverWithCode />
    </Suspense>
  );
}
