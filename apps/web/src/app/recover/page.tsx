import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { Recover } from "@/components/auth/recover";

export const generateMetadata = () => pageMetadata(msg("Recover account"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <Recover />
    </Suspense>
  );
}
