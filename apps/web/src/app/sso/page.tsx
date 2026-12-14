import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { SsoComplete } from "@/components/auth/sso-complete";

export const generateMetadata = () => pageMetadata(msg("Single sign-on"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <SsoComplete />
    </Suspense>
  );
}
