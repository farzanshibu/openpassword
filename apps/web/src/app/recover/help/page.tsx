import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { CantSignIn } from "@/components/auth/cant-sign-in";

export const generateMetadata = () => pageMetadata(msg("Can't sign in"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <CantSignIn />
    </Suspense>
  );
}
