import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { SignIn } from "@/components/auth/sign-in";
import { Splash } from "@/components/auth/auth-gate";

export const generateMetadata = () => pageMetadata(msg("Sign in"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <SignIn />
    </Suspense>
  );
}
