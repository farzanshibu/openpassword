import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { SignUp } from "@/components/auth/sign-up";
import { Splash } from "@/components/auth/auth-gate";

export const generateMetadata = () => pageMetadata(msg("Create account"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <SignUp />
    </Suspense>
  );
}
