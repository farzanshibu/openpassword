import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { RejectEmergency } from "@/components/auth/reject-emergency";

export const generateMetadata = () => pageMetadata(msg("Emergency access"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <RejectEmergency />
    </Suspense>
  );
}
