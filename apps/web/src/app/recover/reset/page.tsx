import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { StartOver } from "@/components/auth/start-over";

export const generateMetadata = () => pageMetadata(msg("Start over"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <StartOver />
    </Suspense>
  );
}
