import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { VaultApp } from "@/components/vault/vault-app";

export const generateMetadata = () => pageMetadata(msg("All Items"));

export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <VaultApp />
    </Suspense>
  );
}
