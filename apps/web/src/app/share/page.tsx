import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { ShareView } from "@/components/share/share-view";

export const generateMetadata = () => pageMetadata(msg("Shared item"), { referrer: "no-referrer" });

/**
 * Share links (format 2): /share#{secret}. Nothing about the share is in the path, so neither the server's nor a
 * proxy's logs, nor a link preview fetching the page, learn which share it is.
 */
export default function Page() {
  return (
    <Suspense fallback={<Splash />}>
      <ShareView />
    </Suspense>
  );
}
