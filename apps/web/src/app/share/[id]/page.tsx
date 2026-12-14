import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Suspense } from "react";
import { Splash } from "@/components/auth/auth-gate";
import { ShareView } from "@/components/share/share-view";

export const generateMetadata = () => pageMetadata(msg("Shared item"), { referrer: "no-referrer" });

export default function Page({ params }: PageProps<"/share/[id]">) {
  return <Suspense fallback={<Splash />}>{params.then(({ id }) => <ShareView id={id} />)}</Suspense>;
}
