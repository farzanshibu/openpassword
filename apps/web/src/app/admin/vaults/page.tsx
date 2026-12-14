import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { VaultsPage } from "@/components/admin/vaults";

export const generateMetadata = () => pageMetadata(msg("Vaults"));

export default function Page() {
  return <VaultsPage />;
}
