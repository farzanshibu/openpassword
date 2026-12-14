import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { IntegrationsPage } from "@/components/admin/integrations";

export const generateMetadata = () => pageMetadata(msg("Integrations"));

export default function Page() {
  return <IntegrationsPage />;
}
