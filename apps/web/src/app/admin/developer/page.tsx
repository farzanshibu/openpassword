import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { DeveloperPage } from "@/components/admin/developer";

export const generateMetadata = () => pageMetadata(msg("Developer"));

export default function Page() {
  return <DeveloperPage />;
}
