import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { Dashboard } from "@/components/admin/dashboard";

export const generateMetadata = () => pageMetadata(msg("Dashboard"));

export default function Page() {
  return <Dashboard />;
}
