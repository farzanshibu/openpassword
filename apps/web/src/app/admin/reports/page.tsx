import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { ReportsPage } from "@/components/admin/reports";

export const generateMetadata = () => pageMetadata(msg("Reports"));

export default function Page() {
  return <ReportsPage />;
}
