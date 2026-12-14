import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { ActivityPage } from "@/components/admin/activity";

export const generateMetadata = () => pageMetadata(msg("Activity log"));

export default function Page() {
  return <ActivityPage />;
}
