import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { GroupsPage } from "@/components/admin/groups";

export const generateMetadata = () => pageMetadata(msg("Groups"));

export default function Page() {
  return <GroupsPage />;
}
