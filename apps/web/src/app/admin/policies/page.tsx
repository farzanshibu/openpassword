import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { PoliciesPage } from "@/components/admin/policies";

export const generateMetadata = () => pageMetadata(msg("Policies"));

export default function Page() {
  return <PoliciesPage />;
}
