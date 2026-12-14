import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { PeoplePage } from "@/components/admin/people";

export const generateMetadata = () => pageMetadata(msg("People"));

export default function Page() {
  return <PeoplePage />;
}
