import { msg } from "@openpassword/core";
import { pageMetadata } from "@/server/locale";
import { InvitationsPage } from "@/components/admin/invitations";

export const generateMetadata = () => pageMetadata(msg("Invitations"));

export default function Page() {
  return <InvitationsPage />;
}
