import type { CategoryId } from "@openpassword/core";
import {
  AppWindow,
  Award,
  BookUser,
  Braces,
  Car,
  CircleDollarSign,
  CreditCard,
  Database,
  FileText,
  Gift,
  HeartPulse,
  IdCard,
  KeyRound,
  LockKeyhole,
  Mail,
  Mountain,
  NotebookPen,
  Server,
  ShieldCheck,
  SquareTerminal,
  Variable,
  Wallet,
  Wifi,
  type LucideIcon,
} from "lucide-react";

/** the web app's glyphs and colours (apps/web/src/components/icons/category-icon.tsx) */
const STYLE: Record<CategoryId, [icon: LucideIcon, from: string, to: string, fg?: string]> = {
  LOGIN: [LockKeyhole, "#5fd3c9", "#2a9d96"],
  SECURE_NOTE: [NotebookPen, "#ffcf6b", "#f39a1e"],
  CREDIT_CARD: [CreditCard, "#7cc4ff", "#2f86e6"],
  IDENTITY: [IdCard, "#7be0a0", "#2fae63"],
  API_CREDENTIAL: [Braces, "#53c4c0", "#1e7f86"],
  DOCUMENT: [FileText, "#6ea8ff", "#2f62e6"],
  BANK_ACCOUNT: [CircleDollarSign, "#ffc24d", "#f08a00"],
  CRYPTO_WALLET: [Wallet, "#3c5f9e", "#1b2f57"],
  DATABASE: [Database, "#8d9a90", "#4d5a52"],
  DRIVER_LICENSE: [Car, "#ffa3c0", "#e0567f"],
  EMAIL_ACCOUNT: [Mail, "#d6466e", "#8e1a3e"],
  MEDICAL_RECORD: [HeartPulse, "#f4f4f4", "#cfcfcf", "#e0384f"],
  MEMBERSHIP: [Award, "#a98ae6", "#6b4bbf"],
  OUTDOOR_LICENSE: [Mountain, "#56c46f", "#1d7d63"],
  PASSPORT: [BookUser, "#4d8dff", "#1f4fc9"],
  PASSWORD: [KeyRound, "#2d7a80", "#163f44"],
  REWARD_PROGRAM: [Gift, "#ff8fb3", "#d9467a"],
  SSH_KEY: [SquareTerminal, "#5a5a5a", "#2b2b2b", "#ffc24d"],
  SERVER: [Server, "#b6c0cc", "#76818e"],
  SOCIAL_SECURITY_NUMBER: [ShieldCheck, "#3f86e8", "#1c4fae"],
  SOFTWARE_LICENSE: [AppWindow, "#3f7af0", "#1d45b8"],
  ENVIRONMENT: [Variable, "#4fd1a5", "#14795b"],
  WIRELESS_ROUTER: [Wifi, "#e9edf2", "#b7c0cc", "#2f62e6"],
};

export function CategoryGlyph({ category, size = 32 }: { category: CategoryId; size?: number }) {
  const [Glyph, from, to, fg] = STYLE[category];
  return (
    <span className="glyph" style={{ width: size, height: size, background: `linear-gradient(160deg, ${from}, ${to})` }} aria-hidden="true">
      <Glyph size={size * 0.56} strokeWidth={2.1} color={fg ?? "#fff"} />
    </span>
  );
}
