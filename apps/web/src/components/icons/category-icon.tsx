"use client";
import {
  AppWindow,
  Award,
  BookUser,
  Braces,
  Car,
  CircleDollarSign,
  Database,
  FileText,
  Gift,
  HeartPulse,
  IdCard,
  KeyRound,
  Mail,
  Mountain,
  NotebookPen,
  CreditCard,
  Server,
  ShieldCheck,
  Variable,
  SquareTerminal,
  Wallet,
  Wifi,
  LockKeyhole,
  type LucideIcon,
} from "lucide-react";
import type { CategoryId } from "@openpassword/core";
import { hostname } from "@openpassword/core";
import { SiteLogo } from "./site-icon";

export const CATEGORY_STYLE: Record<CategoryId, { icon: LucideIcon; from: string; to: string; fg?: string }> = {
  LOGIN: { icon: LockKeyhole, from: "#5fd3c9", to: "#2a9d96" },
  SECURE_NOTE: { icon: NotebookPen, from: "#ffcf6b", to: "#f39a1e" },
  CREDIT_CARD: { icon: CreditCard, from: "#7cc4ff", to: "#2f86e6" },
  IDENTITY: { icon: IdCard, from: "#7be0a0", to: "#2fae63" },
  API_CREDENTIAL: { icon: Braces, from: "#53c4c0", to: "#1e7f86" },
  DOCUMENT: { icon: FileText, from: "#6ea8ff", to: "#2f62e6" },
  BANK_ACCOUNT: { icon: CircleDollarSign, from: "#ffc24d", to: "#f08a00" },
  CRYPTO_WALLET: { icon: Wallet, from: "#3c5f9e", to: "#1b2f57" },
  DATABASE: { icon: Database, from: "#8d9a90", to: "#4d5a52" },
  DRIVER_LICENSE: { icon: Car, from: "#ffa3c0", to: "#e0567f" },
  EMAIL_ACCOUNT: { icon: Mail, from: "#d6466e", to: "#8e1a3e" },
  MEDICAL_RECORD: { icon: HeartPulse, from: "#f4f4f4", to: "#cfcfcf", fg: "#e0384f" },
  MEMBERSHIP: { icon: Award, from: "#a98ae6", to: "#6b4bbf" },
  OUTDOOR_LICENSE: { icon: Mountain, from: "#56c46f", to: "#1d7d63" },
  PASSPORT: { icon: BookUser, from: "#4d8dff", to: "#1f4fc9" },
  PASSWORD: { icon: KeyRound, from: "#2d7a80", to: "#163f44" },
  REWARD_PROGRAM: { icon: Gift, from: "#ff8fb3", to: "#d9467a" },
  SSH_KEY: { icon: SquareTerminal, from: "#5a5a5a", to: "#2b2b2b", fg: "#ffc24d" },
  SERVER: { icon: Server, from: "#b6c0cc", to: "#76818e" },
  SOCIAL_SECURITY_NUMBER: { icon: ShieldCheck, from: "#3f86e8", to: "#1c4fae" },
  SOFTWARE_LICENSE: { icon: AppWindow, from: "#3f7af0", to: "#1d45b8" },
  ENVIRONMENT: { icon: Variable, from: "#4fd1a5", to: "#14795b" },
  WIRELESS_ROUTER: { icon: Wifi, from: "#e9edf2", to: "#b7c0cc", fg: "#2f62e6" },
};

/**
 * An item's icon: for logins with a website, the site's logo (or a letter tile when there's none or logos are
 * off); otherwise the category glyph.
 */
export function CategoryIcon({ category, size = 32, url, title }: { category: CategoryId; size?: number; url?: string; title?: string }) {
  const host = url ? hostname(url) : "";
  if ((category === "LOGIN" || category === "PASSWORD") && host && title) {
    return <SiteLogo url={url} size={size} fallback={<Monogram text={title} seed={host} size={size} />} />;
  }
  return <CategoryGlyph category={category} size={size} />;
}

export function CategoryGlyph({ category, size = 32 }: { category: CategoryId; size?: number }) {
  const s = CATEGORY_STYLE[category];
  const Icon = s.icon;
  return (
    <span
      className="relative inline-flex shrink-0 items-center justify-center overflow-hidden rounded-[22%] shadow-[inset_0_1px_0_rgb(255_255_255/0.35),0_1px_2px_rgb(0_0_0/0.25)]"
      style={{ width: size, height: size, background: `linear-gradient(160deg, ${s.from}, ${s.to})` }}
      aria-hidden
    >
      <Icon size={size * 0.56} strokeWidth={2.1} color={s.fg ?? "#ffffff"} />
    </span>
  );
}

const MONO_COLORS = ["#4f7cff", "#e5484d", "#30a46c", "#f76b15", "#8e4ec6", "#0091ff", "#d6409f", "#12a594", "#978365", "#ad7f58"];

export function Monogram({ text, seed, size = 32 }: { text: string; seed: string; size?: number }) {
  let h = 0;
  for (const c of seed) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  const color = MONO_COLORS[h % MONO_COLORS.length];
  const ch = text.trim().charAt(0).toUpperCase() || "?";
  return (
    <span
      className="inline-flex shrink-0 select-none items-center justify-center rounded-[22%] font-semibold text-white shadow-[inset_0_1px_0_rgb(255_255_255/0.3)]"
      style={{ width: size, height: size, background: `linear-gradient(160deg, ${color}, color-mix(in srgb, ${color} 65%, black))`, fontSize: size * 0.48 }}
      aria-hidden
    >
      {ch}
    </span>
  );
}
