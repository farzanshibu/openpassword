"use client";
import { Briefcase, Camera, Cloud, Code2, Gamepad2, GraduationCap, Heart, Home, Leaf, Music, Plane, Shield, Star, User, Vault as VaultGlyph, Wallet, type LucideIcon } from "lucide-react";
import type { VaultIcon as VaultIconId } from "@openpassword/core";

export const VAULT_ICONS: Record<VaultIconId, LucideIcon> = {
  vault: VaultGlyph,
  personal: User,
  briefcase: Briefcase,
  home: Home,
  heart: Heart,
  star: Star,
  code: Code2,
  cloud: Cloud,
  shield: Shield,
  wallet: Wallet,
  plane: Plane,
  gamepad: Gamepad2,
  graduation: GraduationCap,
  music: Music,
  camera: Camera,
  leaf: Leaf,
};

export const VAULT_COLORS = ["#4f7cff", "#8e4ec6", "#d6409f", "#e5484d", "#f76b15", "#f5b83d", "#30a46c", "#12a594", "#0091ff", "#6b7280"];

export function VaultIcon({ icon, color, size = 20 }: { icon: VaultIconId; color: string; size?: number }) {
  const Icon = VAULT_ICONS[icon] ?? VaultGlyph;
  return (
    <span
      className="inline-flex shrink-0 items-center justify-center rounded-full"
      style={{ width: size, height: size, background: `linear-gradient(160deg, ${color}, color-mix(in srgb, ${color} 60%, black))` }}
      aria-hidden
    >
      <Icon size={size * 0.58} color="#fff" strokeWidth={2.2} />
    </span>
  );
}
