"use client";
import { useEffect, useState, type ReactNode } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  ArrowUpRight,
  ChartColumn,
  ChevronsUpDown,
  CodeXml,
  LayoutDashboard,
  Lock,
  LogOut,
  MailPlus,
  Menu as MenuIcon,
  ScrollText,
  ShieldCheck,
  ShieldX,
  User,
  Users,
  UsersRound,
  Vault,
  Webhook,
  X,
  type LucideIcon,
} from "lucide-react";
import { AuthGate } from "@/components/auth/auth-gate";
import { Logo } from "@/components/icons/logo";
import { Avatar, IconButton, cx } from "@/components/ui";
import { Menu } from "@/components/ui/menu";
import { api } from "@/lib/client";
import { lock, signOut, useVault } from "@/lib/vault";
import { ROLE_LABEL, useAdminBadges } from "./data";
import { LinkButton } from "./kit";
import { Sheet, SheetClose, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { Badge } from "@/components/ui/badge";
import { msg, t } from "@openpassword/core";
import { rich } from "@/lib/i18n-rich";

interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
  badge?: "pending";
}

const NAV: NavItem[] = [
  { href: "/admin", label: msg("Dashboard"), icon: LayoutDashboard },
  { href: "/admin/people", label: msg("People"), icon: User, badge: "pending" },
  { href: "/admin/groups", label: msg("Groups"), icon: UsersRound },
  { href: "/admin/invitations", label: msg("Invitations"), icon: MailPlus },
  { href: "/admin/vaults", label: msg("Vaults"), icon: Vault },
  { href: "/admin/reports", label: msg("Reports"), icon: ChartColumn },
  { href: "/admin/activity", label: msg("Activity log"), icon: ScrollText },
  { href: "/admin/policies", label: msg("Policies"), icon: ShieldCheck },
  { href: "/admin/integrations", label: msg("Integrations"), icon: Webhook },
  { href: "/admin/developer", label: msg("Developer"), icon: CodeXml },
];

const isActive = (href: string, pathname: string) => (href === "/admin" ? pathname === "/admin" || pathname === "/admin/" : pathname === href || pathname.startsWith(href + "/"));

/** Admin console frame: lock screen when locked, access check, sidebar navigation. */
export function AdminShell({ children }: { children: ReactNode }) {
  return (
    <AuthGate>
      <AdminFrame>{children}</AdminFrame>
    </AuthGate>
  );
}

function AdminFrame({ children }: { children: ReactNode }) {
  const me = useVault((s) => s.me);
  const account = useVault((s) => s.account);
  if (!me || !account) return null;
  if (me.role !== "owner" && me.role !== "admin") {
    return (
      <NoAccess title={t("You don't have access to the admin console")}>
        {rich(t("Only owners and administrators of <b>{name}</b> can manage people, vaults and account settings. Ask an administrator if you need access."), { b: (c) => <b className="text-fg">{c}</b> }, { name: account.name })}
      </NoAccess>
    );
  }
  if (me.state !== "active") {
    return (
      <NoAccess title={t("Your account is waiting for confirmation")}>
        {rich(t("An administrator of <b>{name}</b> needs to confirm your account before you can use the admin console."), { b: (c) => <b className="text-fg">{c}</b> }, { name: account.name })}
      </NoAccess>
    );
  }
  return <AdminLayout>{children}</AdminLayout>;
}

function NoAccess({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex h-dvh items-center justify-center overflow-y-auto bg-app p-6">
      <div className="w-full max-w-md rounded-2xl bg-pane p-8 text-center shadow-pop ring-1 ring-line">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-card text-fg2 ring-1 ring-line">
          <ShieldX size={22} />
        </span>
        <h1 className="mt-4 text-[18px] font-semibold">{title}</h1>
        <p className="mt-2 text-[13.5px] leading-relaxed text-fg2">{children}</p>
        <LinkButton href="/app" variant="primary" className="mt-6 h-9 w-full">
          {t("Open OpenPassword")}
        </LinkButton>
      </div>
    </div>
  );
}

function AdminLayout({ children }: { children: ReactNode }) {
  const pathname = usePathname() ?? "/admin";
  const [drawer, setDrawer] = useState(false);
  const current = NAV.find((n) => isActive(n.href, pathname));

  // Sidebar badge: people waiting for confirmation.
  useEffect(() => {
    api.adminOverview().then(
      (o) => useAdminBadges.setState({ pending: o.counts.pending }),
      () => {},
    );
  }, []);

  return (
    <div className="flex h-dvh bg-app text-fg">
      <aside className="hidden w-[244px] shrink-0 flex-col border-r border-line bg-pane md:flex">
        <Sidebar pathname={pathname} />
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* compact top bar under 768px */}
        <header className="flex h-12 shrink-0 items-center gap-2 border-b border-line bg-pane px-2 md:hidden">
          <IconButton label={t("Open navigation")} size={34} onClick={() => setDrawer(true)}>
            <MenuIcon size={19} />
          </IconButton>
          <Logo size={22} />
          <span className="min-w-0 flex-1 truncate text-[14px] font-semibold">{t(current?.label ?? msg("Admin console"))}</span>
          <Link href="/app" className="rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover">
            {t("Open OpenPassword")}
          </Link>
        </header>

        <main className="min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[1120px] px-4 pb-16 pt-6 sm:px-6 md:px-10 md:pt-8">{children}</div>
        </main>
      </div>

      <Sheet open={drawer} onOpenChange={setDrawer}>
        <SheetContent side="left" showCloseButton={false} className="w-[280px] max-w-[85vw] gap-0 bg-pane p-0 data-[side=left]:border-r-0 md:hidden">
          <SheetTitle className="sr-only">{t("Navigation")}</SheetTitle>
          <SheetClose render={<IconButton label={t("Close navigation")} className="absolute right-2 top-2.5 z-10" />}>
            <X size={17} />
          </SheetClose>
          <Sidebar pathname={pathname} onNavigate={() => setDrawer(false)} />
        </SheetContent>
      </Sheet>
    </div>
  );
}

function Sidebar({ pathname, onNavigate }: { pathname: string; onNavigate?: () => void }) {
  const account = useVault((s) => s.account)!;
  const pending = useAdminBadges((s) => s.pending);
  return (
    <>
      <div className="px-3 pb-2 pt-4">
        <div className="flex items-center gap-2.5 px-1.5 pr-8 md:pr-1.5">
          <Logo size={30} />
          <div className="min-w-0">
            <div className="truncate text-[14px] font-semibold leading-tight" title={account.name}>
              {account.name}
            </div>
            <div className="text-[11.5px] text-fg3">{t("Admin console")}</div>
          </div>
        </div>
        <Link
          href="/app"
          onClick={onNavigate}
          className="mt-3 flex h-8 items-center justify-between rounded-md px-2.5 text-[13px] font-medium text-link ring-1 ring-inset ring-line hover:bg-hover"
        >
          {t("Open OpenPassword")}
          <ArrowUpRight size={15} />
        </Link>
      </div>

      <nav aria-label={t("Admin console")} className="min-h-0 flex-1 overflow-y-auto px-3 py-2">
        <ul className="space-y-0.5">
          {NAV.map((n) => {
            const active = isActive(n.href, pathname);
            const count = n.badge === "pending" ? pending : null;
            return (
              <li key={n.href}>
                <Link
                  href={n.href}
                  onClick={onNavigate}
                  aria-current={active ? "page" : undefined}
                  className={cx(
                    "flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13.5px] transition-colors",
                    active ? "bg-sel font-medium text-fg" : "text-fg2 hover:bg-hover hover:text-fg",
                  )}
                >
                  <n.icon size={16} strokeWidth={active ? 2.2 : 1.9} className={active ? "text-fg" : "text-fg3"} aria-hidden />
                  <span className="min-w-0 flex-1 truncate">{t(n.label)}</span>
                  {!!count && (
                    <Badge variant="warning" className="px-1.5" aria-label={t("{count} waiting for confirmation", { count })}>
                      {count}
                    </Badge>
                  )}
                </Link>
              </li>
            );
          })}
        </ul>
      </nav>

      <UserFooter />
    </>
  );
}

function UserFooter() {
  const me = useVault((s) => s.me)!;
  const router = useRouter();
  return (
    <div className="border-t border-line p-2">
      <Menu
        width={236}
        trigger={(
          <button className="flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left hover:bg-hover aria-expanded:bg-hover">
            <Avatar name={me.name} color={me.avatarColor} size={30} />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[13px] font-medium leading-tight">{me.name}</span>
              <span className="block truncate text-[11.5px] text-fg3">
                {t(ROLE_LABEL[me.role])} · {me.email}
              </span>
            </span>
            <ChevronsUpDown size={14} className="shrink-0 text-fg3" />
          </button>
        )}
        entries={[
          { heading: me.email },
          { label: t("Open OpenPassword"), icon: <Users size={14} />, onSelect: () => router.push("/app") },
          { label: t("Lock"), icon: <Lock size={14} />, onSelect: () => lock() },
          "separator",
          { label: t("Sign out"), icon: <LogOut size={14} />, onSelect: () => void signOut() },
        ]}
      />
    </div>
  );
}
