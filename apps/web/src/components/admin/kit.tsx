"use client";
import { Children, isValidElement, useState, type ChangeEvent, type KeyboardEvent, type ReactElement, type ReactNode, type SelectHTMLAttributes } from "react";
import Link from "next/link";
import { Check, Copy, KeySquare, Plane, Search, ShieldCheck, TriangleAlert, type LucideIcon } from "lucide-react";
import type { AuthMethod, UserRole, UserState } from "@openpassword/core";
import { ApiError } from "@openpassword/core";
import { Button, IconButton, Input, cx } from "@/components/ui";
import { Button as ShadButton } from "@/components/ui/button";
import { Checkbox as ShadCheckbox } from "@/components/ui/checkbox";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Select as ShadSelect, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { copyText } from "@/lib/clipboard";
import { ROLE_LABEL, STATE_LABEL } from "./data";
import { t } from "@openpassword/core";
import { uiLocale } from "@/lib/locale";

// ───────────────────────────── page chrome ─────────────────────────────

export function PageHeader({ title, description, actions }: { title: ReactNode; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-x-4 gap-y-3">
      <div className="min-w-0">
        <h1 className="text-[22px] font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 max-w-2xl text-[13.5px] leading-relaxed text-fg2">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Panel({
  title,
  description,
  actions,
  children,
  className,
  flush,
}: {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  /** no inner padding (tables, lists) */
  flush?: boolean;
}) {
  return (
    <section className={cx("overflow-hidden rounded-xl bg-pane ring-1 ring-line", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0">
            {typeof title === "string" ? <h2 className="text-[14px] font-semibold">{title}</h2> : title}
            {description && <p className="mt-0.5 text-[12.5px] text-fg2">{description}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={flush ? undefined : "p-4"}>{children}</div>
    </section>
  );
}

/** Placeholder rows while a section loads (announced as "Loading…"). */
export function Loading({ label = t("Loading…"), rows = 4 }: { label?: string; rows?: number }) {
  return (
    <div className="flex flex-col gap-0 py-1" role="status" aria-label={label}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex items-center gap-3 border-b border-line px-4 py-3 last:border-b-0">
          <Skeleton className="size-7 rounded-full" />
          <div className="flex flex-1 flex-col gap-1.5">
            <Skeleton className="h-3.5" style={{ width: `${38 + ((i * 17) % 30)}%` }} />
            <Skeleton className="h-3 w-1/4" />
          </div>
          <Skeleton className="h-5 w-16 rounded-full" />
        </div>
      ))}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, children, action }: { icon: LucideIcon; title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  return (
    <Empty className="px-6 py-12">
      <EmptyHeader>
        <EmptyMedia variant="icon" className="rounded-full">
          <Icon />
        </EmptyMedia>
        <EmptyTitle>{title}</EmptyTitle>
        {children && <EmptyDescription className="max-w-sm">{children}</EmptyDescription>}
      </EmptyHeader>
      {action && <EmptyContent>{action}</EmptyContent>}
    </Empty>
  );
}

export const errorMessage = (e: unknown) =>
  e instanceof ApiError ? e.message : e instanceof TypeError ? t("Can't reach the server. Check your connection.") : e instanceof Error ? e.message : t("Something went wrong.");

export function ErrorState({ error, onRetry, what = t("this page") }: { error: unknown; onRetry: () => void; what?: string }) {
  return (
    <EmptyState icon={TriangleAlert} title={t("Couldn't load {what}", { what })} action={<Button onClick={onRetry}>{t("Try again")}</Button>}>
      {errorMessage(error)}
    </EmptyState>
  );
}

/** Loading / error placeholder for a section whose data hasn't arrived yet. */
export function Pending({ error, onRetry, what }: { error: unknown; onRetry: () => void; what?: string }) {
  return error ? <ErrorState error={error} onRetry={onRetry} what={what} /> : <Loading />;
}

// ───────────────────────────── badges ─────────────────────────────

export type Tone = "neutral" | "accent" | "success" | "warn" | "danger";

const TONES: Record<Tone, string> = {
  neutral: "bg-black/[.06] text-fg2 dark:bg-white/[.09]",
  accent: "bg-accent/12 text-link dark:bg-accent/25",
  success: "bg-success/12 text-success dark:bg-success/15",
  warn: "bg-warn/15 text-warn",
  danger: "bg-danger/12 text-danger dark:bg-danger/15",
};

export function Badge({ tone = "neutral", children, className }: { tone?: Tone; children: ReactNode; className?: string }) {
  return <span className={cx("inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-px text-[11.5px] font-medium leading-[18px]", TONES[tone], className)}>{children}</span>;
}

const STATE_TONE: Record<UserState, Tone> = { active: "success", invited: "warn", suspended: "danger", recovery: "warn", recovery_pending: "accent" };

export function StateBadge({ state }: { state: UserState }) {
  return (
    <Badge tone={STATE_TONE[state]}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden />
      {t(STATE_LABEL[state])}
    </Badge>
  );
}

export function RoleBadge({ role }: { role: UserRole }) {
  return <Badge tone={role === "owner" || role === "admin" ? "accent" : "neutral"}>{t(ROLE_LABEL[role])}</Badge>;
}

/** How someone signs in: account password or single sign-on. */
export function SignInBadge({ method }: { method: AuthMethod }) {
  return method === "sso" ? (
    <Badge tone="accent">
      <KeySquare size={11} aria-hidden /> SSO
    </Badge>
  ) : (
    <Badge>{t("Password")}</Badge>
  );
}

export function MfaBadge({ on }: { on: boolean }) {
  return on ? (
    <Badge tone="success">
      <ShieldCheck size={11} aria-hidden /> 2FA
    </Badge>
  ) : (
    <Badge>{t("No 2FA")}</Badge>
  );
}

export function TravelBadge() {
  return (
    <Badge tone="warn">
      <Plane size={11} aria-hidden /> {" "}{t("Travel Mode")}
    </Badge>
  );
}

// ───────────────────────────── tables ─────────────────────────────

export function Table({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className="overflow-x-auto">
      <table className={cx("w-full border-collapse text-[13px] [&_tbody_tr:last-child_td]:border-b-0", className)}>{children}</table>
    </div>
  );
}

export function Th({ children, className, align }: { children?: ReactNode; className?: string; align?: "right" }) {
  return (
    <th scope="col" className={cx("h-9 whitespace-nowrap border-b border-line px-4 text-[12px] font-medium text-fg2", align === "right" ? "text-right" : "text-left", className)}>
      {children}
    </th>
  );
}

export function Td({ children, className, align }: { children?: ReactNode; className?: string; align?: "right" }) {
  return <td className={cx("border-b border-line px-4 py-2.5 align-middle", align === "right" && "text-right tabular-nums", className)}>{children}</td>;
}

/** A table row; clickable rows are keyboard accessible (Enter / Space). */
export function Tr({ children, onClick, className, label }: { children: ReactNode; onClick?: () => void; className?: string; label?: string }) {
  const onKey = (e: KeyboardEvent) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onClick?.();
    }
  };
  return (
    <tr
      onClick={onClick}
      onKeyDown={onClick ? onKey : undefined}
      tabIndex={onClick ? 0 : undefined}
      aria-label={label}
      className={cx("transition-colors", onClick && "cursor-pointer outline-none hover:bg-hover focus-visible:bg-hover", className)}
    >
      {children}
    </tr>
  );
}

// ───────────────────────────── form controls ─────────────────────────────

const EMPTY = "__none__";
const textOf = (n: ReactNode): string =>
  typeof n === "string" || typeof n === "number" ? String(n) : Array.isArray(n) ? n.map(textOf).join("") : isValidElement(n) ? textOf((n.props as { children?: ReactNode }).children) : "";

type Opt = { value: string; label: string; disabled?: boolean };
/** Reads <option> / <optgroup> children into groups, so existing markup becomes a styled select. */
function readOptions(children: ReactNode): { label?: string; options: Opt[] }[] {
  const groups: { label?: string; options: Opt[] }[] = [{ options: [] }];
  const visit = (nodes: ReactNode) =>
    Children.forEach(nodes, (c) => {
      if (!isValidElement(c)) return;
      const el = c as ReactElement<{ value?: string | number; children?: ReactNode; label?: string; disabled?: boolean }>;
      if (el.type === "option") groups[groups.length - 1].options.push({ value: String(el.props.value ?? textOf(el.props.children)), label: textOf(el.props.children), disabled: el.props.disabled });
      else if (el.type === "optgroup") {
        groups.push({ label: el.props.label, options: [] });
        visit(el.props.children);
        groups.push({ options: [] });
      } else visit(el.props.children);
    });
  visit(children);
  return groups.filter((g) => g.options.length);
}

/**
 * A select written like a native one (`value`, `onChange(e)`, <option> children), rendered as the app's
 * popup Select.
 */
export function Select({ className, children, value, onChange, disabled, id, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  const groups = readOptions(children);
  const all = groups.flatMap((g) => g.options);
  const v = value === undefined || value === null ? "" : String(value);
  const current = all.find((o) => o.value === v);
  return (
    <ShadSelect
      value={v === "" ? EMPTY : v}
      disabled={disabled}
      onValueChange={(next) => {
        const raw = next === EMPTY ? "" : String(next ?? "");
        onChange?.({ target: { value: raw }, currentTarget: { value: raw } } as unknown as ChangeEvent<HTMLSelectElement>);
      }}
    >
      <SelectTrigger id={id} aria-label={rest["aria-label"]} className={cx("h-9 w-full justify-between text-[13.5px]", className)}>
        <SelectValue className="min-w-0 truncate">{() => current?.label ?? ""}</SelectValue>
      </SelectTrigger>
      <SelectContent>
        {groups.map((g, i) => (
          <SelectGroup key={i}>
            {i > 0 && <SelectSeparator />}
            {g.label && <SelectLabel>{g.label}</SelectLabel>}
            {g.options.map((o) => (
              <SelectItem key={o.value} value={o.value === "" ? EMPTY : o.value} label={o.label} disabled={o.disabled}>
                {o.label}
              </SelectItem>
            ))}
          </SelectGroup>
        ))}
      </SelectContent>
    </ShadSelect>
  );
}

export function Field({ label, hint, children, htmlFor }: { label: ReactNode; hint?: ReactNode; children: ReactNode; htmlFor?: string }) {
  return (
    <div>
      <label htmlFor={htmlFor} className="mb-1.5 block text-[12.5px] font-medium text-fg2">
        {label}
      </label>
      {children}
      {hint && <p className="mt-1.5 text-[12px] leading-relaxed text-fg3">{hint}</p>}
    </div>
  );
}

export function SearchInput({ value, onChange, placeholder, className }: { value: string; onChange: (v: string) => void; placeholder: string; className?: string }) {
  return (
    <div className={cx("relative", className)}>
      <Search size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg3" aria-hidden />
      {/* Enter in a search box inside a form (e.g. picking group members) mustn't submit the form. */}
      <Input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && e.preventDefault()}
        placeholder={placeholder}
        aria-label={placeholder}
        className="h-8 pl-8 text-[13px]"
      />
    </div>
  );
}

export function Checkbox({ checked, onChange, disabled, label }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label?: string }) {
  return <ShadCheckbox aria-label={label} checked={checked} disabled={disabled} onCheckedChange={(v) => onChange(v === true)} />;
}

/** A settings row: title + description on the left, control on the right. */
export function SettingRow({ title, description, children, badge }: { title: ReactNode; description?: ReactNode; children: ReactNode; badge?: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 border-b border-line px-4 py-4 last:border-b-0 sm:flex-row sm:items-center sm:justify-between sm:gap-8">
      <div className="min-w-0">
        <div className="flex items-center gap-2 text-[13.5px] font-medium">
          {title}
          {badge}
        </div>
        {description && <p className="mt-0.5 text-[12.5px] leading-relaxed text-fg2">{description}</p>}
      </div>
      <div className="flex shrink-0 items-center gap-2">{children}</div>
    </div>
  );
}

// ───────────────────────────── misc ─────────────────────────────

export function Callout({ tone = "accent", icon: Icon, children, action }: { tone?: Tone; icon: LucideIcon; children: ReactNode; action?: ReactNode }) {
  const ring: Record<Tone, string> = {
    neutral: "bg-card ring-line",
    accent: "bg-accent/[.07] ring-accent/25 dark:bg-accent/15",
    success: "bg-success/10 ring-success/25",
    warn: "bg-warn/10 ring-warn/30",
    danger: "bg-danger/[.07] ring-danger/25 dark:bg-danger/10",
  };
  const ink: Record<Tone, string> = { neutral: "text-fg2", accent: "text-link", success: "text-success", warn: "text-warn", danger: "text-danger" };
  return (
    <div className={cx("flex flex-col gap-3 rounded-xl px-4 py-3 ring-1 sm:flex-row sm:items-center", ring[tone])}>
      <Icon size={18} className={cx("shrink-0", ink[tone])} aria-hidden />
      <div className="min-w-0 flex-1 text-[13px] leading-relaxed">{children}</div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

/** Next.js link styled like a Button. */
export function LinkButton({ href, children, variant = "secondary", size = "md", className }: { href: string; children: ReactNode; variant?: "primary" | "secondary"; size?: "sm" | "md"; className?: string }) {
  return (
    <ShadButton variant={variant} size={size} className={className} render={<Link href={href} />}>
      {children}
    </ShadButton>
  );
}

export function StatTile({ label, value, sub, href, icon: Icon, tone }: { label: string; value: number | string; sub?: ReactNode; href?: string; icon?: LucideIcon; tone?: Tone }) {
  const body = (
    <>
      <div className="flex items-center justify-between gap-2 text-[12.5px] font-medium text-fg2">
        {label}
        {Icon && <Icon size={15} className={cx("text-fg3", tone === "warn" && "text-warn", tone === "danger" && "text-danger")} aria-hidden />}
      </div>
      <div className="mt-1.5 text-[24px] font-semibold leading-tight tracking-tight">{typeof value === "number" ? value.toLocaleString(uiLocale()) : value}</div>
      {sub && <div className="mt-0.5 text-[12px] text-fg3">{sub}</div>}
    </>
  );
  const cls = "lift block rounded-xl bg-pane px-4 py-3.5 ring-1 ring-line transition-[background-color,box-shadow] duration-150";
  return href ? (
    <Link href={href} className={cx(cls, "hover:bg-hover hover:ring-line-strong")}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

/**
 * The shared Toggle, SegmentedControl and IconButton render plain <button>s, which submit an enclosing
 * <form> (and catch Enter in its inputs). Forms that contain them are plain containers that save on
 * click, with Enter handled on their text inputs.
 */
export const onEnter = (fn: () => void) => (e: KeyboardEvent<HTMLInputElement>) => {
  if (e.key === "Enter" && !e.nativeEvent.isComposing) {
    e.preventDefault();
    fn();
  }
};

/** A read-only value (link, URL) with a copy button. */
export function CopyField({ value, label, sensitive, className }: { value: string; label: string; sensitive?: boolean; className?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className={cx("flex min-w-0 items-center gap-1 rounded-md bg-input py-1 pl-3 pr-1 ring-1 ring-inset ring-line-strong/70", className)}>
      <code className="min-w-0 flex-1 truncate font-mono text-[12px] text-fg" title={value}>
        {value}
      </code>
      <IconButton
        label={t("Copy {label}", { label })}
        onClick={async () => {
          await copyText(value, t("{label} copied", { label: label.charAt(0).toUpperCase() + label.slice(1) }), { sensitive });
          setCopied(true);
        }}
      >
        {copied ? <Check size={14} className="text-success" /> : <Copy size={14} />}
      </IconButton>
    </div>
  );
}

/** Small "You" marker next to the signed-in administrator. */
export const YouBadge = () => <Badge>{t("You")}</Badge>;
