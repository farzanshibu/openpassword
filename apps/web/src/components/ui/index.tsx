"use client";
import { type ComponentProps, type ReactElement, type ReactNode, type Ref } from "react";
import { SegmentedControl as SegmentedRoot, SegmentedControlIndicator, SegmentedControlItem } from "@ui-sdk/react/segmented-control";
import { cn } from "cn";
import { Button as ShadButton } from "./button";
import { Input as ShadInput } from "./input";
import { Kbd as ShadKbd } from "./kbd";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "./select";
import { Spinner as ShadSpinner } from "./spinner";
import { Switch } from "./switch";
import { Tooltip, TooltipContent, TooltipTrigger } from "./tooltip";
import { Info } from "lucide-react";
import { t } from "@openpassword/core";

/** The app's building blocks, on shadcn/ui (UI SDK primitives) themed with the app's tokens. */

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

type Variant = "primary" | "secondary" | "ghost" | "danger" | "link";
type ShadButtonProps = ComponentProps<typeof ShadButton>;

export function Button({
  variant = "secondary",
  size = "md",
  loading,
  icon,
  children,
  disabled,
  type = "submit",
  ...rest
}: Omit<ShadButtonProps, "variant" | "size"> & { variant?: Variant; size?: "sm" | "md" | "lg"; loading?: boolean; icon?: ReactNode }) {
  // `type` defaults to "submit" like a native <button>: forms throughout the app submit through their primary Button.
  return (
    <ShadButton variant={variant} size={size} type={type} disabled={disabled || loading} aria-busy={loading || undefined} {...rest}>
      {loading ? <ShadSpinner data-icon="inline-start" role="presentation" aria-label={undefined} /> : icon}
      {children as ReactNode}
    </ShadButton>
  );
}

export function IconButton({
  label,
  active,
  className,
  children,
  size = 28,
  tooltip = true,
  ref,
  ...rest
}: Omit<ShadButtonProps, "size" | "variant"> & { label: string; active?: boolean; size?: number; tooltip?: boolean | "bottom" | "top" | "left" | "right"; ref?: Ref<HTMLButtonElement> }) {
  const button = (
    <ShadButton
      ref={ref}
      type="button"
      variant="ghost"
      size="icon"
      aria-label={label}
      style={size === 28 ? undefined : { width: size, height: size }}
      className={cn(active && "bg-hover text-fg", className)}
      {...rest}
    >
      {children}
    </ShadButton>
  );
  if (!tooltip) return button;
  return (
    <Tooltip>
      <TooltipTrigger render={button} />
      <TooltipContent side={tooltip === true ? "bottom" : tooltip}>{label}</TooltipContent>
    </Tooltip>
  );
}

/** Wraps any focusable element (usually a button) in a tooltip. */
export function Hint({ label, children, side = "bottom" }: { label: ReactNode; children: ReactElement; side?: "top" | "bottom" | "left" | "right" }) {
  return (
    <Tooltip>
      <TooltipTrigger render={children} />
      <TooltipContent side={side}>{label}</TooltipContent>
    </Tooltip>
  );
}

/** A small (i) that holds the explanation, so the screen shows only the short label. Hover, focus or tap to read it. */
export function InfoTip({ children, side = "top", className }: { children: ReactNode; side?: "top" | "bottom" | "left" | "right"; className?: string }) {
  return (
    <Hint label={<span className="block max-w-[260px] text-left leading-snug">{children}</span>} side={side}>
      <button type="button" aria-label={t("More info")} className={cn("inline-flex size-4 shrink-0 items-center justify-center rounded-full text-fg3 outline-none transition-colors hover:text-fg focus-visible:ring-2 focus-visible:ring-accent", className)}>
        <Info size={14} aria-hidden />
      </button>
    </Hint>
  );
}

export function Input({ className, invalid, ...rest }: ComponentProps<typeof ShadInput> & { invalid?: boolean }) {
  return <ShadInput aria-invalid={invalid || undefined} className={className} {...rest} />;
}

export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label?: string; disabled?: boolean }) {
  return <Switch checked={checked} onCheckedChange={(v) => onChange(v)} aria-label={label} disabled={disabled} />;
}

export function Avatar({ name, color, size = 28, square }: { name: string; color: string; size?: number; square?: boolean }) {
  const initials = name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase())
    .join("");
  return (
    <span
      className={cx("inline-flex shrink-0 select-none items-center justify-center font-semibold text-white", square ? "rounded-md" : "rounded-full")}
      style={{ width: size, height: size, background: `linear-gradient(145deg, ${color}, color-mix(in srgb, ${color} 70%, black))`, fontSize: size * 0.4 }}
      aria-hidden
    >
      {initials || "?"}
    </span>
  );
}

export function Spinner({ size = 16, className, label }: { size?: number; className?: string; label?: string }) {
  return <ShadSpinner className={cn("text-fg3", className)} style={{ width: size, height: size }} aria-label={label ?? t("Loading")} />;
}

export function Kbd({ children, className }: { children: ReactNode; className?: string }) {
  return <ShadKbd className={className}>{children}</ShadKbd>;
}

export const isMac = () => typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
export const modKey = () => (isMac() ? "⌘" : "Ctrl+");

export function Label({ children, className, htmlFor }: { children: ReactNode; className?: string; htmlFor?: string }) {
  if (htmlFor)
    return (
      <label htmlFor={htmlFor} className={cx("mb-1.5 block text-[12px] font-medium text-fg2", className)}>
        {children}
      </label>
    );
  return <div className={cx("mb-1.5 text-[12px] font-medium text-fg2", className)}>{children}</div>;
}

export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  label,
  className,
}: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (v: T) => void;
  label?: string;
  className?: string;
}) {
  return (
    <SegmentedRoot
      aria-label={label}
      value={value}
      onValueChange={(v) => v != null && onChange(v as T)}
      className={cn("relative isolate inline-flex rounded-md bg-input p-0.5 ring-1 ring-line ring-inset", className)}
    >
      <SegmentedControlIndicator className="absolute top-(--segmented-control-indicator-top) left-(--segmented-control-indicator-left) -z-10 h-(--segmented-control-indicator-height) w-(--segmented-control-indicator-width) rounded bg-sel shadow-sm transition-[left,top,width,height] duration-200 ease-out not-data-[visible]:hidden data-[activation-direction=none]:transition-none motion-reduce:transition-none" />
      {options.map((o) => (
        <SegmentedControlItem
          key={o.value}
          value={o.value}
          className="cursor-default rounded px-3 py-1 text-[12.5px] font-medium whitespace-nowrap text-fg2 transition-colors hover:text-fg data-checked:text-fg"
        >
          {o.label}
        </SegmentedControlItem>
      ))}
    </SegmentedRoot>
  );
}

/** A compact select (popup list) for settings and forms. Values may be strings or numbers. */
export function SelectMenu<T extends string | number>({
  value,
  options,
  onChange,
  label,
  size = "default",
  className,
  disabled,
}: {
  value: T;
  options: { value: T; label: string; icon?: ReactNode }[];
  onChange: (v: T) => void;
  label?: string;
  size?: "sm" | "default";
  className?: string;
  disabled?: boolean;
}) {
  const current = options.find((o) => String(o.value) === String(value));
  return (
    <Select
      value={String(value)}
      onValueChange={(v) => {
        const o = options.find((x) => String(x.value) === v);
        if (o) onChange(o.value);
      }}
      disabled={disabled}
    >
      <SelectTrigger aria-label={label} size={size} className={className}>
        <SelectValue>{() => (current ? <>{current.icon}{current.label}</> : null)}</SelectValue>
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          {options.map((o) => (
            <SelectItem key={String(o.value)} value={String(o.value)} label={o.label}>
              {o.icon ? (
                <>
                  {o.icon}
                  {o.label}
                </>
              ) : (
                o.label
              )}
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );
}
