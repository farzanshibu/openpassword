"use client";
import { useState } from "react";
import { Lock, MonitorSmartphone, Server, ShieldQuestion } from "lucide-react";
import {
  PERMISSION_PRESETS,
  VAULT_PERMISSIONS,
  describePermissions,
  hasPermission,
  presetOf,
  togglePermission,
  type Enforcement,
  type VaultPermissionName,
} from "@openpassword/core";
import { Button, Hint, SelectMenu, cx } from "@/components/ui";
import { Checkbox } from "@/components/ui/checkbox";
import { Modal } from "@/components/ui/modal";
import { msg, t } from "@openpassword/core";

/**
 * Vault permissions UI: a preset picker with "Custom…", the twelve-permission editor, and how each permission is
 * enforced — by encryption, by the server, or only by OpenPassword's apps — so nobody mistakes an app setting for a
 * security boundary.
 */

export const ENFORCEMENT: Record<Enforcement, { label: string; short: string; icon: typeof Lock; className: string; explain: string }> = {
  crypto: {
    label: msg("Encrypted"),
    short: msg("Encryption"),
    icon: Lock,
    className: "text-success",
    explain: msg("Enforced by encryption: without it, nobody can decrypt the items."),
  },
  server: {
    label: msg("Server"),
    short: msg("Server"),
    icon: Server,
    className: "text-link",
    explain: msg("Enforced by the server, whatever app someone uses."),
  },
  client: {
    label: msg("Apps only"),
    short: msg("Apps only"),
    icon: MonitorSmartphone,
    className: "text-warn",
    explain: msg("Honoured by OpenPassword's apps only. Someone who can view the items could get around it with a modified app."),
  },
};

export function EnforcementBadge({ enforcement, note, compact }: { enforcement: Enforcement; note?: string; compact?: boolean }) {
  const e = ENFORCEMENT[enforcement];
  const I = e.icon;
  return (
    <Hint label={<span className="block max-w-[280px] text-left">{note ?? t(e.explain)}</span>} side="left">
      <span
        tabIndex={0}
        className={cx("inline-flex shrink-0 items-center gap-1 rounded-full bg-card px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-line", e.className)}
        aria-label={`${t(e.label)}: ${note ?? t(e.explain)}`}
      >
        <I size={11} />
        {!compact && t(e.short)}
      </span>
    </Hint>
  );
}

/** The twelve permissions as checkboxes; turning one on adds what it needs, turning one off removes what needs it. */
export function PermissionEditor({ value, onChange, disabled, guest }: { value: number; onChange: (mask: number) => void; disabled?: boolean; guest?: boolean }) {
  return (
    <div>
      <div className="mb-3 flex flex-wrap gap-1.5">
        {PERMISSION_PRESETS.filter((p) => !guest || !hasPermission(p.mask, "manage_vault")).map((p) => (
          <button
            key={p.id}
            type="button"
            disabled={disabled}
            onClick={() => onChange(p.mask)}
            className={cx("rounded-full px-2.5 py-1 text-[12.5px] font-medium ring-1", presetOf(value)?.id === p.id ? "bg-listsel ring-accent" : "ring-line hover:bg-hover")}
            title={t(p.description)}
          >
            {t(p.label)}
          </button>
        ))}
      </div>
      <ul className="divide-y divide-line overflow-hidden rounded-xl bg-card ring-1 ring-line">
        {VAULT_PERMISSIONS.map((p) => {
          const on = hasPermission(value, p.name);
          const blocked = guest && p.name === "manage_vault";
          const id = `perm-${p.name}`;
          return (
            <li key={p.name} className="flex items-start gap-3 px-3.5 py-2.5">
              <Checkbox
                id={id}
                className="mt-0.5"
                checked={on}
                disabled={disabled || blocked}
                onCheckedChange={(v) => onChange(togglePermission(value, p.name, !!v))}
              />
              <label htmlFor={id} className="min-w-0 flex-1">
                <span className="block text-[13.5px] font-medium">{t(p.label)}</span>
                <span className="block text-[12px] leading-snug text-fg2">{blocked ? t("Guests can't manage vaults.") : t(p.description)}</span>
              </label>
              <EnforcementBadge enforcement={p.enforcement} note={t(p.enforcementNote)} />
            </li>
          );
        })}
      </ul>
      <EnforcementLegend className="mt-3" />
    </div>
  );
}

export function EnforcementLegend({ className }: { className?: string }) {
  return (
    <div className={cx("flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-fg2", className)}>
      {(Object.keys(ENFORCEMENT) as Enforcement[]).map((k) => {
        const e = ENFORCEMENT[k];
        const I = e.icon;
        return (
          <span key={k} className="inline-flex items-center gap-1">
            <I size={11} className={e.className} />
            <span>
              <b className="font-medium text-fg">{t(e.short)}</b>: {k === "crypto" ? t("can't be bypassed") : k === "server" ? t("checked by the server") : t("only OpenPassword's apps")}
            </span>
          </span>
        );
      })}
    </div>
  );
}

/** A modal with the editor; resolves with the new permissions on Save. */
export function PermissionDialog({
  open,
  title,
  initial,
  onClose,
  onSave,
  guest,
}: {
  open: boolean;
  title: string;
  initial: number;
  onClose: () => void;
  onSave: (mask: number) => Promise<void> | void;
  guest?: boolean;
}) {
  const [mask, setMask] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [last, setLast] = useState({ open, initial });
  if (last.open !== open || last.initial !== initial) {
    setLast({ open, initial });
    setMask(initial);
  }
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      width={560}
      footer={
        <>
          <span className="mr-auto text-[12.5px] text-fg2">{describePermissions(mask)}</span>
          <Button onClick={onClose}>{t("Cancel")}</Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={!mask}
            onClick={async () => {
              setBusy(true);
              try {
                await onSave(mask);
                onClose();
              } finally {
                setBusy(false);
              }
            }}
          >
            {t("Save")}
          </Button>
        </>
      }
    >
      <div className="p-5">
        <PermissionEditor value={mask} onChange={setMask} guest={guest} />
        {!mask && <p className="mt-2 text-[12.5px] text-danger">{t("Choose at least View items, or remove access instead.")}</p>}
      </div>
    </Modal>
  );
}

type PickerValue = (typeof PERMISSION_PRESETS)[number]["id"] | "custom";

/** Compact preset select with "Custom…", which opens the full editor. */
export function PermissionPicker({
  value,
  onChange,
  label,
  disabled,
  who,
  guest,
  className,
}: {
  value: number;
  onChange: (mask: number) => Promise<void> | void;
  label: string;
  disabled?: boolean;
  /** for the dialog title: "Permissions for Alice" */
  who: string;
  guest?: boolean;
  className?: string;
}) {
  const [editing, setEditing] = useState(false);
  const preset = presetOf(value);
  const options: { value: PickerValue; label: string }[] = [
    ...PERMISSION_PRESETS.filter((p) => !guest || !hasPermission(p.mask, "manage_vault")).map((p) => ({ value: p.id as PickerValue, label: t(p.label) })),
    { value: "custom", label: preset ? t("Custom…") : describePermissions(value) },
  ];
  return (
    <>
      <SelectMenu<PickerValue>
        label={label}
        size="sm"
        className={className}
        value={preset?.id ?? "custom"}
        disabled={disabled}
        onChange={(v) => {
          if (v === "custom") return setEditing(true);
          void onChange(PERMISSION_PRESETS.find((p) => p.id === v)!.mask);
        }}
        options={options}
      />
      {!preset && !disabled && (
        <button type="button" className="text-[12px] font-medium text-link hover:underline" onClick={() => setEditing(true)}>
          {t("Edit")}
        </button>
      )}
      <PermissionDialog open={editing} title={t("Permissions for {who}", { who })} initial={value} guest={guest} onClose={() => setEditing(false)} onSave={onChange} />
    </>
  );
}

/** What I can do in a vault, read-only, with how each permission is enforced. */
export function PermissionSummary({ value, title = t("Your permissions") }: { value: number; title?: string }) {
  return (
    <section>
      <div className="mb-2 flex items-center justify-between">
        <div className="text-[13px] font-semibold">{title}</div>
        <span className="text-[12px] text-fg2">{describePermissions(value)}</span>
      </div>
      <ul className="grid gap-1 rounded-xl bg-card p-3 ring-1 ring-line sm:grid-cols-2">
        {VAULT_PERMISSIONS.map((p) => {
          const on = hasPermission(value, p.name);
          return (
            <li key={p.name} className={cx("flex items-center gap-2 text-[12.5px]", on ? "text-fg" : "text-fg3 line-through decoration-fg3/50")}>
              <EnforcementBadge enforcement={p.enforcement} note={t(p.enforcementNote)} compact />
              {t(p.label)}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** "Needs “Delete items”" hint for disabled actions. */
export const needs = (name: VaultPermissionName) => t("Needs “{permission}” permission", { permission: t(VAULT_PERMISSIONS.find((p) => p.name === name)!.label) });

export const UnknownPermissionIcon = ShieldQuestion;
