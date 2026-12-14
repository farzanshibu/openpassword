"use client";
import { useState, type ReactElement, type ReactNode } from "react";
import { create } from "zustand";
import { cn } from "cn";
import { createMenuController } from "@ui-sdk/react/menu";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "./dropdown-menu";

export type MenuEntry =
  | {
      label: ReactNode;
      description?: string;
      icon?: ReactNode;
      shortcut?: string;
      onSelect?: () => void;
      danger?: boolean;
      disabled?: boolean;
      checked?: boolean;
      submenu?: MenuEntry[];
      /** text typeahead matches when the label isn't plain text */
      text?: string;
    }
  | "separator"
  | { heading: string };

/** Splits entries into groups at separators and headings (menu items always live in a group). */
function groups(entries: MenuEntry[]) {
  const out: { heading?: string; items: Exclude<MenuEntry, "separator" | { heading: string }>[] }[] = [];
  let cur: (typeof out)[number] | null = null;
  for (const e of entries) {
    if (e === "separator") {
      cur = null;
      continue;
    }
    if ("heading" in e) {
      cur = { heading: e.heading, items: [] };
      out.push(cur);
      continue;
    }
    if (!cur) {
      cur = { items: [] };
      out.push(cur);
    }
    cur.items.push(e);
  }
  return out.filter((g) => g.items.length || g.heading);
}

function MenuEntries({ entries }: { entries: MenuEntry[] }) {
  const gs = groups(entries);
  const anyChecked = entries.some((e) => typeof e === "object" && "label" in e && e.checked !== undefined);
  return (
    <>
      {gs.map((g, gi) => (
        <DropdownMenuGroup key={gi}>
          {gi > 0 && <DropdownMenuSeparator />}
          {g.heading && <DropdownMenuLabel>{g.heading}</DropdownMenuLabel>}
          {g.items.map((e, i) => {
            const label = typeof e.label === "string" ? e.label : e.text;
            const body = (
              <>
                {e.icon && <span className="flex w-4 shrink-0 justify-center opacity-90 [&_svg]:size-3.5">{e.icon}</span>}
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{e.label}</span>
                  {e.description && <span className="block text-[11.5px] leading-snug opacity-70">{e.description}</span>}
                </span>
                {e.shortcut && <DropdownMenuShortcut>{e.shortcut}</DropdownMenuShortcut>}
              </>
            );
            // runs after the menu closes, so a dialog it opens isn't stacked under the menu
            const run = () => {
              if (e.onSelect) setTimeout(e.onSelect, 0);
            };
            if (e.submenu)
              return (
                <DropdownMenuSub key={i}>
                  <DropdownMenuSubTrigger disabled={e.disabled} className={cn(anyChecked && "pl-8")}>
                    {body}
                  </DropdownMenuSubTrigger>
                  <DropdownMenuSubContent className="max-h-[60vh] min-w-[200px]">
                    <MenuEntries entries={e.submenu} />
                  </DropdownMenuSubContent>
                </DropdownMenuSub>
              );
            if (e.checked !== undefined)
              return (
                <DropdownMenuCheckboxItem key={i} label={label} disabled={e.disabled} checked={e.checked} onCheckedChange={run}>
                  {body}
                </DropdownMenuCheckboxItem>
              );
            return (
              <DropdownMenuItem key={i} label={label} disabled={e.disabled} variant={e.danger ? "destructive" : "default"} onSelect={run} className={cn(anyChecked && "pl-8")}>
                {body}
              </DropdownMenuItem>
            );
          })}
        </DropdownMenuGroup>
      ))}
    </>
  );
}

/**
 * Dropdown menu under its trigger. `trigger` is the element that opens it (a button); it receives the
 * menu-button semantics (aria-haspopup, aria-expanded) and keyboard handling.
 */
export function Menu({
  trigger,
  entries,
  align = "start",
  width,
  side = "bottom",
  label,
}: {
  trigger: ReactElement;
  entries: MenuEntry[] | (() => MenuEntry[]);
  align?: "start" | "end" | "center";
  width?: number;
  side?: "top" | "bottom" | "left" | "right";
  /** accessible name for the menu */
  label?: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <DropdownMenu open={open} onOpenChange={setOpen}>
      <DropdownMenuTrigger render={trigger} />
      <DropdownMenuContent align={align} side={side} aria-label={label} className="w-auto min-w-[200px]" style={width ? { minWidth: width } : undefined}>
        {open && <MenuEntries entries={typeof entries === "function" ? entries() : entries} />}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

// ───────────────────────────── context menu ─────────────────────────────

const controller = createMenuController<MenuEntry[]>();
const useCtx = create<{ entries: MenuEntry[] }>(() => ({ entries: [] }));

/** Opens the shared context menu at the pointer (or, from the keyboard, at the focused element). */
export function openContextMenu(e: React.MouseEvent | MouseEvent | React.KeyboardEvent, entries: MenuEntry[]) {
  e.preventDefault();
  useCtx.setState({ entries });
  let anchor: { x: number; y: number } | HTMLElement;
  if ("clientX" in e && (e.clientX || e.clientY)) anchor = { x: e.clientX, y: e.clientY };
  else anchor = e.currentTarget as HTMLElement;
  void controller.open({ anchor, payload: entries });
}

export function ContextMenuHost() {
  const entries = useCtx((s) => s.entries);
  return (
    <DropdownMenu controller={controller}>
      <DropdownMenuContent className="max-h-[80vh] w-auto min-w-[220px]" sideOffset={2} align="start">
        <MenuEntries entries={entries} />
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
