"use client"

import * as React from "react"
import * as CommandPrimitive from "@ui-sdk/react/command"
import { cn } from "cn"

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { SearchIcon } from "lucide-react"

function Command({
  className,
  ...props
}: React.ComponentProps<typeof CommandPrimitive.Command>) {
  return (
    <CommandPrimitive.Command
      className={cn(
        "flex size-full flex-col overflow-hidden bg-elev text-fg",
        className
      )}
      {...props}
    />
  )
}

function CommandDialog({
  title = "Command Palette",
  description = "Search for a command to run...",
  children,
  className,
  showCloseButton = false,
  ...props
}: Omit<React.ComponentProps<typeof Dialog>, "children"> & {
  title?: string
  description?: string
  className?: string
  showCloseButton?: boolean
  children: React.ReactNode
}) {
  return (
    <Dialog {...props}>
      <DialogContent
        className={cn(
          "top-[14vh] max-w-[640px] overflow-hidden p-0 sm:top-[14vh] sm:translate-y-0",
          className
        )}
        showCloseButton={showCloseButton}
      >
        <DialogHeader className="sr-only">
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {children}
      </DialogContent>
    </Dialog>
  )
}

function CommandInput({
  className,
  ...props
}: React.ComponentProps<typeof CommandPrimitive.CommandInput>) {
  return (
    <div data-slot="command-input-wrapper" className="flex h-[52px] shrink-0 items-center gap-2.5 border-b border-line px-4">
      <SearchIcon className="size-[18px] shrink-0 text-fg2" aria-hidden="true" />
      <CommandPrimitive.CommandInput
        aria-label={props.placeholder || "Search"}
        className={cn(
          "h-full w-full bg-transparent text-[15px] text-fg outline-hidden placeholder:text-fg3 disabled:cursor-not-allowed disabled:opacity-50",
          className
        )}
        {...props}
      />
    </div>
  )
}

function CommandList({
  className,
  ...props
}: React.ComponentProps<typeof CommandPrimitive.CommandList>) {
  return (
    <CommandPrimitive.CommandList
      className={cn(
        "max-h-[min(440px,60vh)] scroll-py-2 overflow-x-hidden overflow-y-auto overscroll-contain p-1.5 outline-none",
        className
      )}
      {...props}
    />
  )
}

function CommandEmpty({
  className,
  ...props
}: React.ComponentProps<typeof CommandPrimitive.CommandEmpty>) {
  return (
    <CommandPrimitive.CommandEmpty
      className={cn("py-10 text-center text-[13.5px] text-fg2 not-data-[empty]:hidden", className)}
      {...props}
    />
  )
}

function CommandGroup({
  className,
  heading,
  children,
  ...props
}: Omit<
  React.ComponentProps<typeof CommandPrimitive.CommandGroup>,
  "children"
> & {
  children?: React.ReactNode
} & {
  heading?: React.ReactNode
}) {
  return (
    <CommandPrimitive.CommandGroup
      className={cn(
        "overflow-hidden pb-1 text-fg **:[[cmdk-group-heading]]:px-2.5 **:[[cmdk-group-heading]]:pt-2 **:[[cmdk-group-heading]]:pb-1 **:[[cmdk-group-heading]]:text-[11px] **:[[cmdk-group-heading]]:font-semibold **:[[cmdk-group-heading]]:tracking-wide **:[[cmdk-group-heading]]:text-fg3 **:[[cmdk-group-heading]]:uppercase",
        className
      )}
      {...props}
    >
      {heading && (
        <CommandPrimitive.CommandGroupLabel cmdk-group-heading="">
          {heading}
        </CommandPrimitive.CommandGroupLabel>
      )}
      {children}
    </CommandPrimitive.CommandGroup>
  )
}

function CommandSeparator({
  className,
  ...props
}: React.ComponentProps<typeof CommandPrimitive.CommandSeparator>) {
  return (
    <CommandPrimitive.CommandSeparator
      className={cn("mx-1 my-1 h-px bg-line", className)}
      {...props}
    />
  )
}

function CommandItem({
  className,
  children,
  ...props
}: Omit<
  React.ComponentProps<typeof CommandPrimitive.CommandItem>,
  "children"
> & {
  children?: React.ReactNode
}) {
  return (
    <CommandPrimitive.CommandItem
      className={cn(
        "group/command-item relative flex min-h-10 cursor-default items-center gap-3 rounded-lg px-2.5 py-1.5 text-[13.5px] outline-hidden select-none data-[highlighted]:bg-accent data-[highlighted]:text-accent-foreground data-[highlighted]:**:text-accent-foreground data-disabled:pointer-events-none data-disabled:opacity-40 data-[pending]:opacity-70 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
        className
      )}
      {...props}
    >
      {children}
    </CommandPrimitive.CommandItem>
  )
}

function CommandShortcut({
  className,
  ...props
}: React.ComponentProps<typeof CommandPrimitive.CommandShortcut>) {
  return (
    <CommandPrimitive.CommandShortcut
      className={cn(
        "ml-auto pl-3 text-[11.5px] tracking-wide text-fg3 group-data-[highlighted]/command-item:text-white/80",
        className
      )}
      {...props}
    />
  )
}

export {
  Command,
  CommandDialog,
  CommandInput,
  CommandList,
  CommandEmpty,
  CommandGroup,
  CommandItem,
  CommandShortcut,
  CommandSeparator,
}
