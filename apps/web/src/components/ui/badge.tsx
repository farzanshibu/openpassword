import type * as React from "react"
import {
  mergeProps,
  renderElement,
  type RenderProp,
} from "@ui-sdk/react/primitive"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "cn"

const badgeVariants = cva(
  "group/badge inline-flex h-5 w-fit shrink-0 items-center justify-center gap-1 overflow-hidden rounded-full px-2 py-px text-[11px] font-medium whitespace-nowrap transition-colors has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&>svg]:pointer-events-none [&>svg]:size-3!",
  {
    variants: {
      variant: {
        default: "bg-accent text-accent-foreground [a]:hover:bg-accent-hover",
        secondary: "bg-card text-fg2 ring-1 ring-line ring-inset [a]:hover:text-fg",
        success: "bg-success/15 text-success",
        warning: "bg-warn/15 text-warn",
        destructive: "bg-danger/15 text-danger",
        info: "bg-accent/15 text-link",
        outline: "text-fg2 ring-1 ring-line-strong ring-inset [a]:hover:bg-hover",
        ghost: "text-fg2 hover:bg-hover",
        link: "text-link underline-offset-4 hover:underline",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

function Badge({
  className,
  variant = "default",
  render,
  ...props
}: React.ComponentProps<"span"> & { render?: RenderProp } & VariantProps<
    typeof badgeVariants
  >) {
  return renderElement(
    "span",
    mergeProps(
      { "data-slot": "badge", "data-variant": variant },
      {
        className: cn(badgeVariants({ variant }), className),
      },
      props
    ),
    render
  )
}

export { Badge, badgeVariants }
