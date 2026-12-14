import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "cn"

const alertVariants = cva(
  "group/alert relative grid w-full gap-0.5 rounded-xl px-4 py-3 text-left text-[13.5px] ring-1 has-data-[slot=alert-action]:flex has-data-[slot=alert-action]:items-start has-data-[slot=alert-action]:gap-3 has-[>svg]:grid-cols-[auto_1fr] has-[>svg]:gap-x-3 *:[svg]:row-span-2 *:[svg]:mt-0.5 *:[svg]:shrink-0 *:[svg:not([class*='size-'])]:size-[17px]",
  {
    variants: {
      variant: {
        default: "bg-card text-fg ring-line *:[svg]:text-fg2",
        info: "bg-accent/10 text-fg ring-accent/30 *:[svg]:text-link",
        warning: "bg-warn/10 text-fg ring-warn/30 *:[svg]:text-warn",
        destructive: "bg-danger/10 text-fg ring-danger/30 *:[svg]:text-danger",
        success: "bg-success/10 text-fg ring-success/25 *:[svg]:text-success",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

function Alert({
  className,
  variant,
  ...props
}: React.ComponentProps<"div"> & VariantProps<typeof alertVariants>) {
  return (
    <div
      data-slot="alert"
      role="alert"
      className={cn(alertVariants({ variant }), className)}
      {...props}
    />
  )
}

function AlertTitle({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="alert-title"
      className={cn(
        "font-semibold group-has-[>svg]/alert:col-start-2 [&_a]:text-link [&_a]:hover:underline",
        className
      )}
      {...props}
    />
  )
}

function AlertDescription({
  className,
  ...props
}: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="alert-description"
      className={cn(
        "text-[13.5px] text-pretty text-fg2 [&_a]:text-link [&_a]:hover:underline [&_p:not(:last-child)]:mb-2",
        className
      )}
      {...props}
    />
  )
}

function AlertAction({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="alert-action"
      className={cn("flex shrink-0 gap-2", className)}
      {...props}
    />
  )
}

export { Alert, AlertTitle, AlertDescription, AlertAction }
