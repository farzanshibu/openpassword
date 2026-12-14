import * as React from "react"
import { Button as ButtonPrimitive } from "@ui-sdk/react/button"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "cn"

// Themed with the app's tokens: `accent` is the brand blue, `hover`/`sel` the neutral fills.
const buttonVariants = cva(
  "group/button inline-flex shrink-0 cursor-default items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap transition-[background-color,color,box-shadow,filter,transform] duration-100 select-none active:not-aria-[haspopup]:not-disabled:scale-[0.98] disabled:pointer-events-none disabled:opacity-50 aria-disabled:pointer-events-none aria-disabled:opacity-50 data-[pending]:opacity-70 aria-invalid:ring-2 aria-invalid:ring-danger/40 motion-reduce:transition-none motion-reduce:active:scale-100 [&_svg]:pointer-events-none [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "bg-accent text-accent-foreground hover:bg-accent-hover",
        primary: "bg-accent text-accent-foreground hover:bg-accent-hover",
        secondary:
          "bg-secondary text-fg ring-1 ring-line-strong/60 ring-inset hover:bg-black/[.1] aria-expanded:bg-black/[.1] dark:hover:bg-white/[.13] dark:aria-expanded:bg-white/[.13]",
        outline:
          "bg-secondary text-fg ring-1 ring-line-strong/60 ring-inset hover:bg-black/[.1] aria-expanded:bg-black/[.1] dark:hover:bg-white/[.13] dark:aria-expanded:bg-white/[.13]",
        ghost: "text-fg hover:bg-hover aria-expanded:bg-hover",
        destructive: "bg-danger text-white hover:brightness-110",
        danger: "bg-danger text-white hover:brightness-110",
        link: "h-auto px-0 text-link hover:underline",
      },
      size: {
        default: "h-8 px-3.5 text-[13px] [&_svg:not([class*='size-'])]:size-3.5",
        md: "h-8 px-3.5 text-[13px] [&_svg:not([class*='size-'])]:size-3.5",
        xs: "h-6 gap-1 rounded px-2 text-[12px] [&_svg:not([class*='size-'])]:size-3",
        sm: "h-7 px-2.5 text-[12.5px] [&_svg:not([class*='size-'])]:size-3.5",
        lg: "h-10 px-5 text-[14px] [&_svg:not([class*='size-'])]:size-4",
        icon: "size-7 text-fg2 hover:text-fg aria-expanded:text-fg [&_svg:not([class*='size-'])]:size-[18px]",
        "icon-xs": "size-6 rounded text-fg2 hover:text-fg [&_svg:not([class*='size-'])]:size-3.5",
        "icon-sm": "size-7 text-fg2 hover:text-fg [&_svg:not([class*='size-'])]:size-4",
        "icon-lg": "size-9 text-fg2 hover:text-fg [&_svg:not([class*='size-'])]:size-5",
      },
    },
    compoundVariants: [{ variant: "link", className: "h-auto px-0" }],
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

function Button({
  className,
  variant = "default",
  size = "default",
  ...props
}: React.ComponentProps<typeof ButtonPrimitive> &
  VariantProps<typeof buttonVariants>) {
  return (
    <ButtonPrimitive
      data-variant={variant}
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
