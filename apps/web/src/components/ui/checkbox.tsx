"use client"

import * as React from "react"
import {
  CheckboxIndicator,
  Checkbox as CheckboxPrimitive,
} from "@ui-sdk/react/checkbox"
import { cn } from "cn"
import { CheckIcon } from "lucide-react"

function Checkbox({
  className,
  ...props
}: React.ComponentProps<typeof CheckboxPrimitive>) {
  return (
    <CheckboxPrimitive
      className={cn(
        "peer relative flex size-4 shrink-0 cursor-default items-center justify-center rounded-[4px] bg-input ring-1 ring-line-strong ring-inset transition-colors after:absolute after:-inset-x-2 after:-inset-y-1.5 disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:ring-danger data-checked:bg-accent data-checked:text-white data-checked:ring-accent data-[indeterminate]:bg-accent data-[indeterminate]:text-white data-[indeterminate]:ring-accent",
        className
      )}
      {...props}
    >
      <CheckboxIndicator className="grid place-content-center text-current transition-none [&>svg]:size-3.5">
        <CheckIcon strokeWidth={3} />
      </CheckboxIndicator>
    </CheckboxPrimitive>
  )
}

export { Checkbox }
