import * as React from "react"
import { Input as InputPrimitive } from "@ui-sdk/react/input"
import { cn } from "cn"

function Input({
  className,
  type,
  ...props
}: React.ComponentProps<typeof InputPrimitive>) {
  return (
    <InputPrimitive
      type={type}
      className={cn(
        "h-9 w-full min-w-0 rounded-md bg-input px-3 text-[14px] text-fg ring-1 ring-line-strong/70 transition-shadow outline-none ring-inset file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-fg placeholder:text-fg3 focus:ring-2 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:ring-2 aria-invalid:ring-danger motion-reduce:transition-none",
        className
      )}
      {...props}
    />
  )
}

export { Input }
