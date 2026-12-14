"use client"

import * as React from "react"
import { Switch as SwitchPrimitive, SwitchThumb } from "@ui-sdk/react/switch"
import { cn } from "cn"

function Switch({
  className,
  size = "default",
  ...props
}: React.ComponentProps<typeof SwitchPrimitive> & {
  size?: "sm" | "default"
}) {
  return (
    <SwitchPrimitive
      data-size={size}
      className={cn(
        "peer group/switch relative inline-flex shrink-0 cursor-default items-center rounded-full transition-colors duration-150 data-[size=default]:h-[22px] data-[size=default]:w-[38px] data-[size=sm]:h-[18px] data-[size=sm]:w-[30px] data-checked:bg-accent data-unchecked:bg-line-strong data-disabled:cursor-not-allowed data-disabled:opacity-50 aria-invalid:ring-2 aria-invalid:ring-danger motion-reduce:transition-none",
        className
      )}
      {...props}
    >
      <SwitchThumb className="pointer-events-none block rounded-full bg-white shadow-[0_1px_2px_rgb(0_0_0/0.3)] ring-0 transition-transform duration-150 group-data-[size=default]/switch:size-4 group-data-[size=sm]/switch:size-3 data-unchecked:translate-x-[3px] group-data-[size=default]/switch:data-checked:translate-x-[19px] group-data-[size=sm]/switch:data-checked:translate-x-[15px] motion-reduce:transition-none" />
    </SwitchPrimitive>
  )
}

export { Switch }
