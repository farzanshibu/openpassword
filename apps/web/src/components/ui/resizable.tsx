"use client"

import * as React from "react"
import * as ResizablePrimitive from "@ui-sdk/react/resizable"
import { cn } from "cn"

function ResizablePanelGroup({
  className,
  ...props
}: React.ComponentProps<typeof ResizablePrimitive.Resizable>) {
  return (
    <ResizablePrimitive.Resizable
      className={cn("flex h-full w-full data-vertical:flex-col", className)}
      {...props}
    />
  )
}

function ResizablePanel({
  ...props
}: React.ComponentProps<typeof ResizablePrimitive.ResizablePanel>) {
  return <ResizablePrimitive.ResizablePanel {...props} />
}

function ResizableHandle({
  withHandle,
  className,
  ...props
}: React.ComponentProps<typeof ResizablePrimitive.ResizableHandle> & {
  withHandle?: boolean
}) {
  return (
    <ResizablePrimitive.ResizableHandle
      className={cn(
        "relative z-10 flex w-px cursor-col-resize items-center justify-center bg-divider transition-colors after:absolute after:inset-y-0 after:left-1/2 after:w-[7px] after:-translate-x-1/2 hover:bg-accent/60 focus-visible:bg-accent focus-visible:outline-hidden data-[dragging]:bg-accent aria-[orientation=horizontal]:h-px aria-[orientation=horizontal]:w-full aria-[orientation=horizontal]:cursor-row-resize aria-[orientation=horizontal]:after:left-0 aria-[orientation=horizontal]:after:h-[7px] aria-[orientation=horizontal]:after:w-full aria-[orientation=horizontal]:after:translate-x-0 aria-[orientation=horizontal]:after:-translate-y-1/2 [&[aria-orientation=horizontal]>div]:rotate-90",
        className
      )}
      {...props}
    >
      {withHandle && (
        <div className="z-10 flex h-6 w-1 shrink-0 rounded-lg bg-line-strong" />
      )}
    </ResizablePrimitive.ResizableHandle>
  )
}

export { ResizableHandle, ResizablePanel, ResizablePanelGroup }
