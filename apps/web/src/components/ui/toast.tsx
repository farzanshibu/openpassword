"use client"

import * as React from "react"
import * as ToastPrimitive from "@ui-sdk/react/toast"
import { cn } from "cn"
import { AlertTriangle, Check, Copy, Info, Loader2Icon, XIcon } from "lucide-react"
import { t } from "@openpassword/core";

const sdkToast = ToastPrimitive.toast
const createToaster = ToastPrimitive.createToaster

type Kind = "copy" | "success" | "error" | "info"
const ICONS = { copy: Copy, success: Check, error: AlertTriangle, info: Info }
const ICON_COLOR = { copy: "text-[#6aa1ff]", success: "text-[#3ccf7f]", error: "text-[#ff6b61]", info: "text-[#6aa1ff]" }

/**
 * Shows a short notification at the bottom of the window. `icon` picks the glyph (and errors are announced
 * right away); `action` adds a button like Undo.
 */
function toast(message: string, o: { icon?: Kind; action?: { label: string; onClick: () => unknown }; ms?: number; description?: string } = {}) {
  const kind = o.icon ?? "success"
  return sdkToast(message, {
    type: kind === "error" ? "error" : kind === "info" ? "info" : "success",
    duration: o.ms ?? (kind === "error" ? 6000 : 3000),
    description: o.description,
    data: { kind },
    action: o.action ? { label: o.action.label, onAction: () => void o.action!.onClick() } : undefined,
  })
}

toast.dismiss = sdkToast.dismiss
toast.update = sdkToast.update
toast.promise = sdkToast.promise

const toastError = (e: unknown): void => {
  toast(e instanceof Error ? e.message : String(e), { icon: "error" })
}

function ToastRegion({
  className,
  ...props
}: React.ComponentProps<typeof ToastPrimitive.ToastRegion>) {
  return (
    <ToastPrimitive.ToastRegion
      side="bottom"
      align="center"
      className={cn(
        "no-print pointer-events-none fixed inset-x-0 top-auto bottom-5 m-0 mx-auto h-(--toast-front-height) w-[min(440px,calc(100vw-2rem))] overflow-visible border-0 bg-transparent p-0 outline-none data-expanded:h-[calc(var(--toast-stack-height)+(var(--toast-count)-1)*8px)]",
        className
      )}
      {...props}
    />
  )
}

function Toast({
  className,
  ...props
}: React.ComponentProps<typeof ToastPrimitive.Toast>) {
  return (
    <ToastPrimitive.Toast
      className={cn(
        "group/toast pointer-events-auto absolute inset-x-0 bottom-0 mx-auto h-(--toast-height) w-fit max-w-full origin-bottom overflow-hidden rounded-lg bg-[var(--toast-bg)] text-[13px] text-white shadow-pop ring-1 ring-white/10 outline-none select-none focus-visible:ring-2 focus-visible:ring-accent",
        "[--y:calc(var(--toast-index)*-8px)] [translate:var(--toast-swipe-x,0px)_calc(var(--y)+var(--toast-swipe-y,0px))] [scale:calc(1-var(--toast-index)*0.05)] [z-index:calc(100-var(--toast-index))] [transition:translate_350ms_cubic-bezier(0.22,1,0.36,1),scale_350ms_cubic-bezier(0.22,1,0.36,1),opacity_200ms,height_150ms]",
        "not-data-[front]:not-data-[expanded]:h-(--toast-front-height)",
        "data-[expanded]:[--y:calc(-1*(var(--toast-offset)+var(--toast-index)*8px))] data-[expanded]:[scale:1]",
        "data-[starting-style]:transition-none data-[starting-style]:data-[front]:[--y:110%] data-[starting-style]:not-data-[front]:opacity-0 data-[ending-style]:opacity-0 data-[swiping]:transition-none",
        "motion-reduce:[transition:opacity_150ms]",
        className
      )}
      {...props}
    />
  )
}

function ToastTitle({
  className,
  ...props
}: React.ComponentProps<typeof ToastPrimitive.ToastTitle>) {
  return <ToastPrimitive.ToastTitle className={cn("min-w-0", className)} {...props} />
}

function ToastDescription({
  className,
  ...props
}: React.ComponentProps<typeof ToastPrimitive.ToastDescription>) {
  return <ToastPrimitive.ToastDescription className={cn("text-[12px] text-white/70", className)} {...props} />
}

function ToastAction({
  className,
  ...props
}: React.ComponentProps<typeof ToastPrimitive.ToastAction>) {
  return (
    <ToastPrimitive.ToastAction
      className={cn("shrink-0 cursor-default rounded px-1 font-medium text-[#6aa1ff] outline-none hover:underline focus-visible:ring-2 focus-visible:ring-[#6aa1ff] data-[pending]:opacity-60", className)}
      {...props}
    />
  )
}

function ToastClose({
  className,
  ...props
}: React.ComponentProps<typeof ToastPrimitive.ToastClose>) {
  return (
    <ToastPrimitive.ToastClose
      aria-label={t("Dismiss")}
      className={cn("shrink-0 rounded text-white/50 outline-none hover:text-white focus-visible:ring-2 focus-visible:ring-[#6aa1ff]", className)}
      {...props}
    >
      <XIcon aria-hidden="true" className="size-[13px]" />
    </ToastPrimitive.ToastClose>
  )
}

function Toaster({
  children,
  ...props
}: Omit<React.ComponentProps<typeof ToastPrimitive.ToastRegion>, "children"> & {
  children?: React.ReactNode
}) {
  return (
    <>
      {children}
      <ToastRegion maxVisible={3} aria-label={t("Notifications")} {...props}>
        {(t_) => {
          const kind = ((t_.data as { kind?: Kind } | undefined)?.kind ?? (t_.type === "error" ? "error" : t_.type === "info" ? "info" : "success")) as Kind
          const Icon = t_.type === "loading" ? Loader2Icon : ICONS[kind]
          return (
            <Toast>
              <div data-slot="toast-content" className="flex h-full items-center gap-2.5 px-3.5 py-2.5 transition-opacity duration-200 group-not-data-[front]/toast:group-not-data-[expanded]/toast:opacity-0">
                <Icon aria-hidden="true" className={cn("size-[15px] shrink-0", t_.type === "loading" ? "animate-spin text-white/70" : ICON_COLOR[kind])} />
                <div className="flex min-w-0 flex-1 flex-col">
                  <ToastTitle />
                  <ToastDescription />
                </div>
                <ToastAction />
                <ToastClose />
              </div>
            </Toast>
          )
        }}
      </ToastRegion>
    </>
  )
}

export {
  Toaster,
  Toast,
  ToastAction,
  ToastClose,
  ToastDescription,
  ToastRegion,
  ToastTitle,
  createToaster,
  toast,
  toastError,
}
