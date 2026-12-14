"use client";
import { useRef, useState, type ReactNode } from "react";
import { create } from "zustand";
import { ArrowLeft, X } from "lucide-react";
import { Button as ShadButton } from "./button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from "./dialog";
import { Button, Input } from "./index";
import { t } from "@openpassword/core";

const FOCUS_FIRST = "[autofocus], [data-autofocus], input:not([type=hidden]):not([disabled]):not([aria-hidden]), textarea:not([disabled]), select:not([disabled])";

/** A modal dialog with the app's title bar (optional Back, title, Close) and an optional footer. */
export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  width = 520,
  onBack,
  bare,
  className,
  dismissable = true,
  description,
}: {
  open: boolean;
  onClose: () => void;
  title?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
  onBack?: () => void;
  bare?: boolean;
  className?: string;
  dismissable?: boolean;
  /** screen-reader description when the dialog has no visible one */
  description?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()} dismissible={dismissable}>
      <DialogContent
        ref={ref}
        showCloseButton={false}
        style={{ maxWidth: width }}
        initialFocus={() => ref.current?.querySelector<HTMLElement>(FOCUS_FIRST) ?? ref.current}
        className={className}
      >
        {!bare ? (
          <div className="relative flex h-12 shrink-0 items-center justify-center border-b border-line px-12">
            {onBack && (
              <ShadButton variant="ghost" size="icon-sm" aria-label={t("Back")} onClick={onBack} className="absolute left-3">
                <ArrowLeft className="size-[18px]" />
              </ShadButton>
            )}
            <DialogTitle className="truncate">{title}</DialogTitle>
            {dismissable && (
              <DialogClose render={<ShadButton variant="ghost" size="icon-sm" className="absolute right-3" />} aria-label={t("Close")}>
                <X className="size-[18px]" />
              </DialogClose>
            )}
          </div>
        ) : (
          title && typeof title === "string" && <DialogTitle className="sr-only">{title}</DialogTitle>
        )}
        {description && <DialogDescription className="sr-only">{description}</DialogDescription>}
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain">{children}</div>
        {footer && <div className="flex shrink-0 items-center justify-end gap-2 border-t border-line bg-menu px-4 py-3">{footer}</div>}
      </DialogContent>
    </Dialog>
  );
}

// ───────────────────────────── promise-based dialogs ─────────────────────────────

interface DialogReq {
  kind: "confirm" | "prompt";
  title: string;
  message?: ReactNode;
  confirmLabel?: string;
  danger?: boolean;
  placeholder?: string;
  initial?: string;
  inputType?: string;
  resolve: (v: string | boolean | null) => void;
}

const useDialog = create<{ req: DialogReq | null }>(() => ({ req: null }));

export function confirmDialog(o: Omit<DialogReq, "kind" | "resolve">): Promise<boolean> {
  return new Promise((resolve) => useDialog.setState({ req: { ...o, kind: "confirm", resolve: (v) => resolve(v === true) } }));
}

export function promptDialog(o: Omit<DialogReq, "kind" | "resolve">): Promise<string | null> {
  return new Promise((resolve) => useDialog.setState({ req: { ...o, kind: "prompt", resolve: (v) => resolve(typeof v === "string" ? v : null) } }));
}

export function DialogHost() {
  const req = useDialog((s) => s.req);
  const [value, setValue] = useState("");
  // the last request stays rendered while the dialog animates out
  const [shown, setShown] = useState<DialogReq | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  if (req && req !== shown) {
    setShown(req);
    setValue(req.initial ?? "");
  }
  const done = (v: string | boolean | null) => {
    if (!req) return;
    useDialog.setState({ req: null });
    req.resolve(v);
  };
  const r = req ?? shown;
  return (
    <Dialog open={!!req} onOpenChange={(o) => !o && done(null)} onOpenChangeComplete={(o) => !o && setShown(null)}>
      {r && (
        <DialogContent
          ref={ref}
          showCloseButton={false}
          style={{ maxWidth: 420 }}
          initialFocus={() => ref.current?.querySelector<HTMLElement>(r.kind === "prompt" ? "input" : "[data-autofocus]") ?? ref.current}
        >
          <form
            className="p-5"
            onSubmit={(e) => {
              e.preventDefault();
              done(r.kind === "prompt" ? value : true);
            }}
          >
            <DialogTitle className="text-[16px]">{r.title}</DialogTitle>
            {r.message ? (
              <DialogDescription render={<div />} className="mt-2">
                {r.message}
              </DialogDescription>
            ) : null}
            {r.kind === "prompt" && (
              <Input className="mt-4" type={r.inputType ?? "text"} value={value} placeholder={r.placeholder} aria-label={r.title} onChange={(e) => setValue(e.target.value)} />
            )}
            <div className="mt-5 flex justify-end gap-2">
              <Button type="button" onClick={() => done(null)}>
                {t("Cancel")}
              </Button>
              <Button
                type="submit"
                variant={r.danger ? "danger" : "primary"}
                data-autofocus={r.kind === "confirm" ? "" : undefined}
                disabled={r.kind === "prompt" && !value.trim()}
              >
                {r.confirmLabel ?? "OK"}
              </Button>
            </div>
          </form>
        </DialogContent>
      )}
    </Dialog>
  );
}
