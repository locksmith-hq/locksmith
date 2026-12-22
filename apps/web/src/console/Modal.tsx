// A form in the console opens in a centred modal; the right-side panel (Sheet) is for reading data, not for forms
// (AGENTS.md, UI rules). These are thin parts over the kit's Dialog: a header that stays put, a body that scrolls when
// the form is taller than the window, and the kit's footer.
import { Dialog, DialogContent } from "@locksmith-hq/ui/dialog";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { cn } from "cn";
import { useState, type ReactNode } from "react";

export {
  /** Wraps a Cancel button (`asChild`): it closes like Escape does, so an `unsaved` modal asks first. */
  DialogClose as ModalClose,
  DialogDescription as ModalDescription,
  DialogFooter as ModalFooter,
  DialogHeader as ModalHeader,
  DialogTitle as ModalTitle,
} from "@locksmith-hq/ui/dialog";

/** An open modal. Closing it (Escape, the close button, a click outside) calls `onClose`. */
export function Modal({
  onClose,
  wide = false,
  label,
  locked = false,
  unsaved = false,
  className,
  children,
}: {
  onClose: () => void;
  /** 640px instead of 440px: for a form with a list or several sections. */
  wide?: boolean;
  /** The modal's name for screen readers when its title is not plain text. */
  label?: string;
  /**
   * Closes only through its own buttons: no close button, Escape or click outside. For what is shown once, such as
   * an access key, so a stray click cannot lose it.
   */
  locked?: boolean;
  /** Something was filled in: Escape, the close button, `ModalClose` and a click outside ask before it is thrown away. */
  unsaved?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const [asking, setAsking] = useState(false);
  return (
    <Dialog open onOpenChange={(o) => !o && (unsaved ? setAsking(true) : onClose())}>
      <DialogContent
        size={wide ? "wide" : "default"}
        aria-label={label}
        showCloseButton={!locked}
        onEscapeKeyDown={locked ? (e) => e.preventDefault() : undefined}
        onInteractOutside={locked ? (e) => e.preventDefault() : undefined}
        className={cn("max-h-[calc(100dvh-32px)] grid-rows-[auto_minmax(0,1fr)_auto]", className)}
      >
        {children}
        <ConfirmDialog
          open={asking}
          onClose={() => setAsking(false)}
          onConfirm={onClose}
          title="Close without saving?"
          confirmLabel="Discard"
        >
          What you filled in is lost.
        </ConfirmDialog>
      </DialogContent>
    </Dialog>
  );
}

/** The part of a modal that scrolls: the form's fields. */
export function ModalBody({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <div
      data-slot="modal-body"
      className={cn("-mx-5 min-h-0 overflow-x-hidden overflow-y-auto px-5 pt-4 pb-1", className)}
    >
      {children}
    </div>
  );
}
