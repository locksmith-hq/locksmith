// A form in the console opens in a centred modal; the right-side panel (Sheet) is for reading data, not for forms
// (AGENTS.md, UI rules). These are thin parts over the kit's Dialog: a header that stays put, a body that scrolls when
// the form is taller than the window, and the kit's footer.
import { Dialog, DialogContent } from "@locksmith-hq/ui/dialog";
import { cn } from "cn";
import type { ReactNode } from "react";

export {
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
  className?: string;
  children: ReactNode;
}) {
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        size={wide ? "wide" : "default"}
        aria-label={label}
        showCloseButton={!locked}
        onEscapeKeyDown={locked ? (e) => e.preventDefault() : undefined}
        onInteractOutside={locked ? (e) => e.preventDefault() : undefined}
        className={cn("max-h-[calc(100dvh-32px)] grid-rows-[auto_minmax(0,1fr)_auto]", className)}
      >
        {children}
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
