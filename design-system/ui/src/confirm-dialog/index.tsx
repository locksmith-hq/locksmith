import { useEffect, useId, useState } from "react";
import type { MouseEvent, ReactNode } from "react";
import { TriangleAlert } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "../alert-dialog";
import { Input } from "../input";
import { Spinner } from "../spinner";
import { Label, RequiredMark } from "../label";
import { useLabels } from "../labels";

export interface ConfirmDialogProps {
  /** Whether it is shown. The component is controlled: the parent holds this state. */
  open: boolean;
  /** Called when it should close: on Escape, Cancel, or after confirming. */
  onClose: () => void;
  /**
   * Called when the person confirms. `onClose` is called right after. When it returns a promise, the dialog stays open
   * while it runs, with a spinner on the confirm button and both buttons off, and closes when it resolves. A rejected
   * promise leaves the dialog open, so the person can try again or cancel; show its error yourself.
   */
  onConfirm: () => void | Promise<unknown>;
  /** The question, naming the thing: "Revoke deploy-bot's grant?" */
  title: string;
  /** What will happen, and whether it can be undone. */
  children?: ReactNode;
  /**
   * Text of the confirm button. Name the action, not "OK".
   * @default "Confirm"
   */
  confirmLabel?: string;
  /** Makes the confirm button red and shows a red warning icon beside the question, for actions that cannot be undone. */
  danger?: boolean;
  /** A phrase the person must type before the confirm button works, such as the name of the thing being deleted. */
  confirmText?: string;
}

// shadcn's AlertDialog, with the one thing it lacks: for the worst actions the person types a phrase first.
export function ConfirmDialog(p: ConfirmDialogProps) {
  const t = useLabels();
  const id = useId();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!p.open) {
      setTyped("");
      setBusy(false);
    }
  }, [p.open]);
  const confirm = (e: MouseEvent) => {
    const done = p.onConfirm();
    if (!(done instanceof Promise)) return;
    // Radix closes on Action; a running confirm keeps it open until the work is done.
    e.preventDefault();
    setBusy(true);
    done.then(
      () => {
        setBusy(false);
        p.onClose();
      },
      () => setBusy(false),
    );
  };
  return (
    <AlertDialog open={p.open} onOpenChange={(open) => !open && !busy && p.onClose()}>
      <AlertDialogContent
        data-slot="confirm-dialog"
        aria-busy={busy || undefined}
        // with a word to type, the field gets focus, not Cancel
        onOpenAutoFocus={(e) => {
          if (!p.confirmText) return;
          e.preventDefault();
          document.getElementById(id)?.focus();
        }}
      >
        <AlertDialogHeader icon={p.danger ? <TriangleAlert /> : undefined} iconTone="danger">
          <AlertDialogTitle>{p.title}</AlertDialogTitle>
          {p.children ? <AlertDialogDescription>{p.children}</AlertDialogDescription> : null}
        </AlertDialogHeader>
        {p.confirmText ? (
          <div className="flex flex-col gap-1.5">
            {/* One block of text, not Label's row, so a long phrase such as an email wraps inside the sentence. */}
            <Label htmlFor={id} className="block wrap-anywhere">
              Type <span className="font-mono">{p.confirmText}</span> to confirm
              <RequiredMark />
            </Label>
            <Input
              id={id}
              aria-required
              className="font-mono"
              autoComplete="off"
              spellCheck={false}
              value={typed}
              readOnly={busy}
              onChange={(e) => setTyped(e.target.value)}
            />
          </div>
        ) : null}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t.cancel}</AlertDialogCancel>
          <AlertDialogAction
            variant={p.danger ? "destructive" : "default"}
            disabled={busy || (!!p.confirmText && typed !== p.confirmText)}
            onClick={confirm}
          >
            {busy ? <Spinner /> : null}
            {p.confirmLabel || "Confirm"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
