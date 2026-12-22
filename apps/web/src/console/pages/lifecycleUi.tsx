// Rollback confirmation for the History page.
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { plural } from "../kit";
import { later, stamp, type Entry, type P } from "./lifecycleStore";

/** Confirmation before a rollback: says exactly what is undone. Nobody sees a value. */
export function RollbackAsk({
  s,
  e,
  onApply,
  onCancel,
}: {
  s: P;
  e: Entry;
  onApply: () => void;
  onCancel: () => void;
}) {
  const undo = later(s, e);
  return (
    <ConfirmDialog
      open
      danger
      onClose={onCancel}
      onConfirm={onApply}
      title={`Roll back ${e.name} in ${e.env}?`}
      confirmLabel={`Roll back ${e.name}`}
    >
      This sets {e.name} back to how it was on {stamp(e.at)}. It undoes {plural(undo.length, "later change")}:{" "}
      {undo.map((u) => `${u.act.toLowerCase()} (${u.note})`).join("; ")}. The current value is kept as a new version, so
      you can roll forward again. Nobody sees any value.
    </ConfirmDialog>
  );
}
