// Opening a temporary file that is still there and taking the secret out of it, from the list and from the page of one.
import { useState } from "react";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { messageOf } from "../../lib/bridge";
import { open, pathOf, secretOf, takeOut, type Saved } from "./saved";

/** `again` reads the list again, also after a failure: the file may be gone by now. */
export function useFile(again: () => void) {
  const [removing, setRemoving] = useState<Saved>();
  const [failed, setFailed] = useState<string>();
  const run = async (what: Promise<void>) => {
    setFailed(undefined);
    try {
      await what;
    } catch (e) {
      setFailed(messageOf(e));
    }
    again();
  };
  const dialog = (
    <ConfirmDialog
      open={removing !== undefined}
      onClose={() => setRemoving(undefined)}
      onConfirm={() => run(takeOut(removing!.key))}
      title={removing ? `Remove ${secretOf(removing)} from ${pathOf(removing.path)}?` : ""}
      confirmLabel="Remove secret"
      danger
    >
      It is deleted from this file for good and Locksmith keeps no copy, so save it first if you still need it.
      {removing?.from && ` The one in ${pathOf(removing.from)} stays.`} The rest of the file stays as it is. Programs
      that read the secret from this file stop working.
    </ConfirmDialog>
  );
  return { open: (s: Saved) => void run(open(s.key)), remove: setRemoving, failed, setFailed, dialog };
}
