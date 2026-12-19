// Share a connection with other projects of the workspace: their syncs use its sign-in, while the connection stays in
// its own project, whose managers alone change or remove it. A project whose syncs still use it cannot be taken off.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import type { Connection } from "@locksmith/control-plane-client";
import { useState, type FormEvent } from "react";
import { send } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

export function ShareConnection({
  connection,
  home,
  shared,
  projects,
  onClose,
  onShared,
}: {
  connection: Connection;
  /** The connection's own project, by the console's name. */
  home: string;
  /** The projects it is shared with now, by name. */
  shared: string[];
  /** The projects the viewer manages, by name: the ones they may add or take off. */
  projects: string[];
  onClose: () => void;
  onShared: (c: Connection) => void;
}) {
  const choices = projects.filter((p) => p !== home);
  // A project the viewer does not manage stays on the list as it is: only its managers could take it off.
  const kept = shared.filter((p) => !choices.includes(p));
  const [picked, setPicked] = useState<string[]>(shared.filter((p) => choices.includes(p)));
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    send((r) => r.shareConnection(connection.id, [...kept, ...picked]))
      .then(
        (c) => c && onShared(c),
        (err: Error) => setError(err.message),
      )
      .finally(() => setSaving(false));
  };

  return (
    <Modal onClose={onClose} label={`Share ${connection.name}`}>
      <form onSubmit={submit} aria-label={`Share ${connection.name}`} className="contents">
        <ModalHeader>
          <ModalTitle>Share {connection.name}</ModalTitle>
          <ModalDescription>
            The syncs of the projects you pick can use this connection. It stays in {home}, and only {home}'s admins
            change or remove it.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-2">
          {choices.length === 0 ? (
            <p className="m-0 text-sm text-muted-foreground">You manage no other project to share it with.</p>
          ) : (
            choices.map((p) => (
              <label key={p} className="inline-flex items-center gap-2 text-sm">
                <Checkbox
                  aria-label={p}
                  checked={picked.includes(p)}
                  onCheckedChange={(on) => setPicked((xs) => (on === true ? [...xs, p] : xs.filter((x) => x !== p)))}
                />
                {p}
              </label>
            ))
          )}
          {kept.length > 0 && <p className="m-0 text-xs text-muted-foreground">Also shared with {kept.join(", ")}.</p>}
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={saving || choices.length === 0}>
            {saving ? "Saving…" : "Save"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
