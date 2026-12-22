// Share a connection with other projects of the workspace: their syncs use its sign-in, while the connection stays in
// its own project, whose managers alone change or remove it. A project whose syncs still use it cannot be taken off.
// A workspace owner or admin can also open it to every project, those made later included, or close it again.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Switch } from "@locksmith-hq/ui/switch";
import type { Connection } from "@locksmith/control-plane-client";
import { useState, type FormEvent } from "react";
import { companyIcon } from "./AddConnection";
import { projectNameOf, send } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

export function ShareConnection({
  connection,
  home,
  shared,
  projects,
  workspace = false,
  onClose,
  onShared,
}: {
  connection: Connection;
  /** The connection's own project, by the console's name; none for one that belongs to the workspace. */
  home?: string;
  /** The API ids of the projects it is shared with now. */
  shared: string[];
  /** The projects the viewer manages, by name: the ones they may add or take off. */
  projects: string[];
  /** The viewer is a workspace owner or admin, who may open it to every project. */
  workspace?: boolean;
  onClose: () => void;
  onShared: (c: Connection) => void;
}) {
  const choices = projects.filter((p) => p !== home);
  const named = shared.map((id) => ({ id, name: projectNameOf(id) }));
  // A project the viewer does not manage, or that this console does not know by name, stays on the list as it is:
  // only its managers could take it off. It is sent back by its id.
  const kept = named.filter((s) => !s.name || !choices.includes(s.name));
  const [picked, setPicked] = useState<string[]>(
    named.flatMap((s) => (s.name && choices.includes(s.name) ? [s.name] : [])),
  );
  const [every, setEvery] = useState(connection.all_projects);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    send((r) =>
      r.shareConnection(
        connection.id,
        picked,
        kept.map((k) => k.id),
        every === connection.all_projects ? undefined : every,
      ),
    )
      .then(
        (c) => c && onShared(c),
        (err: Error) => setError(err.message),
      )
      .finally(() => setSaving(false));
  };

  return (
    <Modal onClose={onClose} label={`Share ${connection.name}`}>
      <form onSubmit={submit} aria-label={`Share ${connection.name}`} className="contents">
        <ModalHeader icon={companyIcon(connection.provider)}>
          <ModalTitle>Share {connection.name}</ModalTitle>
          <ModalDescription>
            The syncs of the projects you pick can use this connection.{" "}
            {home
              ? `It stays in ${home}, and only ${home}'s admins change or remove it.`
              : "It belongs to the workspace: only owners and admins change or remove it."}
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-2">
          {workspace && (
            <label className="inline-flex items-center gap-2 text-sm font-medium">
              <Switch aria-label="Every project" checked={every} onCheckedChange={setEvery} />
              Every project, including new ones
            </label>
          )}
          {every ? null : choices.length === 0 ? (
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
          {kept.length > 0 && (
            <p className="m-0 text-xs text-muted-foreground">
              Also shared with {kept.map((k) => k.name ?? "a project you cannot open").join(", ")}.
            </p>
          )}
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
          <Button type="submit" disabled={saving || (choices.length === 0 && !workspace)}>
            {saving ? "Saving…" : "Save"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
