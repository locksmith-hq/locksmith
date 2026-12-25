/**
 * Between sign-in and the console, for a user who is in no workspace yet (decision WA-2: a user who was invited, or
 * signed in through a workspace's single sign-on, gets none of their own; so does one who deleted their only one).
 * They create one here, or open the invite link they were sent.
 */
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { useState } from "react";
import { DeletedWorkspaceList } from "./AccountDeletion";
import { CardPage, type CodeApi } from "./EmailCode";
import type { DeletedWorkspace } from "./live";
import { StepUpDialog } from "./stepUp";

export function FirstWorkspacePage({
  suggested,
  create,
  deleted = [],
  restore,
  codes,
  signOut,
}: {
  /** The name to start from ("Tomer's workspace"); the user may change it. */
  suggested: string;
  /** Creates the workspace and opens it. Rejects with a message to show. */
  create: (name: string) => Promise<void>;
  /** Workspaces the user deleted and can still bring back. */
  deleted?: DeletedWorkspace[];
  /** Restores one and opens it. Rejects with a message to show. */
  restore?: (w: DeletedWorkspace) => Promise<void>;
  /** The code restoring asks for. */
  codes?: CodeApi;
  signOut: () => void;
}) {
  const [name, setName] = useState(suggested);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string>();
  const submit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const next = name.trim();
    if (!next) return;
    setBusy(true);
    setFailure(undefined);
    create(next).catch((err: unknown) => {
      setBusy(false);
      setFailure(err instanceof Error ? err.message : "The workspace could not be created. Try again.");
    });
  };
  return (
    <CardPage
      title="Create your workspace"
      lede="A workspace holds your projects, secrets and agents, and the users you invite. If someone invited you, open the link in their email instead."
    >
      <form className="flex w-full flex-col gap-3 text-left" onSubmit={submit}>
        <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
          <span>
            Workspace name
            <RequiredMark />
          </span>
          <Input
            required
            autoFocus
            value={name}
            maxLength={100}
            autoComplete="organization"
            onChange={(e) => setName(e.target.value)}
          />
        </Label>
        {failure && (
          <Alert variant="destructive">
            <AlertDescription>{failure}</AlertDescription>
          </Alert>
        )}
        <Button size="lg" type="submit" className="w-full" disabled={busy || !name.trim()}>
          {busy && <Spinner />}
          Create workspace
        </Button>
        <Button size="lg" type="button" variant="ghost" className="w-full" onClick={signOut}>
          Sign out
        </Button>
      </form>
      {deleted.length > 0 && restore && (
        <section className="w-full border-t border-border pt-4 text-left" aria-labelledby="restore-workspace">
          <h2 id="restore-workspace" className="text-sm font-semibold">
            Restore a deleted workspace
          </h2>
          <DeletedWorkspaceList items={deleted} restore={restore} />
        </section>
      )}
      {codes && <StepUpDialog api={codes} />}
    </CardPage>
  );
}

/** "Tomer's workspace" from `tomer.levi@acme.example`, as the API names a first workspace; "My workspace" without. */
export function suggestedWorkspaceName(email: string | undefined): string {
  const local = email?.split("@")[0] ?? "";
  const first = local.split(/[^\p{L}]+/u).find((part) => [...part].length >= 2);
  if (!first || [...first].length > 40) return "My workspace";
  const lower = first.toLowerCase();
  return `${lower[0]!.toUpperCase()}${lower.slice(1)}'s workspace`;
}
