/**
 * Deleting your own account, and bringing back what was deleted (`/v1/me/deletion`, `/v1/me/deleted-orgs`). Access
 * ends at once; for 30 days signing in undoes it, then the account is erased. The same 30 days hold for a workspace,
 * which any of its owners can restore.
 */
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { useCallback, useEffect, useState } from "react";
import { longDay as day, noteDeleted, signOut } from "./auth";
import { CardPage } from "./EmailCode";
import { plural, warn } from "./kit";
import {
  type AccountDeletionView,
  deleteMyAccount,
  type DeletedWorkspace,
  type DeletionWorkspace,
  isLive,
  myDeletedWorkspaces,
  myDeletion,
  openWorkspaceAt,
  rememberOrg,
  restoreWorkspace,
} from "./live";
import { withFreshCode } from "./stepUp";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Sample data, for the console without a control plane. */
const SAMPLE: AccountDeletionView = {
  email: "you@acme.example",
  managed: false,
  undo_days: 30,
  workspaces: [
    { id: "org_sample1", name: "Acme", outcome: "left", other_members: 6, secret_count: 42 },
    { id: "org_sample2", name: "Side project", outcome: "deleted", other_members: 0, secret_count: 3 },
  ],
};

/** What stands between the user and the deletion: a workspace only they own, or one that cannot be deleted now. */
function Blocker({ w }: { w: DeletionWorkspace }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 border-t border-border py-3 first:border-t-0">
      <span className="flex flex-col">
        <span className="font-medium">{w.name}</span>
        <span className="text-muted-foreground text-sm">
          {w.outcome === "kept"
            ? w.reason
            : w.outcome === "install"
              ? "This server's workspace, and you are its only owner."
              : `You are its only owner. ${plural(w.other_members, "other user")} would lose it.`}
        </span>
      </span>
      <span className="flex flex-wrap gap-2">
        <Button variant="outline" size="sm" type="button" onClick={() => openWorkspaceAt(w.id, "#/members")}>
          Make someone an owner
        </Button>
        {w.outcome === "needs_owner" && (
          <Button variant="outline" size="sm" type="button" onClick={() => openWorkspaceAt(w.id, "#/settings/general")}>
            Delete workspace
          </Button>
        )}
      </span>
    </li>
  );
}

/** What the confirmation says about the workspaces. */
function Outcomes({ workspaces }: { workspaces: DeletionWorkspace[] }) {
  const gone = workspaces.filter((w) => w.outcome === "deleted");
  const left = workspaces.filter((w) => w.outcome === "left");
  return (
    <span className="mt-3 block max-h-44 overflow-y-auto text-left">
      {gone.length > 0 && (
        <span className="block">
          <span className="text-foreground block font-medium">Deleted with your account</span>
          {gone.map((w) => (
            <span key={w.id} className="block">
              {w.name} ({plural(w.secret_count, "secret")})
            </span>
          ))}
        </span>
      )}
      {left.length > 0 && (
        <span className="mt-2 block first:mt-0">
          <span className="text-foreground block font-medium">You leave, the others keep it</span>
          {left.map((w) => (
            <span key={w.id} className="block">
              {w.name}
            </span>
          ))}
        </span>
      )}
    </span>
  );
}

/** Delete account, the last card on User settings. */
export function DeleteAccount({ say }: { say: (note: string) => void }) {
  const live = isLive();
  const [it, setIt] = useState<AccountDeletionView | null>(live ? null : SAMPLE);
  const [failed, setFailed] = useState<string>();
  const [absent, setAbsent] = useState(false);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setFailed(undefined);
    myDeletion().then(setIt, (e: unknown) => {
      // An API older than this console has no such route.
      if ((e as { status?: number }).status === 404) setAbsent(true);
      else setFailed(message(e));
    });
  }, []);
  useEffect(() => {
    if (live) load();
  }, [live, load]);
  if (absent) return null;

  const blockers = (it?.workspaces ?? []).filter((w) => w.outcome !== "left" && w.outcome !== "deleted");
  const needsOwner = blockers.every((w) => w.outcome !== "kept");
  const confirm = it?.email ?? "delete my account";
  const remove = async () => {
    setAsking(false); // the code is asked for in a dialog of its own
    if (!live) return say("On sample data there is no account to delete");
    setBusy(true);
    try {
      const { erase_after } = await withFreshCode(() => deleteMyAccount(confirm));
      noteDeleted(erase_after);
      signOut();
    } catch (e) {
      setBusy(false);
      warn(message(e));
      load();
    }
  };

  return (
    <Card variant="panel" className="panel danger-zone block mt-4" role="region" aria-labelledby="delete-account">
      <h2 id="delete-account">Delete account</h2>
      {it?.managed ? (
        <p className="text-muted-foreground">Your company manages this account. Ask its admin to remove it.</p>
      ) : (
        <>
          <p className="text-muted-foreground">
            You are signed out everywhere and your agents stop at once. For {it?.undo_days ?? 30} days you can sign in
            to undo it. Then your account is erased for good.
          </p>
          {failed && (
            <Alert variant="destructive" className="mt-3">
              <AlertDescription>{failed}</AlertDescription>
            </Alert>
          )}
          {blockers.length > 0 && (
            <div className="mt-3">
              <h3 className="text-sm font-semibold">
                {blockers.length === 1 ? "This workspace" : "These workspaces"}{" "}
                {!needsOwner
                  ? "must be sorted out first"
                  : blockers.length === 1
                    ? "needs another owner first"
                    : "need another owner first"}
              </h3>
              <ul className="mt-1">
                {blockers.map((w) => (
                  <Blocker key={w.id} w={w} />
                ))}
              </ul>
            </div>
          )}
          <div className="mt-3">
            {failed ? (
              <Button variant="outline" type="button" onClick={load}>
                Try again
              </Button>
            ) : (
              <Button
                variant="destructive"
                type="button"
                disabled={!it || busy || blockers.length > 0}
                onClick={() => setAsking(true)}
              >
                {busy && <Spinner />}
                Delete account
              </Button>
            )}
          </div>
        </>
      )}
      <ConfirmDialog
        danger
        open={asking}
        onClose={() => setAsking(false)}
        onConfirm={() => void remove()}
        title="Delete your account?"
        confirmLabel="Delete account"
        confirmText={confirm}
      >
        You lose access at once, on every device. Export any secrets you still need first, with{" "}
        <code className="whitespace-nowrap">smith export --workspace</code>.
        {it && it.workspaces.length > 0 && <Outcomes workspaces={it.workspaces} />}
      </ConfirmDialog>
    </Card>
  );
}

/** The rows of workspaces that can still come back, each with its Restore button. */
export function DeletedWorkspaceList({
  items,
  restore,
}: {
  items: DeletedWorkspace[];
  /** Restores it and opens it. Rejects with a message to show. */
  restore: (w: DeletedWorkspace) => Promise<void>;
}) {
  const [busy, setBusy] = useState<string>();
  const [failed, setFailed] = useState<string>();
  return (
    <>
      <ul className="w-full text-left">
        {items.map((w) => (
          <li
            key={w.id}
            className="flex items-center justify-between gap-3 border-t border-border py-3 first:border-t-0"
          >
            <span className="flex min-w-0 flex-col">
              <span className="truncate font-medium">{w.name}</span>
              <span className="text-muted-foreground text-sm">Erased on {day(w.erase_after)}</span>
            </span>
            <Button
              variant="outline"
              size="sm"
              type="button"
              aria-label={`Restore ${w.name}`}
              disabled={busy !== undefined}
              onClick={() => {
                setBusy(w.id);
                setFailed(undefined);
                restore(w).catch((e: unknown) => {
                  setBusy(undefined);
                  setFailed(message(e));
                });
              }}
            >
              {busy === w.id && <Spinner />}
              Restore
            </Button>
          </li>
        ))}
      </ul>
      {failed && (
        <Alert variant="destructive" className="text-left">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
    </>
  );
}

/** Deleted workspaces, on User settings: only when there is one the user can restore. */
export function DeletedWorkspaces() {
  const [items, setItems] = useState<DeletedWorkspace[]>([]);
  useEffect(() => {
    // Extra: a failure here leaves the card out, and the email about the deletion still says what to do.
    if (isLive()) myDeletedWorkspaces().then(setItems, () => undefined);
  }, []);
  if (items.length === 0) return null;
  return (
    <Card variant="panel" className="panel block mb-4" role="region" aria-labelledby="deleted-workspaces">
      <h2 id="deleted-workspaces">Deleted workspaces</h2>
      <p className="text-muted-foreground">
        Restoring one brings back its secrets, users and agents. Invites sent before it was deleted stay revoked.
      </p>
      <div className="mt-2">
        <DeletedWorkspaceList
          items={items}
          restore={async (w) => {
            await withFreshCode(() => restoreWorkspace(w.id));
            rememberOrg(w.id);
            location.hash = "#/home";
            location.reload();
          }}
        />
      </div>
    </Card>
  );
}

/** Instead of the console, for a user who signs in while their account waits to be erased. */
export function KeepAccountPage({
  read,
  keep,
  signOut: leave,
}: {
  read: () => Promise<AccountDeletionView>;
  /** Undoes the deletion and opens the console. Rejects with a message to show. */
  keep: () => Promise<void>;
  signOut: () => void;
}) {
  const [at, setAt] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string>();
  useEffect(() => {
    read().then(
      (d) => setAt(d.erase_after),
      () => undefined, // the page says what matters without the date
    );
    // Read once when the page opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <CardPage
      title="Your account is deleted"
      lede={
        at
          ? `It is erased for good on ${day(at)}. Until then you can keep it.`
          : "It is erased for good 30 days after you deleted it. Until then you can keep it."
      }
    >
      <p className="text-muted-foreground m-0 text-sm">
        Keeping it brings back your account and the workspaces deleted with it. To return to a workspace you left, ask
        for a new invite.
      </p>
      {failed && (
        <Alert variant="destructive" className="text-left">
          <AlertTitle>Your account was not restored</AlertTitle>
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
      <Button
        size="lg"
        className="w-full"
        type="button"
        disabled={busy}
        onClick={() => {
          setBusy(true);
          setFailed(undefined);
          keep().catch((e: unknown) => {
            setBusy(false);
            setFailed(message(e));
          });
        }}
      >
        {busy && <Spinner />}
        Keep my account
      </Button>
      <Button size="lg" variant="ghost" className="w-full" type="button" onClick={leave}>
        Sign out
      </Button>
    </CardPage>
  );
}
