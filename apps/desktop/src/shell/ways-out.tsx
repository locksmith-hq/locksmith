// The ways out of a page that keeps the user from their workspace.
import { useEffect, useState, type ComponentProps } from "react";
import { unwrap } from "@locksmith/sdk";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { api, chooseWorkspace, messageOf, signOut, type Session } from "../lib/bridge";

type SignOutProps = Pick<ComponentProps<typeof Button>, "variant" | "size" | "className"> & {
  /** Why it failed; empty when it is tried again. */
  onFail: (why: string) => void;
};

export function SignOut({ onFail, ...button }: SignOutProps) {
  const leave = () => {
    onFail("");
    signOut().catch((e: unknown) => onFail(messageOf(e)));
  };
  return (
    <Button type="button" {...button} onClick={leave}>
      Sign out
    </Button>
  );
}

/** The user's workspaces but the one that keeps them out. None when the server refuses the list too. */
export function Others({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const { workspace } = session;
  const [others, setOthers] = useState<{ id: string; name: string }[]>([]);
  const [failed, setFailed] = useState("");
  useEffect(() => {
    if (!workspace) return;
    api
      .GET("/v1/orgs", { params: { query: { limit: 100 } } })
      .then((r) => setOthers(unwrap(r).items.filter((w) => w.id !== workspace)))
      .catch(() => setOthers([]));
  }, [workspace]);
  if (!others.length) return null;
  return (
    <section className="w-full" aria-label="Your other workspaces">
      <h2 className="mb-2.5 text-sm font-semibold">Your other workspaces</h2>
      <div className="flex max-h-40 flex-col gap-2.5 overflow-y-auto">
        {others.map((w) => (
          <Button
            key={w.id}
            type="button"
            variant="outline"
            className="w-full shrink-0"
            onClick={() => {
              setFailed("");
              chooseWorkspace(w.id).then(onSession, (e: unknown) => setFailed(messageOf(e)));
            }}
          >
            <span className="truncate">Open {w.name}</span>
          </Button>
        ))}
      </div>
      {failed && (
        <Alert variant="destructive" className="mt-2.5 text-left">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
    </section>
  );
}
