import { useCallback, useEffect, useState } from "react";
import { unwrap } from "@locksmith/sdk";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { api, chooseWorkspace, messageOf, type Session } from "../lib/bridge";
import { useRead } from "../lib/read";

const read = async () => unwrap(await api.GET("/v1/orgs", { params: { query: { limit: 100 } } })).items;

interface Props {
  session: Session;
  onDone: (s: Session) => void;
}

/** Picks the workspace for a new sign-in: the first one, which the sidebar can change. Nothing to ask. */
export function FirstWorkspace({ onDone }: { onDone: Props["onDone"] }) {
  const { data, error, again } = useRead(read, []);
  const [failed, setFailed] = useState("");
  const first = data?.[0]?.id;
  const choose = useCallback(() => {
    if (!first) return;
    setFailed("");
    chooseWorkspace(first).then(onDone, (e: unknown) => setFailed(messageOf(e)));
  }, [first, onDone]);
  useEffect(choose, [choose]);

  const problem = failed || error;
  if (problem || (data && !first)) {
    return (
      <main className="grid h-svh place-items-center p-6">
        <EmptyState
          className="w-full max-w-md"
          kind="error"
          title={problem ? "Your workspace did not open" : "No workspace"}
          action={
            <Button type="button" onClick={failed ? choose : again}>
              Try again
            </Button>
          }
        >
          {problem || "Create a workspace in the console, or ask to be invited to one."}
        </EmptyState>
      </main>
    );
  }
  return <Loader fill label="Loading your workspace" />;
}

/** The workspace shown, in the sidebar: a name, or a choice when the user has several. */
export function WorkspaceSwitcher({ session, onDone }: Props) {
  const { data } = useRead(read, []);
  const [failed, setFailed] = useState("");
  const lost = data && !data.some((w) => w.id === session.workspace);
  useEffect(() => {
    // The user left it, or it is gone: open one they still have.
    if (lost) onDone({ ...session, workspace: null });
  }, [lost, onDone, session]);
  if (!data || lost) return null;
  if (data.length < 2) return <span className="truncate px-2 text-sm text-muted-foreground">{data[0]?.name}</span>;
  const choose = (id: string) => {
    setFailed("");
    chooseWorkspace(id).then(onDone, (e: unknown) => setFailed(messageOf(e)));
  };
  return (
    <>
      <Select value={session.workspace ?? ""} onValueChange={choose}>
        <SelectTrigger className="w-full" aria-label="Workspace">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {data.map((w) => (
            <SelectItem key={w.id} value={w.id}>
              {w.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {failed && (
        <p role="alert" className="px-2 text-xs text-(--destructive-text)">
          {failed}
        </p>
      )}
    </>
  );
}
