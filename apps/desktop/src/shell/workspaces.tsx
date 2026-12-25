import { useEffect, useState } from "react";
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
export function FirstWorkspace({ onDone }: Props) {
  const { data, error, again } = useRead(read, []);
  const [failed, setFailed] = useState("");
  const first = data?.[0]?.id;
  useEffect(() => {
    if (first) chooseWorkspace(first).then(onDone, (e: unknown) => setFailed(messageOf(e)));
  }, [first, onDone]);

  const problem = failed || error;
  if (problem || (data && !first)) {
    return (
      <main className="grid h-svh place-items-center p-6">
        <EmptyState
          className="w-full max-w-md"
          kind="error"
          title={problem ? "Your workspaces did not load" : "No workspace"}
          action={
            <Button type="button" onClick={again}>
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
  if (!data) return null;
  if (data.length < 2) return <span className="truncate px-2 text-sm text-muted-foreground">{data[0]?.name}</span>;
  return (
    <Select value={session.workspace ?? ""} onValueChange={(id) => void chooseWorkspace(id).then(onDone)}>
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
  );
}
