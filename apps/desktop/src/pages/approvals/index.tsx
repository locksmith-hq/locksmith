// Approvals: what agents asked to do that waits for the user's yes, the newest first. The open request stays put until the
// user opens another: a new one, or one answered elsewhere, never slips under a click meant for this one.
import { useState } from "react";
import { unwrap } from "@locksmith/sdk";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { api } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { Answer } from "./Answer";
import { title, type Approval } from "./words";

export const read = async () =>
  unwrap(await api.GET("/v1/agent-approvals", { params: { query: { state: "open", limit: 100 } } })).items;

export const useCount = (): number | undefined => useRead(read, ["approvals"]).data?.length;

export function Page() {
  const { data, error, again } = useRead(read, ["approvals"]);
  const [picked, setPicked] = useState<Approval>();
  /** An answer is on its way, or the system is asking about the open request: no other can take its place until then. */
  const [busy, setBusy] = useState(false);
  if (!data) {
    return error ? (
      <EmptyState
        kind="error"
        title="Approvals could not be read"
        action={
          <Button type="button" onClick={again}>
            Try again
          </Button>
        }
      >
        {error}
      </EmptyState>
    ) : (
      <Loader fill label="Loading approvals" />
    );
  }
  if (!picked && data[0]) setPicked(data[0]);
  if (!picked) {
    return (
      <EmptyState title="Nothing is waiting for you">
        When an agent asks to do something that needs your yes, it shows here.
      </EmptyState>
    );
  }
  return (
    <div className="grid grid-cols-[minmax(0,280px)_minmax(0,1fr)] items-start gap-5">
      <ul aria-label="Waiting" className="grid gap-1.5">
        {data.map((a) => (
          <li key={a.id}>
            <button
              type="button"
              aria-current={a.id === picked.id ? "true" : undefined}
              disabled={busy}
              className="grid w-full cursor-pointer disabled:cursor-default disabled:opacity-60 grid-cols-[auto_minmax(0,1fr)] items-center gap-x-3 rounded-lg border border-border bg-card px-3 py-2.5 text-left aria-[current=true]:border-primary"
              onClick={() => setPicked(a)}
            >
              <AgentLogo name={a.agent_name} type={a.requested_by ? "person" : "agent_identity"} size={28} />
              <span className="grid">
                <span className="truncate text-sm font-semibold">{a.agent_name}</span>
                <span className="truncate text-xs text-muted-foreground">{title(a)}</span>
              </span>
            </button>
          </li>
        ))}
        {!data.length && <li className="text-sm text-muted-foreground">Nothing else is waiting for you.</li>}
      </ul>
      <Card className="grid gap-5 p-5">
        <Answer
          key={picked.id}
          approval={picked}
          waits={data.some((a) => a.id === picked.id)}
          onBusy={setBusy}
          onDone={again}
        />
      </Card>
    </div>
  );
}
