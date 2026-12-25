import { useState } from "react";
import { unwrap, type components } from "@locksmith/sdk";
import { agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { SessionCard } from "@locksmith-hq/ui/session-card";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { api, messageOf } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { actionsOf, type Action } from "./actions";

type Session = components["schemas"]["AgentSession"];

/** The most sessions listed; older ones are in the console. */
const SHOWN = 50;

/** The sessions of the user's own agents: an owner or admin may read everyone's, and those belong in the console. */
async function mySessions(): Promise<Session[]> {
  const [me, agents, sessions] = await Promise.all([
    api.GET("/v1/me").then(unwrap),
    api.GET("/v1/agents", { params: { query: { limit: 100 } } }).then(unwrap),
    api.GET("/v1/agent-sessions").then(unwrap),
  ]);
  const mine = new Set(agents.items.filter((a) => a.owner_user_id === me.user_id).map((a) => a.id));
  const live = (s: Session) => (s.state === "live" ? 1 : 0);
  return sessions.items
    .filter((s) => mine.has(s.agent_id))
    .sort((a, b) => live(b) - live(a) || Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at))
    .slice(0, SHOWN);
}

export function useCount(): number | undefined {
  return useRead(mySessions, ["sessions"]).data?.filter((s) => s.state === "live").length;
}

async function actions(session: string): Promise<Action[]> {
  const [events, secrets] = await Promise.all([
    api.GET("/v1/audit/events", { params: { query: { session, limit: 200 } } }).then(unwrap),
    // Only for the names; the actions are worth showing without them.
    api
      .GET("/v1/secrets")
      .then(unwrap)
      .catch(() => ({ items: [] })),
  ]);
  return actionsOf(events.items, new Map(secrets.items.map((s) => [s.id, s.name])));
}

const Failed = ({ error }: { error: string }) => (
  <Alert variant="destructive" className="mb-4">
    <AlertDescription>{error}</AlertDescription>
  </Alert>
);

function Actions({ id }: { id: string }) {
  const { data, error } = useRead(() => actions(id), ["sessions"]);
  if (!data) return error ? <Failed error={error} /> : <Loader />;
  return (
    <>
      {error && <Failed error={error} />}
      {data.length ? (
        <Timeline
          aria-label="Actions"
          items={data.map((a) => ({
            key: a.id,
            title: a.title,
            when: <TimeStamp at={Date.parse(a.at)} />,
            dateTime: a.at,
            tone: a.tone,
            children: a.secret ? `${a.result}, with ${a.secret}` : a.result,
          }))}
        />
      ) : (
        <EmptyState size="compact" title="No actions yet">
          Each call the agent makes through Locksmith shows here.
        </EmptyState>
      )}
    </>
  );
}

const STATE = { live: "Live", expired: "Expired", revoked: "Revoked" } as const;

export function Page() {
  const { data, error, again } = useRead(mySessions, ["sessions"]);
  const [picked, setPicked] = useState<string>();
  const [asking, setAsking] = useState(false);
  const [failed, setFailed] = useState("");
  if (!data) return error ? <Failed error={error} /> : <Loader />;
  const open = data.find((s) => s.id === picked) ?? data[0];
  if (!open) {
    return (
      <>
        {error && <Failed error={error} />}
        <EmptyState title="No sessions yet">
          What each of your agents did shows here once one has made a call through Locksmith.
        </EmptyState>
      </>
    );
  }

  const revoke = async () => {
    setFailed("");
    try {
      unwrap(await api.POST("/v1/agent-sessions/{session_id}/revoke", { params: { path: { session_id: open.id } } }));
    } catch (e) {
      setFailed(messageOf(e));
    }
    again();
  };
  const problem = failed || error;
  return (
    <>
      {problem && <Failed error={problem} />}
      <div className="grid grid-cols-[minmax(260px,340px)_minmax(0,1fr)] items-start gap-6">
        <ul className="flex flex-col gap-2" aria-label="Sessions">
          {data.map((s) => (
            <li key={s.id}>
              <SessionCard
                className="w-full"
                logo={agentLogoFor(s.agent_name)}
                name={s.agent_name}
                detail={s.blocked ? "Blocked" : `${s.calls} ${s.calls === 1 ? "call" : "calls"}`}
                state={s.state}
                aside={STATE[s.state]}
                selected={s.id === open.id}
                onClick={() => setPicked(s.id)}
              />
            </li>
          ))}
        </ul>
        <section aria-label={open.agent_name}>
          <div className="mb-4 flex min-h-9 items-center gap-3">
            <h2 className="min-w-0 flex-1 truncate text-lg font-semibold">{open.agent_name}</h2>
            {open.state === "live" && (
              <Button
                type="button"
                variant="outline"
                className="text-(--destructive-text)"
                onClick={() => setAsking(true)}
              >
                Revoke session
              </Button>
            )}
          </div>
          <Actions key={open.id} id={open.id} />
        </section>
      </div>
      <ConfirmDialog
        danger
        open={asking}
        onClose={() => setAsking(false)}
        onConfirm={revoke}
        title={`Revoke this session of ${open.agent_name}?`}
        confirmLabel="Revoke session"
      >
        The agent loses this session within 10 seconds. It keeps its access, so it can start a new one. To keep it out,
        block the agent in the console.
      </ConfirmDialog>
    </>
  );
}
