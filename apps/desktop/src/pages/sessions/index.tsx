import { useState } from "react";
import { ArrowUp, Ban, CircleCheck, CircleX, Clock, KeyRound, Terminal } from "lucide-react";
import { paginate, unwrap, type components } from "@locksmith/sdk";
import { agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { KindIcon } from "@locksmith-hq/ui/kind-icon";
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

/** Every agent of the user: the workspace's agents come in pages, and theirs may be on any of them. */
async function myAgents(user: string): Promise<Set<string>> {
  const mine = new Set<string>();
  const pages = paginate(async (cursor) =>
    unwrap(await api.GET("/v1/agents", { params: { query: { limit: 100, ...(cursor && { cursor }) } } })),
  );
  for await (const page of pages) for (const a of page.items) if (a.owner_user_id === user) mine.add(a.id);
  return mine;
}

/** The sessions of the user's own agents: an owner or admin may read everyone's, and those belong in the console. */
async function mySessions(): Promise<Session[]> {
  const [mine, sessions] = await Promise.all([
    api.GET("/v1/me").then((me) => myAgents(unwrap(me).user_id)),
    api.GET("/v1/agent-sessions").then(unwrap),
  ]);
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

const KIND_OF: Record<string, string> = { relay: "http", git: "git", aws: "aws", gcp: "aws", db: "db", mcp: "mcp" };
function Icon({ area }: { area: string }) {
  if (area === "ssh") return <Terminal />;
  if (area === "agent") return <Ban />;
  return <KindIcon kind={KIND_OF[area]} />;
}

const ENDED = {
  ok: { Result: CircleCheck, text: "", icon: "text-(--live-text)" },
  warning: { Result: Clock, text: "text-(--warning-text)", icon: "" },
  danger: { Result: CircleX, text: "text-(--destructive-text)", icon: "" },
};

/** How the action ended and the secret it used. */
function Detail({ action: { result, secret, tone } }: { action: Action }) {
  const { Result, text, icon } = ENDED[tone ?? "ok"];
  return (
    <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
      <span className={`inline-flex items-center gap-1.5 ${text}`}>
        <Result aria-hidden className={`size-3.5 shrink-0 ${icon}`} />
        {result}
      </span>
      {secret && (
        <span className="inline-flex min-w-0 items-center gap-1.5">
          <KeyRound aria-hidden className="size-3.5 shrink-0" />
          <span className="font-medium wrap-anywhere text-foreground">{secret}</span>
        </span>
      )}
    </span>
  );
}

function Actions({ id }: { id: string }) {
  const { data, error } = useRead(() => actions(id), ["sessions"]);
  if (!data) return error ? <Failed error={error} /> : <Loader />;
  return (
    <>
      {error && <Failed error={error} />}
      {data.length > 0 && (
        <p className="m-0 mb-3 flex items-center gap-1.5 text-sm text-muted-foreground">
          <ArrowUp className="size-3.5" aria-hidden /> Newest first
        </p>
      )}
      {data.length ? (
        <Timeline
          aria-label="Actions"
          items={data.map((a) => ({
            key: a.id,
            icon: <Icon area={a.area} />,
            title: a.title,
            when: <TimeStamp at={Date.parse(a.at)} />,
            dateTime: a.at,
            tone: a.tone,
            children: <Detail action={a} />,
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

const STATE = { live: "Live", ended: "Ended", revoked: "Revoked" } as const;

export function Page() {
  const { data, error, again } = useRead(mySessions, ["sessions"]);
  const [picked, setPicked] = useState<string>();
  // The session the user asked to revoke. The list can change behind the confirmation; this does not.
  const [asked, setAsked] = useState<Session>();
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
    if (!asked) return;
    setFailed("");
    try {
      unwrap(await api.POST("/v1/agent-sessions/{session_id}/revoke", { params: { path: { session_id: asked.id } } }));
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
                state={s.state === "ended" ? "expired" : s.state}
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
                onClick={() => {
                  setAsked(open);
                  setAsking(true);
                }}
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
        title={`Revoke this session of ${asked?.agent_name}?`}
        confirmLabel="Revoke session"
      >
        The agent loses this session within 10 seconds. It keeps its access, so it can start a new one. To keep it out,
        block the agent in the console.
      </ConfirmDialog>
    </>
  );
}
