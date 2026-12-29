// The panel under the menu bar icon (`src-tauri/src/panel`): who works on this computer now, the request that waits, and
// the way to the window. A webview of its own, with fewer rights than the window.
import { useCallback, useEffect, useRef, useState } from "react";
import { useAppearance } from "@locksmith-hq/ui/appearance";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Loader } from "@locksmith-hq/ui/loader";
import { unwrap } from "@locksmith/sdk";
import { api, call, messageOf, on, session as readSession, type Session } from "../lib/bridge";
import { fromRecorder, useRead, type Topic } from "../lib/read";
import { AgentRow, Group, isRunning, useAgents } from "../pages/agents/computer";
import { read as readApprovals } from "../pages/approvals";
import { Answer } from "../pages/approvals/Answer";
import type { Approval } from "../pages/approvals/words";
import type { PageId } from "../shell/pages";

const open = (page: PageId) => void call<void>("plugin:panel|open_window", { page });

const workspaces = async () => unwrap(await api.GET("/v1/orgs", { params: { query: { limit: 100 } } })).items;

/** The first request that waits. It stays put until it is answered and the user goes on, or comes back later. */
function Waiting() {
  const { data, error, again } = useRead(readApprovals, ["approvals"]);
  const [picked, setPicked] = useState<Approval>();
  const next = data?.find((a) => a.id !== picked?.id);
  const waits = !!data?.some((a) => a.id === picked?.id);
  const answered = useRef(false);
  useEffect(() => {
    answered.current = !!picked && !!data && !waits;
  });
  // Opened again: an answered request is old news. Never while the panel stays open, where another request with its own
  // buttons would come under the pointer.
  useEffect(() => on("panel-opened", () => answered.current && setPicked(undefined)), []);
  // Beside what is open, never in its place: a failed refresh must not hide what became of a request.
  const failed = error && (
    <Alert variant="destructive">
      <AlertDescription>{error}</AlertDescription>
    </Alert>
  );
  if (!data) return failed || <Loader label="Loading approvals" />;
  if (!picked && next) setPicked(next);
  if (!picked) return failed || <p className="text-sm text-muted-foreground">Nothing is waiting for you.</p>;
  const others = data.length - (waits ? 1 : 0);
  return (
    <>
      {failed}
      <section aria-label="Waiting for you" className="grid gap-4 rounded-lg border border-border bg-card p-4">
        <Answer key={picked.id} approval={picked} waits={waits} onDone={again} />
        {!waits && next && (
          <Button type="button" size="sm" className="justify-self-start" onClick={() => setPicked(next)}>
            Next request
          </Button>
        )}
        {waits && others > 0 && (
          <Button
            type="button"
            variant="link"
            size="sm"
            className="justify-self-start px-0"
            onClick={() => open("approvals")}
          >
            {others === 1 ? "1 more is waiting" : `${others} more are waiting`}
          </Button>
        )}
      </section>
    </>
  );
}

function SignedIn({ session }: { session: Session }) {
  const agents = useAgents();
  const names = useRead(workspaces, []).data;
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    const stops = [
      on("offline", () => setOffline(true)),
      on<Topic[]>("live", (topics) => fromRecorder(topics) || setOffline(false)),
    ];
    return () => stops.forEach((stop) => stop());
  }, []);
  const active = agents.data?.filter(isRunning) ?? [];
  const count = active.length === 1 ? "1 agent running" : `${active.length || "No"} agents running`;
  return (
    <>
      <header className="flex items-center gap-3 border-b border-border px-4 py-3 text-sm">
        <h1 className="font-semibold">{agents.data ? count : "Looking for agents"}</h1>
        <span className="ml-auto truncate text-muted-foreground">
          {names?.find((w) => w.id === session.workspace)?.name}
        </span>
      </header>
      <main className="grid min-h-0 flex-1 content-start gap-5 overflow-auto p-4">
        {offline && (
          <Alert>
            <AlertDescription>Locksmith cannot be reached. This updates when it can.</AlertDescription>
          </Alert>
        )}
        <Waiting />
        {agents.error && (
          <Alert variant="destructive">
            <AlertDescription>{agents.error}</AlertDescription>
          </Alert>
        )}
        {active.length > 0 && (
          <Group title="Running now">
            {active.map((a) => (
              <AgentRow key={a.id} agent={a} />
            ))}
          </Group>
        )}
      </main>
    </>
  );
}

export function Panel() {
  useAppearance({ storageKey: "locksmith.appearance" });
  const [session, setSession] = useState<Session>();
  const [error, setError] = useState("");
  const read = useCallback(() => {
    readSession().then(
      (s) => {
        setSession(s);
        setError("");
      },
      (e: unknown) => setError(messageOf(e)),
    );
  }, []);
  useEffect(() => {
    read();
    const stops = [
      on("signed-out", read),
      // With no topics the listening started over: another sign-in or workspace, maybe.
      on<string[]>("live", (topics) => !topics.length && read()),
    ];
    return () => stops.forEach((stop) => stop());
  }, [read]);
  useEffect(() => {
    // An open list takes its Escape for itself.
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented) void call<void>("plugin:panel|close");
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  const ready = session?.signed_in && session.workspace;
  return (
    <div className="flex h-svh flex-col border border-border">
      {ready ? (
        // The key: nothing of another workspace stays.
        <SignedIn key={session.workspace} session={session} />
      ) : (
        <main className="grid flex-1 content-center justify-items-center gap-2 p-6 text-center text-sm">
          {error || (session ? "Sign in to see your agents and what waits for you." : <Loader />)}
        </main>
      )}
      <footer className="grid border-t border-border p-3">
        <Button type="button" variant={ready ? "outline" : "default"} onClick={() => open("home")}>
          {session && !session.signed_in ? "Sign in" : "Open Locksmith"}
        </Button>
      </footer>
    </div>
  );
}
