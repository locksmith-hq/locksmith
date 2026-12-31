import { useCallback, useEffect, useState } from "react";
import { unwrap } from "@locksmith/sdk";
import { Check } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { api, chooseWorkspace, messageOf, type Session } from "../lib/bridge";
import { useRead } from "../lib/read";
import { Choice, Problem, Selector, Tile } from "./Selector";
import { SignOut } from "./ways-out";

const read = async () => unwrap(await api.GET("/v1/orgs", { params: { query: { limit: 100 } } })).items;

interface Props {
  session: Session;
  onDone: (s: Session) => void;
}

/** The workspace whose single sign-on the user came through, as in the console, or else their first one. */
async function readFirst() {
  const mine = await read();
  if (mine.length < 2) return { id: mine[0]?.id };
  const me = await api.GET("/v1/me").then(unwrap, () => undefined);
  return { id: (mine.find((w) => w.id === me?.single_sign_on_workspace) ?? mine[0])?.id };
}

/** Picks the workspace for a new sign-in: one the workspace menu can change. Nothing to ask. */
export function FirstWorkspace({ onDone }: { onDone: Props["onDone"] }) {
  const { data, error, again } = useRead(readFirst, []);
  const [failed, setFailed] = useState("");
  const [stuck, setStuck] = useState("");
  const first = data?.id;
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
            <div className="flex justify-center gap-2.5">
              <Button type="button" onClick={failed ? choose : again}>
                Try again
              </Button>
              <SignOut variant="outline" onFail={setStuck} />
            </div>
          }
        >
          {stuck ||
            problem ||
            "If someone invited you, open the link in their email first, then try again. Or create a workspace in the console."}
        </EmptyState>
      </main>
    );
  }
  return <Loader fill label="Loading your workspace" />;
}

const roleName = (role: string) => role.charAt(0).toUpperCase() + role.slice(1);

/** The open workspace's picture. The server gives only that one, so the others in the menu show their first letter. */
function useIcon(workspace: string | null) {
  const { data, again } = useRead(
    async () => ({ workspace, icon: unwrap(await api.GET("/v1/orgs/current/icon")).icon }),
    [],
  );
  const stale = data !== undefined && data.workspace !== workspace;
  useEffect(() => {
    if (stale) again();
  }, [stale, workspace, again]);
  return data;
}

/** The open workspace, at the top right as in the console, and the user's others to change to. */
export function WorkspaceSwitcher({ session, onDone }: Props) {
  const { data } = useRead(read, []);
  const picture = useIcon(session.workspace);
  const [failed, setFailed] = useState("");
  const open = data?.find((w) => w.id === session.workspace);
  const lost = data && !open;
  useEffect(() => {
    // The user left it, or it is gone: open one they still have.
    if (lost) onDone({ ...session, workspace: null });
  }, [lost, onDone, session]);
  if (!data || !open) return null;
  const face = (w: typeof open) =>
    picture?.icon && picture.workspace === w.id ? <img src={picture.icon} alt="" /> : w.name[0];
  return (
    <Selector
      title={`Switch workspace, ${open.name}`}
      align="end"
      className="h-9"
      summary={
        <>
          <Tile brand>{face(open)}</Tile>
          <span className="max-w-[28ch] truncate">{open.name}</span>
        </>
      }
    >
      {(shut) => (
        <>
          {/* A long list scrolls; the error stays in sight under it. */}
          <div className="flex min-h-0 flex-col gap-1 overflow-y-auto">
            {data.map((w) => (
              <Choice
                key={w.id}
                aria-current={w === open || undefined}
                onClick={() => {
                  if (w === open) return shut();
                  setFailed("");
                  chooseWorkspace(w.id).then(
                    (s) => {
                      shut();
                      onDone(s);
                    },
                    (e: unknown) => setFailed(messageOf(e)),
                  );
                }}
              >
                <Tile>{face(w)}</Tile>
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{w.name}</span>
                  <small className="block text-[11.5px] font-medium text-muted-foreground">{roleName(w.role)}</small>
                </span>
                {w === open && <Check className="size-4 text-(--brand-text)" />}
              </Choice>
            ))}
          </div>
          <Problem>{failed}</Problem>
        </>
      )}
    </Selector>
  );
}
