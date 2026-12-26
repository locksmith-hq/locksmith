import { Bot, RotateCcw, ShieldCheck } from "lucide-react";
import { unwrap, type components } from "@locksmith/sdk";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { ItemDescription } from "@locksmith-hq/ui/item";
import { Loader } from "@locksmith-hq/ui/loader";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { api } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import type { PageId } from "../../shell/pages";
import { AgentRow, Group, isWaiting, Row, useAgents } from "../agents/computer";

type Approval = components["schemas"]["AgentApproval"];

/** How long Home tells that a hook was put back, in seconds. */
const NEWS = 24 * 60 * 60;
/** The most waiting calls shown; the Approvals page has them all. */
const SHOWN = 3;

export const useCount = (): number | undefined => undefined;

const waiting = async () =>
  unwrap(await api.GET("/v1/agent-approvals", { params: { query: { state: "open" } } })).items;

const call = ({ preview }: Approval) => `${preview.method} ${preview.host}`;

export function Page({ go }: { go: (page: PageId) => void }) {
  const agents = useAgents();
  const approvals = useRead(waiting, ["approvals"]);
  const open = approvals.data ?? [];
  const all = agents.data ?? [];
  const working = all.filter((a) => a.since !== null);
  const protectedOnes = all.filter((a) => a.protected === "yes").length;
  const unprotected = all.filter(isWaiting).length;
  const back = all.filter((a) => a.put_back !== null && Date.now() / 1000 - a.put_back < NEWS);
  const error = agents.error ?? approvals.error;
  const looking = !agents.data && !agents.error;

  return (
    <>
      {error && (
        <Alert variant="destructive" className="mb-5">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {(open.length > 0 || back.length > 0) && (
        <Group title="For you">
          {open.slice(0, SHOWN).map((a) => (
            <Row
              key={a.id}
              media={<ShieldCheck className="size-5" />}
              title={`${a.agent_name} waits for your answer`}
              actions={
                <Button type="button" size="sm" onClick={() => go("approvals")}>
                  Review
                </Button>
              }
            >
              <ItemDescription className="font-mono text-xs break-all">{call(a)}</ItemDescription>
            </Row>
          ))}
          {open.length > SHOWN && (
            <Button type="button" variant="link" className="self-start" onClick={() => go("approvals")}>
              {`See all ${open.length} approvals`}
            </Button>
          )}
          {back.map((a) => (
            <Row
              key={a.id}
              media={<RotateCcw className="size-5" />}
              title={`The hook of ${a.name} was removed, and Locksmith put it back`}
              actions={null}
            >
              <ItemDescription>
                <TimeStamp at={a.put_back! * 1000} />
              </ItemDescription>
            </Row>
          ))}
        </Group>
      )}
      {looking && <Loader label="Looking for agents" />}
      {working.length > 0 && (
        <Group title="Working now">
          {working.map((a) => (
            <AgentRow key={a.id} agent={a} go={go} />
          ))}
        </Group>
      )}
      {all.length > 0 && (
        <Group title="This computer">
          <Row
            media={<Bot className="size-5" />}
            title={all.length === 1 ? "1 agent found" : `${all.length} agents found`}
            actions={
              <Button type="button" variant="outline" size="sm" onClick={() => go("agents")}>
                See agents
              </Button>
            }
          >
            <ItemDescription>
              {`${protectedOnes} protected`}
              {unprotected > 0 && `, ${unprotected} ${unprotected === 1 ? "needs" : "need"} something from you`}
            </ItemDescription>
          </Row>
        </Group>
      )}
      {agents.data?.length === 0 && (
        <EmptyState title="No agents yet">
          Agents show here by themselves once they are installed or running on this computer.
        </EmptyState>
      )}
    </>
  );
}
