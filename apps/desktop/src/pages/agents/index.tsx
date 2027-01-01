import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { AgentRow, Group, isOpen, isWaiting, useAgents, type Agent } from "./computer";
import { HooksOff } from "./hooks";

export function useCount(): number | undefined {
  return useAgents().data?.filter(isWaiting).length;
}

export function Page({ go }: { go: (page: string) => void }) {
  const { data, error } = useAgents();
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{error}</AlertDescription>
      </Alert>
    );
  }
  if (!data) return <Loader label="Looking for agents" />;
  if (!data.length) {
    return (
      <EmptyState title="No agents yet">
        Agents show here by themselves once they are installed or running on this computer.
      </EmptyState>
    );
  }
  const rows = (agents: Agent[]) => agents.map((a) => <AgentRow key={a.id} agent={a} go={go} />);
  const waiting = data.filter(isWaiting);
  const active = data.filter((a) => !isWaiting(a) && isOpen(a));
  const idle = data.filter((a) => !isWaiting(a) && !isOpen(a));
  return (
    <>
      <HooksOff />
      {waiting.length > 0 && <Group title="Needs you">{rows(waiting)}</Group>}
      {active.length > 0 && <Group title="Open now">{rows(active)}</Group>}
      {idle.length > 0 && <Group title="Not running">{rows(idle)}</Group>}
    </>
  );
}
