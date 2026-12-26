import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { AgentRow, Group, isWaiting, useAgents, type Agent } from "./computer";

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
  const working = data.filter((a) => a.since !== null);
  const others = data.filter((a) => a.since === null);
  return (
    <>
      {working.length > 0 && <Group title="Working now">{rows(working)}</Group>}
      {others.length > 0 && <Group title="Also on this computer">{rows(others)}</Group>}
    </>
  );
}
