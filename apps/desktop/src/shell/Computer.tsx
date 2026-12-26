import { Laptop } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { call } from "../lib/bridge";
import { useRead } from "../lib/read";
import { useAgents } from "../pages/agents/computer";
import { Tile } from "./Selector";

/**
 * This computer and the agents working on it, at the top left. It is what sets the app apart from the console, which
 * has its projects here and knows nothing of the computer. Opens Agents.
 */
export function Computer({ open }: { open: () => void }) {
  const { data: name } = useRead(() => call<string>("plugin:settings|computer_name"), []);
  const { data: agents } = useAgents();
  const working = agents?.filter((a) => a.since !== null).length ?? 0;
  return (
    <Button
      type="button"
      variant="ghost"
      onClick={open}
      className="h-9 min-w-0 justify-start gap-2.5 rounded-lg px-2 text-sm font-semibold"
    >
      <Tile>
        <Laptop />
      </Tile>
      <span className="truncate">{name || "This computer"}</span>
      {agents && (
        <span className="flex shrink-0 items-center gap-2 font-medium text-muted-foreground">
          {working > 0 && <LiveDot />}
          {working ? `${working} ${working === 1 ? "agent" : "agents"} running` : "No agents running"}
        </span>
      )}
    </Button>
  );
}
