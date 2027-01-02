import { Bot } from "lucide-react";
import type { SubAgent } from "./recordings-model";

/** The name of a sub-agent, where something is its work and not the agent's own. */
export const SubAgentName = ({ of, className = "" }: { of: SubAgent; className?: string }) => (
  <span
    className={`inline-flex min-w-0 items-center gap-1 rounded-sm bg-(--agent-weak) px-1.5 text-xs leading-5 font-medium text-(--agent-text) ${className}`}
  >
    <Bot className="size-3 flex-none" role="img" aria-label="Sub-agent" />
    <span className="truncate">{of.name}</span>
  </span>
);
