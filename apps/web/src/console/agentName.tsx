import { agentLabel } from "@locksmith-hq/ui/agent-logo";
import type { Agent } from "./data";

/** What the console calls the two kinds of agent. */
export const AGENT_TYPE = { person: "User's agent", agent_identity: "Agent identity" } as const;

/** An agent's page. */
export const agentHref = (name: string) => `#/access/agents/${encodeURIComponent(name)}`;

/** The email of the user whose agent it is, when it is a user's agent and the address is known. */
const emailOf = (a: Agent | undefined): string | null => a?.profile?.person?.email ?? null;

/** An agent's name in words: "Claude Code (dana@acme.example)" for a user's agent, else its own name. */
export function agentTitle(name: string, a: Agent | undefined): string {
  const base = agentLabel(name).name;
  const email = emailOf(a);
  return email ? `${base} (${email})` : base;
}

/**
 * An agent's name for headings and rows: the client's name, then the user's email in parentheses in a quieter grey.
 * The full name the client registered is on hover.
 */
export function AgentName({ name, agent, className }: { name: string; agent: Agent | undefined; className?: string }) {
  const email = emailOf(agent);
  return (
    <span className={`min-w-0 truncate ${className ?? ""}`} title={name}>
      {agentLabel(name).name}
      {email && <span className="font-normal text-muted-foreground"> ({email})</span>}
    </span>
  );
}
