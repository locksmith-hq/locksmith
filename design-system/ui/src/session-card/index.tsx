import type { ComponentProps, ReactNode } from "react";
import { cn } from "cn";
import { AgentLogo } from "../agent-logo";
import { ScopeChip } from "../scope-chip";

export interface SessionCardProps extends Omit<ComponentProps<"button">, "title" | "type" | "name"> {
  /** The agent's product mark (`AgentLogo`'s `logo`): `claude`, `cursor`, `openai`... */
  logo?: string | null | undefined;
  /**
   * A user's agent or an agent identity, for the plain icon when there is no logo.
   * @default "person"
   */
  agentType?: "person" | "agent_identity";
  /** The agent's name. */
  name: ReactNode;
  /** A short id or note after the name, in mono: the session's token id. */
  badge?: ReactNode;
  /** One line under the name: the client and version, the project and environment. */
  detail?: ReactNode;
  /** What the session is used for, one key tag each: `http`, `git`, `mcp`... */
  tags?: string[];
  /** The right-hand side: a `LeaseTimer` for a live session, or how it ended. */
  aside?: ReactNode;
  /**
   * `live`, or how it ended: `expired` or `revoked` (dimmed, a revoke in the destructive colour).
   * @default "live"
   */
  state?: "live" | "expired" | "revoked";
  /**
   * The card is the one whose details are shown.
   * @default false
   */
  selected?: boolean;
}

// One agent session in a list, as on the landing page: the agent's mark, its name and token id, the client or
// project under it, a key tag per use, and its lease on the right. A button: pressing it selects the session.
export function SessionCard({
  logo,
  agentType = "person",
  name,
  badge,
  detail,
  tags = [],
  aside,
  state = "live",
  selected = false,
  className,
  ...props
}: SessionCardProps) {
  return (
    <button
      type="button"
      data-slot="session-card"
      data-state={state}
      aria-pressed={selected}
      className={cn("ls-session-card", className)}
      {...props}
    >
      <AgentLogo logo={logo} type={agentType} size={34} />
      <span className="ls-session-main">
        <span className="ls-session-title">
          <span className="ls-session-name">{name}</span>
          {badge ? <span className="ls-session-badge">{badge}</span> : null}
        </span>
        {detail ? <span className="ls-session-detail">{detail}</span> : null}
        {tags.length ? (
          <span className="ls-session-tags">
            {tags.map((t) => (
              <ScopeChip key={t}>{t}</ScopeChip>
            ))}
          </span>
        ) : null}
      </span>
      {aside ? <span className="ls-session-aside">{aside}</span> : null}
    </button>
  );
}
