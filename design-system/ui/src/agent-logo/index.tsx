import type { ComponentProps } from "react";
import { cn } from "cn";
import { Bot, Server } from "lucide-react";
import { BrandIcon } from "../brand-icon";
import { AGENT_LOGOS } from "./logos.js";
import { agentLogoFor } from "./identity.js";

export { agentLabel, agentLogoFor } from "./identity.js";

/** The coding agents and MCP clients the kit has a logo for. */
export type AgentLogoId = keyof typeof AGENT_LOGOS;

/** Whether `id` names a logo the kit carries. */
export function isAgentLogo(id: unknown): id is AgentLogoId {
  return typeof id === "string" && Object.hasOwn(AGENT_LOGOS, id);
}

export interface AgentLogoProps extends Omit<ComponentProps<"span">, "children"> {
  /**
   * Which product's mark to draw: `claude`, `cursor`, `openai`, `gemini`, `copilot`, `windsurf`, `cline`,
   * `opencode`, `kiro` or `antigravity`. Anything else, or nothing, draws a plain icon for the agent's `type`.
   */
  logo?: string | null | undefined;
  /**
   * The agent's name, used when `logo` is not a known id: "Claude Code (plugin:acme:tools)" still draws Claude's mark.
   * Any text that names a product family works, so `logo` may also be a product or client name.
   */
  name?: string | null | undefined;
  /**
   * What the agent is, for the plain icon when there is no logo: a user's agent (a bot) or an agent identity (a server).
   * @default "person"
   */
  type?: "person" | "agent_identity";
  /**
   * Width and height of the tile in pixels; the mark is drawn a little smaller inside it.
   * @default 32
   */
  size?: number;
}

// An agent's product mark on a quiet tile: Claude Code, Cursor, Codex... or a plain icon when the product is not
// known. Decorative (aria-hidden): name the agent in text beside it.
export function AgentLogo({ logo, name, type = "person", size = 32, className, style, ...props }: AgentLogoProps) {
  const id = isAgentLogo(logo) ? logo : agentLogoFor(logo, name);
  const known = isAgentLogo(id) ? AGENT_LOGOS[id] : null;
  const inner = Math.round(size * 0.6);
  const Plain = type === "agent_identity" ? Server : Bot;
  return (
    <span
      aria-hidden
      data-slot="agent-logo"
      data-logo={known ? (id ?? undefined) : undefined}
      data-type={type}
      className={cn("ls-agent-logo", className)}
      style={{ width: size, height: size, ...style }}
      {...props}
    >
      {known ? (
        <BrandIcon svg={known.svg} mono={known.mono} size={inner} />
      ) : (
        <Plain width={inner} height={inner} strokeWidth={1.75} />
      )}
    </span>
  );
}
