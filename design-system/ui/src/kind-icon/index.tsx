import type { ComponentProps, ComponentType } from "react";
import { cn } from "cn";
import { Cloud, Database, GitBranch, Globe, KeyRound, Play } from "lucide-react";

// The Model Context Protocol mark, from simple-icons (CC0-1.0, simple-icons/simple-icons@729dbe46,
// icons/modelcontextprotocol.svg), which traces the official logo in modelcontextprotocol/docs (logo/light.svg).
// "Model Context Protocol" and its logo belong to their owners; the mark only names the protocol.
const MCP_PATH =
  "M13.85 0a4.16 4.16 0 0 0-2.95 1.217L1.456 10.66a.835.835 0 0 0 0 1.18.835.835 0 0 0 1.18 0l9.442-9.442a2.49 2.49 0 0 1 3.541 0 2.49 2.49 0 0 1 0 3.541L8.59 12.97l-.1.1a.835.835 0 0 0 0 1.18.835.835 0 0 0 1.18 0l.1-.098 7.03-7.034a2.49 2.49 0 0 1 3.542 0l.049.05a2.49 2.49 0 0 1 0 3.54l-8.54 8.54a1.96 1.96 0 0 0 0 2.755l1.753 1.753a.835.835 0 0 0 1.18 0 .835.835 0 0 0 0-1.18l-1.753-1.753a.266.266 0 0 1 0-.394l8.54-8.54a4.185 4.185 0 0 0 0-5.9l-.05-.05a4.16 4.16 0 0 0-2.95-1.218c-.2 0-.401.02-.6.048a4.17 4.17 0 0 0-1.17-3.552A4.16 4.16 0 0 0 13.85 0m0 3.333a.84.84 0 0 0-.59.245L6.275 10.56a4.186 4.186 0 0 0 0 5.902 4.186 4.186 0 0 0 5.902 0L19.16 9.48a.835.835 0 0 0 0-1.18.835.835 0 0 0-1.18 0l-6.985 6.984a2.49 2.49 0 0 1-3.54 0 2.49 2.49 0 0 1 0-3.54l6.983-6.985a.835.835 0 0 0 0-1.18.84.84 0 0 0-.59-.245";

export type McpIconProps = ComponentProps<"svg">;

// The Model Context Protocol logo, drawn in the text colour like a lucide icon, so it sits wherever one does
// (a Badge, a ScopeChip, a button). Decorative (aria-hidden) unless given an aria-label.
export function McpIcon({ className, ...props }: McpIconProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      width={24}
      height={24}
      fill="currentColor"
      aria-hidden={props["aria-label"] ? undefined : true}
      role={props["aria-label"] ? "img" : undefined}
      data-slot="mcp-icon"
      className={cn("lucide", className)}
      {...props}
    >
      <path d={MCP_PATH} />
    </svg>
  );
}

/** An icon component: a lucide icon or `McpIcon`. */
export type KindIconComponent = ComponentType<Omit<ComponentProps<"svg">, "ref">>;

/**
 * The icon for what a gateway session, binding or scope is for: `mcp` gets the MCP logo, `http` a globe,
 * `git` a branch, `aws` a cloud, `db`/`pg` a database, `run` a play mark. Anything else gets undefined.
 */
export const KIND_ICONS: Record<string, KindIconComponent> = {
  mcp: McpIcon,
  http: Globe,
  git: GitBranch,
  aws: Cloud,
  db: Database,
  pg: Database,
  run: Play,
};

/** The icon for a kind, or a key when the kind is not known. */
export const kindIconFor = (kind: string | null | undefined): KindIconComponent =>
  (kind ? KIND_ICONS[kind.toLowerCase()] : undefined) ?? KeyRound;

export interface KindIconProps extends Omit<ComponentProps<"svg">, "ref"> {
  /** `mcp`, `http`, `git`, `aws`, `db`, `pg` or `run`; another value gets a key. */
  kind: string | null | undefined;
}

// One kind's icon, as `KIND_ICONS` maps it. Decorative: name the kind in text or a label beside it.
export function KindIcon({ kind, ...props }: KindIconProps) {
  const Icon = kindIconFor(kind);
  return <Icon {...props} />;
}
