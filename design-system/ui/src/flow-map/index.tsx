import { cn } from "cn";
import type { ComponentProps, ReactNode } from "react";
import { useState } from "react";
import { plate, plural, press, ring, small } from "../classes/classes.js";
import { AgentLogo } from "../agent-logo";

export interface FlowMapProps extends Omit<ComponentProps<"figure">, "title" | "children"> {
  /** Who called what, how often, and how many of those calls were refused. One entry per pair. */
  flows: { agent: string; logo?: string; host: string; calls: number; refused?: number }[];
  /**
   * The heading.
   * @default "Where agents send your keys"
   */
  title?: string;
  /** The time the calls are from: "in the last 24 hours". */
  period?: string;
}

export function FlowMap({ flows, title = "Where agents send your keys", period, className, ...props }: FlowMapProps) {
  const [pick, setPick] = useState<string | null>(null);
  const [held, setHeld] = useState<string | null>(null);
  const on = pick ?? held;
  const agents = [...new Map(flows.map((f) => [f.agent, f.logo]))];
  const hosts = [...new Set(flows.map((f) => f.host))];
  const most = Math.max(1, ...flows.map((f) => f.calls));
  const ROW = 44;
  const height = Math.max(agents.length, hosts.length) * ROW;
  const y = (i: number, of: number) => (height / of) * (i + 0.5);
  const lit = (f: { agent: string; host: string }) => !on || f.agent === on || f.host === on;
  const node = (id: string, i: number, of: number, side: "left" | "right", body: ReactNode) => (
    <button
      key={id}
      type="button"
      aria-pressed={held === id}
      onMouseEnter={() => setPick(id)}
      onMouseLeave={() => setPick(null)}
      onFocus={() => setPick(id)}
      onBlur={() => setPick(null)}
      onClick={() => setHeld(held === id ? null : id)}
      className={cn(
        "absolute flex h-8 max-w-full -translate-y-1/2 items-center gap-2 rounded-lg border bg-card px-2 text-xs font-medium transition-opacity duration-120",
        side === "left" ? "right-0" : "left-0",
        press,
        ring,
        held === id && "border-brand",
        on && on !== id && !flows.some((f) => (f.agent === id || f.host === id) && lit(f)) && "opacity-40",
      )}
      style={{ top: y(i, of) }}
    >
      {body}
    </button>
  );
  return (
    <figure data-slot="flow-map" className={cn(plate, "p-4", className)} {...props}>
      <figcaption className="mb-2 text-sm font-semibold">
        {title} <span className="font-normal text-muted-foreground">{period}</span>
      </figcaption>
      <div className="grid grid-cols-[minmax(0,auto)_minmax(48px,1fr)_minmax(0,auto)]" style={{ height }}>
        <div className="relative w-26 sm:w-40">
          {agents.map(([a, logo], i) =>
            node(
              a,
              i,
              agents.length,
              "left",
              <>
                <AgentLogo logo={logo} type={logo ? "person" : "agent_identity"} size={18} />
                <span className="truncate">{a}</span>
              </>,
            ),
          )}
        </div>
        <svg aria-hidden viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" className="size-full" fill="none">
          {flows.map((f) => {
            const a = y(
              agents.findIndex(([n]) => n === f.agent),
              agents.length,
            );
            const b = y(hosts.indexOf(f.host), hosts.length);
            const all = f.refused === f.calls;
            return (
              <path
                key={f.agent + f.host}
                d={`M0 ${a} C50 ${a} 50 ${b} 100 ${b}`}
                vectorEffect="non-scaling-stroke"
                stroke={all ? "var(--destructive)" : "var(--brand)"}
                strokeWidth={1.5 + (f.calls / most) * 8}
                strokeDasharray={all ? "4 4" : undefined}
                className="transition-opacity duration-180"
                opacity={lit(f) ? (on ? 0.8 : 0.4) : 0.08}
              />
            );
          })}
        </svg>
        <div className="relative w-26 sm:w-40">
          {hosts.map((h, i) => node(h, i, hosts.length, "right", <code className="truncate font-mono">{h}</code>))}
        </div>
      </div>
      <p role="status" className={cn("mt-3 min-h-9 border-t pt-3", small, "text-muted-foreground")}>
        {on
          ? flows
              .filter(lit)
              .map(
                (f) =>
                  `${f.agent} to ${f.host}: ${plural(f.calls, "call")}${f.refused ? `, ${f.refused} refused` : ""}`,
              )
              .join(". ")
          : !flows.length
            ? "No agent called a host in this time."
            : `Pick an agent or a host to see its calls.${flows.some((f) => f.refused === f.calls) ? " A dashed red line was refused every time." : ""}`}
      </p>
    </figure>
  );
}
