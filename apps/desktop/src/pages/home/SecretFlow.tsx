// Who tried to get at a secret, and how it ended: a band per agent and outcome, as thick as it happened often.
import { useLayoutEffect, useRef, useState } from "react";
import { Eye, Send, ShieldCheck, type LucideIcon } from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { OUTCOMES, sum, type Counts, type Outcome } from "./overview";

export const LOOK: Record<Outcome, { label: string; icon: LucideIcon; color: string; text: string; weak: string }> = {
  blocked: {
    label: "Blocked",
    icon: ShieldCheck,
    color: "var(--out-blocked)",
    text: "text-(--brand-text)",
    weak: "bg-(--brand-weak)",
  },
  read: {
    label: "Read",
    icon: Eye,
    color: "var(--out-read)",
    text: "text-(--warning-text)",
    weak: "bg-(--warning-chip)",
  },
  sent: {
    label: "Sent out",
    icon: Send,
    color: "var(--out-sent)",
    text: "text-(--destructive-text)",
    weak: "bg-(--destructive-weak)",
  },
};

const HEIGHT = 252;
const BAR = 5;
/** More rows than this do not fit below each other. */
const ROWS = 4;
type Agents = ({ name: string } & Counts)[];

const totals = (rows: Counts[]): Counts => ({
  blocked: rows.reduce((n, r) => n + r.blocked, 0),
  read: rows.reduce((n, r) => n + r.read, 0),
  sent: rows.reduce((n, r) => n + r.sent, 0),
});

/** The ones that tried most, and the others as one. */
export function fitting(agents: Agents): Agents {
  if (agents.length <= ROWS) return agents;
  const rest = agents.slice(ROWS - 1);
  return [...agents.slice(0, ROWS - 1), { name: `${rest.length} others`, ...totals(rest) }];
}

/** Places blocks of these sizes below each other, spread over the whole height. */
function spread(sizes: number[], least: number) {
  const taken = sizes.map((s) => Math.max(s, least));
  const gap = sizes.length > 1 ? (HEIGHT - taken.reduce((a, b) => a + b, 0)) / (sizes.length - 1) : 0;
  let y = 0;
  return sizes.map((s, i) => {
    const top = y + (taken[i]! - s) / 2;
    y += taken[i]! + gap;
    return top;
  });
}

export function SecretFlow({ audited, ...p }: { agents: Agents; audited: boolean }) {
  const agents = fitting(p.agents);
  // What was read and sent is only known where agents are recorded.
  const known = OUTCOMES.filter((o) => audited || o === "blocked");
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(300);
  const [on, setOn] = useState<string | null>(null);
  useLayoutEffect(() => {
    const see = new ResizeObserver(([e]) => setWidth(e!.contentRect.width));
    see.observe(box.current!);
    return () => see.disconnect();
  }, []);

  const all = totals(agents);
  const unit = 150 / Math.max(1, sum(all));
  const left = spread(
    agents.map((a) => sum(a) * unit),
    34,
  );
  const right = spread(
    OUTCOMES.map((o) => all[o] * unit),
    48,
  );
  const from = [...left];
  const to = [...right];
  const bands = agents.flatMap((a, i) =>
    OUTCOMES.filter((o) => a[o] > 0).map((o) => {
      const h = a[o] * unit;
      const k = OUTCOMES.indexOf(o);
      const band = { a, o, h, y0: from[i]! + h / 2, y1: to[k]! + h / 2 };
      from[i]! += h;
      to[k]! += h;
      return band;
    }),
  );
  const x0 = BAR + 2;
  const x1 = width - BAR - 2;
  const mid = (x0 + x1) / 2;
  const lit = (a: string, o: Outcome) => on === null || on === a || on === o;
  const hover = (id: string) => ({
    onMouseEnter: () => setOn(id),
    onMouseLeave: () => setOn(null),
    onFocus: () => setOn(id),
    onBlur: () => setOn(null),
    tabIndex: 0,
  });

  return (
    <div className="grid grid-cols-[132px_minmax(0,1fr)_116px] gap-3" style={{ height: HEIGHT }}>
      <ul aria-label="Agents" className="relative">
        {agents.map((a, i) => (
          <li
            key={a.name}
            {...hover(a.name)}
            aria-label={`${a.name}: ${known.map((o) => `${a[o]} ${LOOK[o].label}`).join(", ")}`}
            className="absolute flex w-full -translate-y-1/2 items-center gap-2.5 text-sm font-medium transition-opacity"
            style={{
              top: left[i]! + (sum(a) * unit) / 2,
              opacity: OUTCOMES.some((o) => a[o] && lit(a.name, o)) ? 1 : 0.35,
            }}
          >
            <AgentLogo name={a.name} size={30} />
            <span className="truncate">{a.name}</span>
          </li>
        ))}
      </ul>
      <div ref={box} className="min-w-0">
        <svg width={width} height={HEIGHT} aria-hidden className="block overflow-visible">
          <defs>
            {OUTCOMES.map((o) => (
              <linearGradient key={o} id={`flow-${o}`} gradientUnits="userSpaceOnUse" x1={x0} x2={x1}>
                <stop offset="0" stopColor={LOOK[o].color} stopOpacity="0.2" />
                <stop offset="1" stopColor={LOOK[o].color} stopOpacity="0.62" />
              </linearGradient>
            ))}
          </defs>
          {bands.map(({ a, o, h, y0, y1 }) => (
            <path
              key={a.name + o}
              d={`M${x0} ${y0}C${mid} ${y0} ${mid} ${y1} ${x1} ${y1}`}
              fill="none"
              // A straight line has no box of its own, and a gradient needs one: the units above avoid that.
              stroke={`url(#flow-${o})`}
              strokeWidth={Math.max(2, h - 1.5)}
              className="transition-opacity"
              opacity={lit(a.name, o) ? 1 : 0.15}
            >
              <title>{`${a.name}, ${LOOK[o].label}: ${a[o]}`}</title>
            </path>
          ))}
          {agents.map((a, i) => (
            <rect
              key={a.name}
              x={0}
              y={left[i]}
              width={BAR}
              height={sum(a) * unit}
              rx={2}
              fill="var(--muted-foreground)"
              opacity={0.55}
            />
          ))}
          {OUTCOMES.filter((o) => all[o] > 0).map((o) => (
            <rect
              key={o}
              x={width - BAR}
              y={right[OUTCOMES.indexOf(o)]}
              width={BAR}
              height={all[o] * unit}
              rx={2}
              fill={LOOK[o].color}
            />
          ))}
        </svg>
      </div>
      <ul aria-label="How it ended" className="relative">
        {OUTCOMES.map((o, i) => {
          const { icon: Icon, label, text } = LOOK[o];
          return (
            <li
              key={o}
              {...hover(o)}
              className="absolute w-full -translate-y-1/2 transition-opacity"
              style={{
                top: right[i]! + (all[o] * unit) / 2,
                opacity: on && !agents.some((a) => a[o] && lit(a.name, o)) ? 0.35 : 1,
              }}
            >
              <span className="block text-[26px]/7 font-semibold">
                {known.includes(o) ? (
                  all[o]
                ) : (
                  <>
                    <span aria-hidden="true">–</span>
                    <span className="sr-only">Not recorded:</span>
                  </>
                )}
              </span>
              <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Icon className={`size-3.5 ${text}`} />
                {label}
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
