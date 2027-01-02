// The Execution timeline: a line for each command on one clock, with the programs it started under it. d3 zooms, pans and
// brushes, and only the lines in sight are drawn. `execution.ts` says what the lines are.
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { brushX, type BrushBehavior, type D3BrushEvent } from "d3-brush";
import { select } from "d3-selection";
import { zoom, zoomIdentity, type D3ZoomEvent, type ZoomBehavior } from "d3-zoom";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Button } from "@locksmith-hq/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import {
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  KeyRound,
  Layers,
  Search,
  Send,
  ShieldCheck,
} from "lucide-react";
import { clock as timeOf } from "../../lib/clock";
import {
  above,
  allRuns,
  clockOf,
  isBeside,
  linesOf,
  marksIn,
  tookOf,
  type Line,
  type Mark,
  type MarkKind,
  type Run,
} from "./execution";
import { GraphTools, mostHigh } from "./graph-tools";
import { ICONS } from "./moment-item";
import { SubAgentName } from "./sub-agent-name";
import { headOf, names } from "./recordings-moments";
import type { Picked } from "./picked";
import type { Row } from "./recording-findings";

/** In pixels: the names at the left, how long it took at the right, a line, and the strip on top. */
const LEFT = 232;
const RIGHT = 64;
const TALL = 30;
const STRIP = 34;
const LEAST_HIGH = 240;
/** The closest look, as a part of the whole. */
const CLOSEST = 1 / 20_000;
type View = [number, number];
const WHOLE: View = [0, 1];

const MARK: Record<MarkKind, { icon: typeof KeyRound; color: string }> = {
  sent: { icon: Send, color: "var(--destructive-text)" },
  maybe: { icon: Send, color: "var(--destructive-text)" },
  read: { icon: KeyRound, color: "var(--warning-text)" },
  denied: { icon: KeyRound, color: "var(--muted-foreground)" },
  blocked: { icon: ShieldCheck, color: "var(--brand-text)" },
};
const WORST: MarkKind[] = ["sent", "maybe", "read", "denied", "blocked"];
const worstOf = (marks: Mark[]) => WORST.find((k) => marks.some((m) => m.kind === k));
/** The colour of a bar says what became of secrets in it, and else whether it is a command or what one started. */
function fillOf(r: Run, depth: number): string {
  const kind = worstOf(marksIn(r));
  if (kind === "sent" || kind === "maybe") return "var(--destructive)";
  if (kind === "read") return "var(--warning)";
  if (isBeside(r)) return "var(--input)";
  return depth === 0 ? "var(--brand)" : "color-mix(in oklab, var(--brand) 55%, var(--card))";
}
const HATCHED =
  "repeating-linear-gradient(135deg, color-mix(in oklab, var(--muted-foreground) 26%, transparent) 0 1px, transparent 1px 6px)";

/** How wide an element is, also after the window changed. */
function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current!;
    const look = () => setWidth(el.clientWidth);
    look();
    const seen = new ResizeObserver(look);
    seen.observe(el);
    return () => seen.disconnect();
  }, []);
  return [ref, width || 800] as const;
}

const inside = ([a, b]: View): View => {
  const wide = Math.min(1, Math.max(CLOSEST, b - a));
  const from = Math.min(1 - wide, Math.max(0, a));
  return [from, from + wide];
};

export function ExecutionTimeline({
  runs,
  rows,
  working,
  picked,
  onPick,
  large,
}: {
  runs: Run[];
  rows: Row[];
  /** Whether the recording goes on. */
  working: boolean;
  picked?: Picked;
  onPick: (picked: Picked) => void;
  /** As high as there is room, and not as high as it needs. */
  large?: boolean;
}) {
  const [box, width] = useWidth();
  const plot = Math.max(80, width - LEFT - RIGHT);
  const clock = useMemo(() => clockOf(runs), [runs]);
  const [view, setView] = useState<View>(WHOLE);
  const [open, setOpen] = useState<ReadonlySet<string>>(() => new Set());
  const [words, setWords] = useState("");
  const lines = useMemo(() => linesOf(runs, open, words), [runs, open, words]);
  const foldable = useMemo(() => allRuns(runs).filter((r) => r.runs.length > 0), [runs]);
  const unfolded = foldable.some((r) => open.has(r.id));

  const [from, to] = view;
  /** From a place on the whole clock to one in sight, 0 to 1. */
  const x = (at: number) => (at - from) / (to - from);
  const percent = (at: number) => `${x(at) * 100}%`;
  const look = (by: number) =>
    setView(([a, b]) => {
      const middle = (a + b) / 2;
      const half = ((b - a) / 2) * by;
      return inside([middle - half, middle + half]);
    });

  // Pinching, and dragging the bars. d3 holds the same view as a transform.
  const scroll = useRef<HTMLDivElement>(null);
  const zooming = useRef<ZoomBehavior<HTMLDivElement, unknown>>(undefined);
  useEffect(() => {
    const el = scroll.current!;
    const z = zoom<HTMLDivElement, unknown>()
      .scaleExtent([1, 1 / CLOSEST])
      .extent([
        [LEFT, 0],
        [LEFT + plot, 1],
      ])
      .translateExtent([
        [LEFT, 0],
        [LEFT + plot, 1],
      ])
      // The wheel alone scrolls the lines. A pinch arrives as a wheel with Control.
      .filter((e: MouseEvent | WheelEvent) => {
        if (e.type === "wheel") return e.ctrlKey || e.metaKey;
        const at = e.clientX - el.getBoundingClientRect().left;
        return !e.button && at > LEFT && at < LEFT + plot;
      })
      .on("zoom", ({ transform: t, sourceEvent }: D3ZoomEvent<HTMLDivElement, unknown>) => {
        if (sourceEvent) setView(inside([(t.invertX(LEFT) - LEFT) / plot, (t.invertX(LEFT + plot) - LEFT) / plot]));
      });
    zooming.current = z;
    const on = select(el).call(z).on("dblclick.zoom", null);
    const sideways = (e: WheelEvent) => {
      if (e.ctrlKey || e.metaKey || Math.abs(e.deltaX) <= Math.abs(e.deltaY)) return;
      e.preventDefault();
      setView(([a, b]) => inside([a + (e.deltaX / plot) * (b - a), b + (e.deltaX / plot) * (b - a)]));
    };
    el.addEventListener("wheel", sideways, { passive: false });
    return () => {
      on.on(".zoom", null);
      el.removeEventListener("wheel", sideways);
    };
  }, [plot]);

  // The strip on top: the part in sight, which can be dragged and made wider.
  const strip = useRef<SVGGElement>(null);
  const brushing = useRef<BrushBehavior<unknown>>(undefined);
  useEffect(() => {
    const b = brushX<unknown>()
      .extent([
        [0, 0],
        [plot, STRIP],
      ])
      .on("brush end", ({ selection, sourceEvent, type }: D3BrushEvent<unknown>) => {
        if (!sourceEvent) return;
        const s = selection as [number, number] | null;
        // A click beside it shows everything again.
        if (s) setView(inside([s[0] / plot, s[1] / plot]));
        else if (type === "end") setView([...WHOLE]);
      });
    brushing.current = b;
    select(strip.current!).call(b);
  }, [plot]);
  useEffect(() => {
    const k = 1 / (to - from);
    select(scroll.current!).call(
      zooming.current!.transform,
      zoomIdentity.translate(LEFT - k * (LEFT + from * plot), 0).scale(k),
    );
    select(strip.current!).call(brushing.current!.move, [from * plot, to * plot]);
  }, [from, to, plot]);

  const virtual = useVirtualizer({
    count: lines.length,
    getScrollElement: () => scroll.current,
    estimateSize: () => TALL,
    getItemKey: (i) => lines[i]!.run.id,
    overscan: 12,
  });

  // What was picked elsewhere opens, comes into view, and takes up much of the clock.
  const own = useRef<string>(undefined);
  const run = picked?.run;
  const latest = useRef({ runs, clock });
  latest.current = { runs, clock };
  const [wanted, setWanted] = useState<string>();
  useEffect(() => {
    if (!run || own.current === run) return;
    own.current = run;
    const { runs: all, clock: c } = latest.current;
    const way = above(all, run);
    const it = allRuns(all).find((r) => r.command === run);
    if (!way || !it) return;
    setWords("");
    setOpen((had) => new Set([...had, ...way]));
    const [a, b] = [c.at(it.t), c.at(it.until)];
    const room = Math.max((b - a) * 0.6, 0.02);
    setView(inside([a - room, b + room]));
    setWanted(it.id);
  }, [run]);
  useEffect(() => {
    const at = lines.findIndex((l) => l.run.id === wanted);
    if (at < 0) return;
    virtual.scrollToIndex(at, { align: "center" });
    setWanted(undefined);
  }, [wanted, lines, virtual]);

  const pick = (r: Run) => {
    if (r.many) return fold(r);
    own.current = r.command;
    const of = rows.filter((row) => row.trace.uses.some((u) => u.step === r.step.id && u.command === r.command));
    onPick({ rows: of.map((row) => row.id), run: r.command });
  };
  const fold = (r: Run) =>
    setOpen((had) => {
      const next = new Set(had);
      if (!next.delete(r.id)) next.add(r.id);
      return next;
    });

  const many = Math.max(2, Math.floor(plot / 92));
  const ticks = Array.from({ length: many }, (_, i) => i / many).map((at) => ({
    at,
    time: clock.back(from + at * (to - from)),
  }));
  const height = large ? undefined : Math.min(mostHigh(), Math.max(LEAST_HIGH, lines.length * TALL + 1));
  return (
    <div className={large ? "flex min-h-0 flex-1 flex-col gap-2" : "grid gap-2"}>
      <GraphTools zoomIn={() => look(0.5)} zoomOut={() => look(2)} fit={() => setView([...WHOLE])}>
        <InputGroup className="h-8 w-56 max-w-full">
          <InputGroupAddon>
            <Search aria-hidden="true" />
          </InputGroupAddon>
          <InputGroupInput
            type="search"
            aria-label="Search programs and hosts"
            placeholder="Search programs and hosts"
            value={words}
            onChange={(e) => setWords(e.target.value)}
          />
        </InputGroup>
        {foldable.length > 0 && !words && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setOpen(new Set(unfolded ? [] : foldable.map((r) => r.id)))}
          >
            {unfolded ? <ChevronsDownUp aria-hidden="true" /> : <ChevronsUpDown aria-hidden="true" />}
            {unfolded ? "Collapse all" : "Expand all"}
          </Button>
        )}
      </GraphTools>
      <div
        ref={box}
        role="group"
        aria-label="Execution timeline"
        className={`relative overflow-hidden rounded-lg border border-border bg-card text-xs ${large ? "flex min-h-0 flex-1 flex-col" : ""}`}
      >
        <div className="flex-none border-b border-border bg-muted" style={{ paddingLeft: LEFT }}>
          <svg width={plot} height={STRIP} className="block" aria-hidden="true">
            {runs.map((r) => (
              <rect
                key={r.id}
                x={clock.at(r.t) * plot}
                width={Math.max(2, (clock.at(r.until) - clock.at(r.t)) * plot)}
                y={11}
                height={12}
                rx={2}
                fill={fillOf(r, 0)}
              />
            ))}
            <g
              ref={strip}
              className="[&_.handle]:fill-(--brand) [&_.handle]:opacity-50 [&_.selection]:fill-(--brand) [&_.selection]:stroke-(--brand) [&_.selection]:[fill-opacity:0.12]"
            />
          </svg>
        </div>
        <div className="flex h-7 flex-none items-center border-b border-border text-muted-foreground">
          <span className="flex-none px-3" style={{ width: LEFT }}>
            {words ? `${lines.length} shown` : "Command"}
          </span>
          <span className="relative h-full flex-1 overflow-hidden font-mono text-[11px]" aria-hidden="true">
            {ticks.map(({ at, time }) => (
              <span
                key={at}
                className="absolute inset-y-0 border-l border-border pl-1 leading-7 whitespace-nowrap"
                style={{ left: `${at * 100}%` }}
              >
                {timeOf(time * 1000)}
              </span>
            ))}
          </span>
          <span className="flex-none pr-2.5 text-right" style={{ width: RIGHT }}>
            Duration
          </span>
        </div>
        <div
          ref={scroll}
          className={`relative overflow-x-hidden overflow-y-auto ${large ? "min-h-0 flex-1" : ""}`}
          style={{ height }}
        >
          {lines.length === 0 && <p className="m-0 px-3 py-1.5 text-muted-foreground">No program matches.</p>}
          <div className="relative" style={{ height: virtual.getTotalSize() }}>
            <div
              className="pointer-events-none absolute inset-y-0 overflow-hidden"
              style={{ left: LEFT, right: RIGHT }}
              aria-hidden="true"
            >
              {ticks.map(({ at }) => (
                <span key={at} className="absolute inset-y-0 w-px bg-border" style={{ left: `${at * 100}%` }} />
              ))}
              {clock.pauses.map((p) => (
                <span
                  key={p.from}
                  className="absolute inset-y-0"
                  style={{ left: percent(p.from), width: `${(x(p.to) - x(p.from)) * 100}%`, background: HATCHED }}
                />
              ))}
            </div>
            <ul className="m-0 list-none p-0" aria-label="Commands by time">
              {virtual.getVirtualItems().map((v) => (
                <Bar
                  key={v.key}
                  line={lines[v.index]!}
                  top={v.start}
                  on={!!run && lines[v.index]!.run.command === run}
                  working={working}
                  place={(t) => x(clock.at(t))}
                  onPick={pick}
                  onFold={fold}
                />
              ))}
            </ul>
          </div>
        </div>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <Key icon={Send} color={MARK.maybe.color}>
          Secret potentially transmitted
        </Key>
        <Key icon={KeyRound} color={MARK.read.color}>
          Secret accessed
        </Key>
        {clock.pauses.length > 0 && (
          <span className="inline-flex items-center gap-1.5">
            <span
              className="h-3 w-4 rounded-xs border border-border"
              style={{ background: HATCHED }}
              aria-hidden="true"
            />
            Shortened pause
          </span>
        )}
      </div>
    </div>
  );
}

const Key = ({ icon: Icon, color, children }: { icon: typeof KeyRound; color: string; children: string }) => (
  <span className="inline-flex items-center gap-1.5">
    <Icon className="size-3.5" style={{ color }} aria-hidden="true" />
    {children}
  </span>
);

function Bar({
  line: { run, depth, open },
  top,
  on,
  working,
  place,
  onPick,
  onFold,
}: {
  line: Line;
  top: number;
  on: boolean;
  working: boolean;
  /** Where a time stands in sight, 0 to 1. */
  place: (t: number) => number;
  onPick: (r: Run) => void;
  onFold: (r: Run) => void;
}) {
  const Icon = run.many ? Layers : ICONS[headOf(run.step).kind];
  const [a, b] = [place(run.t), place(run.until)];
  const marks = open ? run.marks : marksIn(run);
  const took = run.ended ? tookOf(run.until - run.t) : "";
  const tip = [
    run.many
      ? `${names(
          run.runs.map((r) => r.title),
          8,
        )}`
      : run.title,
    `${timeOf(run.t * 1000)}${took && `, ${took}`}`,
    run.step.sub && `Sub-agent ${run.step.sub.name}`,
    run.failed,
    run.hosts.length > 0 && `Connected to ${names(run.hosts)}`,
    ...new Set(marks.map((m) => m.label)),
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <li
      className={`absolute inset-x-0 flex items-center ${on ? "bg-(--state-selected)" : "hover:bg-(--state-hover)"}`}
      style={{ top, height: TALL }}
      title={tip}
      onClick={() => onPick(run)}
    >
      <span
        className="flex min-w-0 flex-none items-center gap-1 pr-2"
        style={{ width: LEFT, paddingLeft: 6 + depth * 14 }}
      >
        {run.runs.length > 0 ? (
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="size-5 flex-none"
            aria-expanded={open}
            aria-label={`Programs of ${run.title}`}
            onClick={(e) => {
              e.stopPropagation();
              onFold(run);
            }}
          >
            <ChevronRight className={`size-3.5 transition-transform ${open ? "rotate-90" : ""}`} />
          </Button>
        ) : (
          <span className="w-5 flex-none" />
        )}
        <Button
          type="button"
          variant="ghost"
          aria-pressed={on}
          className={`h-auto min-w-0 shrink justify-start gap-1.5 p-0! text-xs hover:bg-transparent ${depth ? "font-normal" : "font-semibold"}`}
        >
          {(depth === 0 || run.many) && (
            <Icon className="size-3.5 flex-none text-muted-foreground" aria-hidden="true" />
          )}
          <span className="truncate">{run.title}</span>
        </Button>
        {depth === 0 && run.step.sub && <SubAgentName of={run.step.sub} className="max-w-28 flex-none" />}
        {run.hosts.length > 0 && (
          <span className="min-w-0 flex-1 truncate text-[11px] text-muted-foreground">{names(run.hosts, 1)}</span>
        )}
      </span>
      <span className="relative h-full min-w-0 flex-1 cursor-pointer overflow-hidden">
        <span
          className="absolute rounded-[3px]"
          style={{
            left: `${a * 100}%`,
            width: `${(b - a) * 100}%`,
            minWidth: 3,
            top: depth ? 10 : 8,
            bottom: depth ? 10 : 8,
            background: run.ended
              ? fillOf(run, depth)
              : `linear-gradient(to right, ${fillOf(run, depth)}, transparent 110%)`,
            ...(run.failed && { outline: "1.5px solid var(--destructive)", outlineOffset: 1 }),
          }}
        />
        {/* Many of one kind at one moment are one mark. */}
        {[...new Map(marks.map((m) => [`${m.kind} ${Math.round(place(m.t) * 60)}`, m])).values()].map((m, i) => {
          const { icon: Mark, color } = MARK[m.kind];
          return (
            <span
              key={`${i} ${m.kind}`}
              className="absolute top-1/2 z-1 grid size-4.5 -translate-1/2 place-items-center rounded-full border border-border bg-card"
              style={{ left: `clamp(10px, ${place(m.t) * 100}%, calc(100% - 10px))`, color }}
            >
              <Mark className="size-2.5" role="img" aria-label={m.label} />
            </span>
          );
        })}
        {b < 0 && <span className="absolute left-1 leading-[30px] text-muted-foreground">‹</span>}
        {a > 1 && <span className="absolute right-1 leading-[30px] text-muted-foreground">›</span>}
      </span>
      <span
        className="flex-none pr-2.5 text-right font-mono text-[11px] text-muted-foreground"
        style={{ width: RIGHT }}
      >
        {/* The end of what was cut off is not known. */}
        {took || (working ? "Running" : "–")}
      </span>
    </li>
  );
}
