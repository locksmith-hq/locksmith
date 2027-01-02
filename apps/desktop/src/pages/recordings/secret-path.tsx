// The Secret path: from the agent over the command and the program to the secret, and where it went from there. React Flow
// draws it, moves it and zooms it; `path-layout.ts` says where each part stands.
import { memo, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  ViewportPortal,
  useReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/base.css";
import { Button } from "@locksmith-hq/ui/button";
import {
  AppWindow,
  Ban,
  Bot,
  Globe,
  KeyRound,
  Monitor,
  SquareTerminal,
  Terminal,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import { plural } from "./recordings-moments";
import {
  COLUMNS,
  HEIGHT,
  SECRET,
  WIDTH,
  pathOf,
  type Connection,
  type PartKind,
  type PathNode,
  type Route,
  type Tone,
} from "./path-layout";
import type { Picked } from "./picked";
import { GraphTools, mostHigh } from "./graph-tools";
import { AgentIcon } from "./recordings-table";

/** Ways drawn before a button. */
const SOME = 12;

const ICONS: Record<PartKind, LucideIcon> = {
  agent: Bot,
  subagent: Bot,
  command: Terminal,
  shell: SquareTerminal,
  app: AppWindow,
  program: Workflow,
  secret: KeyRound,
  site: Globe,
  computer: Monitor,
  stopped: Ban,
};
const LINE: Record<Tone, string> = {
  sent: "var(--destructive)",
  maybe: "var(--destructive)",
  local: "var(--warning)",
  stopped: "var(--muted-foreground)",
  web: "var(--brand)",
  plain: "var(--input)",
};
const TILE: Record<Tone, string> = {
  sent: "bg-(--destructive-weak) text-(--destructive-text)",
  maybe: "bg-(--destructive-weak) text-(--destructive-text)",
  local: "bg-(--warning-weak) text-(--warning-text)",
  stopped: "bg-muted text-muted-foreground",
  web: "bg-(--brand-weak) text-(--brand-text)",
  plain: "bg-muted text-muted-foreground",
};
const EDGED: Record<Tone, string> = {
  sent: "border-(--destructive-border)",
  maybe: "border-(--destructive-border)",
  local: "border-(--warning-border)",
  stopped: "border-border",
  web: "border-(--brand-border)",
  plain: "border-border",
};

type PartNode = Node<{ part: PathNode; faded: boolean; on: boolean }, "part">;

const Part = memo(function Part({ data: { part, faded, on } }: NodeProps<PartNode>) {
  const Icon = ICONS[part.kind];
  return (
    <>
      <Handle type="target" position={Position.Left} isConnectable={false} className="opacity-0" />
      <Button
        type="button"
        variant="ghost"
        aria-pressed={on}
        title={[part.title, part.note, part.severity].filter(Boolean).join("\n")}
        className={`relative h-full w-full justify-start gap-2 rounded-lg border bg-card px-2 py-0 text-left font-normal shadow-none transition-opacity hover:bg-card hover:shadow-sm ${EDGED[part.tone]} ${faded ? "opacity-20" : ""} ${on ? "outline-2 outline-offset-1 outline-(--brand)" : ""}`}
      >
        <span className={`relative grid size-7 flex-none place-items-center rounded-md ${TILE[part.tone]}`}>
          {part.id === "0" ? <AgentIcon agent={part.title} /> : <Icon className="size-4" aria-hidden="true" />}
          {part.dot && (
            <span
              role="img"
              aria-label={part.severity}
              className="absolute -top-1 -right-1 size-2.5 rounded-full border-2 border-card"
              style={{ background: part.dot }}
            />
          )}
        </span>
        <span className="grid min-w-0 flex-1">
          <span className="truncate text-[13px] leading-4 font-semibold text-foreground">{part.title}</span>
          <span className="truncate text-[11px] leading-4 text-muted-foreground">{part.note}</span>
        </span>
      </Button>
      <Handle type="source" position={Position.Right} isConnectable={false} className="opacity-0" />
    </>
  );
});
const TYPES = { part: Part };

interface PathProps {
  routes: Route[];
  /** Connections without a secret. */
  others: Connection[];
  picked?: Picked;
  onPick: (picked: Picked) => void;
  /** As high as there is room, and not as high as it needs. */
  large?: boolean;
}

export const SecretPath = (p: PathProps) => (
  <ReactFlowProvider>
    <Path {...p} />
  </ReactFlowProvider>
);

const LEAST_HIGH = 380;
/** How much larger than life the large one begins. */
const CLOSER = 1.4;

function Path({ routes, others, picked, onPick, large }: PathProps) {
  const [every, setEvery] = useState(false);
  const [web, setWeb] = useState(false);
  const [over, setOver] = useState<string>();
  const box = useRef<HTMLDivElement>(null);
  const flow = useReactFlow();
  /** The large one is drawn over the other: their arrowheads have names of their own. */
  const flowId = useId();
  // What was picked elsewhere is drawn, however far down it stands.
  const drawn = useMemo(
    () => (every ? routes : routes.filter((r, i) => i < SOME || picked?.rows.includes(r.id))),
    [every, routes, picked],
  );
  const { nodes: parts, edges: lines, columns } = useMemo(() => pathOf(drawn, web ? others : []), [drawn, others, web]);
  const lit = useMemo(() => {
    const at = over ?? picked?.part;
    const part = at === undefined ? undefined : parts.find((p) => p.id === at);
    // A connection without a secret belongs to no way, so only what it touches lights up.
    if (part && !part.routes.length) return { part, rows: new Set<string>() };
    const rows = part ? part.routes : (picked?.rows ?? []);
    return rows.some((r) => drawn.some((d) => d.id === r)) ? { rows: new Set(rows) } : undefined;
  }, [over, picked, parts, drawn]);
  const isLit = useMemo(() => {
    if (!lit) return () => true;
    const near = new Set<string>();
    if (lit.part) {
      near.add(lit.part.id);
      // Back to the agent and on to the sites.
      for (let grew = true; grew;) {
        grew = false;
        for (const l of lines)
          if (near.has(l.to) && !near.has(l.from)) {
            near.add(l.from);
            grew = true;
          }
      }
      for (const l of lines) if (l.from === lit.part.id) near.add(l.to);
    }
    return (x: { id: string; routes: string[] }, ends?: [string, string]) =>
      x.routes.some((r) => lit.rows.has(r)) || (ends ? ends.every((e) => near.has(e)) : near.has(x.id));
  }, [lit, lines]);
  const nodes = useMemo(
    () =>
      parts.map((part): PartNode => ({
        id: part.id,
        type: "part",
        position: { x: part.x, y: part.y },
        width: WIDTH,
        height: HEIGHT,
        data: { part, faded: !isLit(part), on: picked?.part === part.id },
      })),
    [parts, isLit, picked],
  );
  const edges = useMemo(
    () =>
      lines.map((l): Edge => {
        const on = isLit(l, [l.from, l.to]);
        const stroke = LINE[l.tone];
        return {
          id: l.id,
          source: l.from,
          target: l.to,
          // It may have been sent, which nobody saw: that line is dashed and moves.
          animated: l.tone === "maybe",
          style: { stroke, strokeWidth: lit && on ? 2.5 : 1.75, opacity: on ? 1 : 0.12, transition: "opacity 150ms" },
          markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 14, height: 14 },
          zIndex: on ? 1 : 0,
        };
      }),
    [lines, isLit, lit],
  );
  const deep = Math.max(0, ...parts.map((p) => p.y + HEIGHT));
  const most = mostHigh();
  const height = large ? undefined : Math.min(most, Math.max(LEAST_HIGH, deep + 28));
  /** Without a size there is nothing to move along, and the library would divide by zero. */
  const smooth = (duration: number) => (box.current?.offsetWidth ? { duration } : {});
  /** As wide as there is room, from the top: a long graph stays readable. */
  const begin = () => {
    const across = columns.length * (WIDTH + 36) - 36;
    const width = box.current?.clientWidth || across;
    const zoom = Math.min(large ? CLOSER : 1, (width - 24) / across);
    void flow.setViewport({ x: Math.max(12, (width - across * zoom) / 2), y: 8, zoom });
  };
  const size = `${parts.length} ${columns.length}`;
  const latest = useRef(begin);
  latest.current = begin;
  useEffect(() => latest.current(), [size]);
  // What was picked in the list comes into view.
  const secret =
    !over && !picked?.part
      ? parts.find((p) => p.column === SECRET && p.routes.includes(picked?.rows[0] ?? ""))
      : undefined;
  const [y, id] = [secret?.y, secret?.id];
  useEffect(() => {
    if (y === undefined) return;
    const { x, y: top, zoom } = flow.getViewport();
    const at = y * zoom + top;
    const high = box.current?.clientHeight ?? 0;
    if (at < 0 || at + HEIGHT * zoom > high) void flow.setViewport({ x, y: high / 2 - y * zoom, zoom }, smooth(250));
  }, [id, y, height, flow]);
  return (
    <div className={large ? "flex min-h-0 flex-1 flex-col gap-2" : "grid gap-2"}>
      <GraphTools
        zoomIn={() => void flow.zoomIn(smooth(150))}
        zoomOut={() => void flow.zoomOut(smooth(150))}
        fit={() => void flow.fitView({ ...smooth(200), padding: "5%", maxZoom: 1 })}
      >
        {others.length > 0 && (
          <Button type="button" variant="outline" size="sm" aria-pressed={web} onClick={() => setWeb(!web)}>
            <Globe aria-hidden="true" />
            {web ? "Hide other connections" : `Show ${plural(others.length, "other connection")}`}
          </Button>
        )}
      </GraphTools>
      <div
        ref={box}
        role="group"
        aria-label="Secret path"
        className={`overflow-hidden rounded-lg border border-border ${large ? "min-h-0 flex-1" : ""}`}
        style={{ height }}
      >
        <ReactFlow
          id={flowId}
          nodes={nodes}
          edges={edges}
          nodeTypes={TYPES}
          onInit={begin}
          onNodeClick={(_, n) => onPick({ rows: n.data.part.routes, part: n.id })}
          onNodeMouseEnter={(_, n) => setOver(n.id)}
          onNodeMouseLeave={() => setOver(undefined)}
          nodesDraggable={false}
          nodesConnectable={false}
          nodesFocusable={false}
          disableKeyboardA11y
          edgesFocusable={false}
          elementsSelectable={false}
          zoomOnScroll={false}
          zoomOnDoubleClick={false}
          preventScrolling={false}
          minZoom={0.25}
          maxZoom={1.75}
          onlyRenderVisibleElements={parts.length > 150}
          style={{ "--xy-background-color": "var(--background)" } as React.CSSProperties}
        >
          <ViewportPortal>
            {columns.map((column, i) => (
              <div
                key={column}
                className="absolute text-xs font-semibold text-muted-foreground"
                style={{ transform: `translate(${i * (WIDTH + 36) + 2}px, 4px)` }}
              >
                {COLUMNS[column]}
              </div>
            ))}
          </ViewportPortal>
          {deep > most && (
            <MiniMap
              position="bottom-left"
              pannable
              zoomable
              ariaLabel="Overview of the Secret path"
              nodeColor={(n) => LINE[(n as PartNode).data.part.tone]}
              bgColor="var(--card)"
              maskColor="color-mix(in oklab, var(--muted) 70%, transparent)"
              style={{ width: 120, height: 84 }}
              className="overflow-hidden rounded-md border border-border"
            />
          )}
        </ReactFlow>
      </div>
      {routes.length > SOME && (
        <Button
          type="button"
          variant="link"
          size="sm"
          className="h-auto w-fit p-0"
          aria-expanded={every}
          onClick={() => setEvery(!every)}
        >
          {every ? "Show fewer" : `Show ${plural(routes.length - SOME, "more path")}`}
        </Button>
      )}
    </div>
  );
}
