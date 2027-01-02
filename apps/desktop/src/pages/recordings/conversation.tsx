// A recording as a conversation: the user's prompts at the right, the agent's responses at the left, each with what the
// agent did for it as icons. A click anywhere on a response opens its activity in the side panel.
import { memo, useMemo, type MouseEvent } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Bot, FilePen, FileText, Globe, KeyRound, Send, Terminal, Wrench } from "lucide-react";
import { clock } from "../../lib/clock";
import type { Exchange } from "./exchanges";
import { figuresOf, shortCount, type FactKind, type Figure } from "./facts";
import { span } from "./moment-item";
import { momentsOf } from "./recordings-moments";
import { readsFrom } from "./recordings-search";
import { AgentIcon } from "./recordings-table";
import { TipOn } from "./recordings-tip";
import { cardOf, type Look } from "./secret-amount";
import { tracesOf } from "./traces";

const RED = { text: "text-(--destructive-text)", weak: "from-(--destructive-weak)" };
const AMBER = { text: "text-(--warning-text)", weak: "from-(--warning-chip)" };
const TEAL = { text: "text-(--brand-text)", weak: "from-(--brand-weak)" };
const BLUE = { text: "text-(--info-text)", weak: "from-(--info-weak)" };
const PURPLE = { text: "text-(--agent-text)", weak: "from-(--agent-weak)" };
/** Red and amber are for secrets only. */
const LOOK: Record<FactKind, Look> = {
  sent: { icon: Send, ...RED },
  read: { icon: KeyRound, ...AMBER },
  subagents: { icon: Bot, ...PURPLE },
  commands: { icon: Terminal, ...PURPLE },
  tools: { icon: Wrench, ...PURPLE },
  files_read: { icon: FileText, ...BLUE },
  files_changed: { icon: FilePen, ...TEAL },
  hosts: { icon: Globe, ...BLUE },
};
const BOX: Partial<Record<FactKind, string>> = {
  sent: "border-(--destructive-border) bg-(--destructive-weak) text-(--destructive-text) hover:bg-(--destructive-weak) hover:text-(--destructive-text)",
  read: "border-(--warning-border) bg-(--warning-weak) text-(--warning-text) hover:bg-(--warning-weak) hover:text-(--warning-text)",
};
/** Lines in the tooltip of an icon. The panel, one click away, has them all. */
const LINES = 100;

function FigureIcon({ of, on, onClick }: { of: Figure; on: boolean; onClick: () => void }) {
  const look = LOOK[of.kind];
  const Icon = look.icon;
  const left = of.lines.length - LINES;
  return (
    <TipOn
      {...cardOf(look, of.label, of.lines.slice(0, LINES))}
      more={left > 0 && `and ${left.toLocaleString("en-US")} more`}
      control={
        <Button
          type="button"
          variant="ghost"
          size="sm"
          aria-label={of.label}
          aria-pressed={on}
          className={`h-7 gap-1.5 border px-2 text-xs ${BOX[of.kind] ?? "border-transparent text-muted-foreground"} ${on ? "outline-2 outline-(--brand)" : ""}`}
          onClick={onClick}
        >
          <Icon className={`size-3.5 ${look.text}`} aria-hidden="true" />
          {shortCount(of.count)}
        </Button>
      }
    />
  );
}

interface OfExchange {
  x: Exchange;
  /** What the recorder calls the agent, and what the app calls it. */
  agent: string;
  /** The agent is still at it. */
  working: boolean;
  /** Whether the panel shows it, and narrowed to what. */
  on: boolean;
  filter?: FactKind;
  onOpen: (id: string, filter?: FactKind) => void;
}

const PICKABLE =
  "cursor-pointer transition-shadow hover:outline-2 hover:outline-(--brand-border) focus-within:outline-2 focus-within:outline-(--brand-border)";

const Turn = memo(function Turn({ x, agent, working, on, filter, onOpen }: OfExchange) {
  const figures = useMemo(() => figuresOf(x.steps, tracesOf(x.steps, agent)), [x, agent]);
  // Without the agent's own words, what it did last says what the response was about.
  const did = useMemo(
    () =>
      x.reply
        ? []
        : momentsOf(x.steps)
            .filter((m) => m.kind !== "agent" && m.kind !== "server")
            .slice(-3),
    [x],
  );
  const open = () => onOpen(x.id);
  // What is inside and does something of its own ("Show more", an icon) does only that, and so does selecting text.
  const openFrom = (e: MouseEvent) => {
    if (!(e.target as Element).closest("button") && getSelection()?.isCollapsed !== false) open();
  };
  const took = x.until - x.t;
  // For the keyboard and screen readers. Its words stay outside, to be read and selected.
  const plain = "h-auto rounded-sm p-0! hover:bg-transparent";
  return (
    <li className="grid grid-cols-1 gap-3">
      {x.prompt && (
        <div className="ml-auto max-w-[80%] min-w-0 rounded-2xl rounded-br-sm bg-(--brand-weak) px-4 py-2.5">
          <div className="text-sm">
            {x.prompt.text ? (
              <ClampedText lines={6} dir={readsFrom(x.prompt.text)} className="whitespace-pre-wrap text-foreground">
                {x.prompt.text}
              </ClampedText>
            ) : (
              <span className="text-muted-foreground">
                Prompt{x.prompt.chars ? `, ${x.prompt.chars.toLocaleString("en-US")} characters` : ""}
              </span>
            )}
          </div>
          <time
            className="mt-1 block text-right font-mono text-[11px] text-muted-foreground"
            dateTime={new Date(x.prompt.t * 1000).toISOString()}
          >
            {clock(x.prompt.t * 1000)}
          </time>
        </div>
      )}
      <div className="flex min-w-0 items-start gap-3">
        <AgentIcon agent={agent} size={32} />
        <article
          className={`min-w-0 flex-1 rounded-xl rounded-tl-sm border border-border bg-card ${PICKABLE} ${on ? "outline-2 outline-(--brand)!" : ""}`}
          aria-label={`Response at ${clock(x.until * 1000)}`}
          aria-current={on || undefined}
          onClick={openFrom}
        >
          <div className="px-4 pt-2.5 pb-3">
            <div className="flex items-baseline gap-4">
              <div className="min-w-0 flex-1 text-sm">
                {x.reply ? (
                  <ClampedText lines={10} dir={readsFrom(x.reply.text)} className="whitespace-pre-wrap text-foreground">
                    {x.reply.text}
                  </ClampedText>
                ) : did.length > 0 ? (
                  <span className="grid min-w-0 gap-0.5 text-muted-foreground">
                    {did.map((m) => (
                      <span key={m.id} className="truncate">
                        {m.title}
                      </span>
                    ))}
                  </span>
                ) : (
                  <span className="text-muted-foreground">{working ? "No activity yet" : "No recorded activity"}</span>
                )}
              </div>
              <div className="flex shrink-0 items-baseline gap-3 text-xs text-muted-foreground">
                {took >= 1 && <span>{span(took)}</span>}
                <Button
                  type="button"
                  variant="ghost"
                  className={`${plain} font-mono text-xs font-normal text-muted-foreground`}
                  aria-label="Open the activity of this response"
                  onClick={open}
                >
                  <time dateTime={new Date(x.until * 1000).toISOString()}>{clock(x.until * 1000)}</time>
                </Button>
              </div>
            </div>
            {working && (
              <p className="m-0 mt-2 flex items-center gap-2 text-xs text-muted-foreground" role="status">
                <Spinner size="sm" aria-hidden="true" />
                Working
              </p>
            )}
          </div>
          {figures.length > 0 && (
            <div
              className="flex flex-wrap gap-1 border-t border-border px-2.5 py-1.5"
              role="group"
              aria-label="Activity"
            >
              {figures.map((f) => (
                <FigureIcon key={f.kind} of={f} on={on && filter === f.kind} onClick={() => onOpen(x.id, f.kind)} />
              ))}
            </div>
          )}
        </article>
      </div>
    </li>
  );
});

/** `exchanges`: the newest last. */
export function Conversation({
  exchanges,
  agent,
  working,
  selected,
  filter,
  onOpen,
}: {
  exchanges: Exchange[];
  agent: string;
  working: boolean;
  selected?: string;
  filter?: FactKind;
  onOpen: (id: string, filter?: FactKind) => void;
}) {
  return (
    <ol className="m-0 grid list-none grid-cols-1 gap-8 p-0" aria-label="Conversation">
      {exchanges.map((x, i) => (
        <Turn
          key={x.id}
          x={x}
          agent={agent}
          working={working && i === exchanges.length - 1}
          on={selected === x.id}
          filter={selected === x.id ? filter : undefined}
          onOpen={onOpen}
        />
      ))}
    </ol>
  );
}
