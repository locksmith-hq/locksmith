// One moment of a recording as a line of the timeline, and everything behind it on a click: the command, what it led to, and
// every single action as it was recorded.
import { memo, useState, type ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { TimelineItem } from "@locksmith-hq/ui/timeline";
import {
  Bot,
  Box,
  ChevronRight,
  CircleAlert,
  Clock,
  FilePen,
  FileText,
  FlaskConical,
  GitBranch,
  Globe,
  KeyRound,
  MessageSquare,
  Package,
  Plug,
  ShieldCheck,
  Terminal,
  Workflow,
  Wrench,
  type LucideIcon,
} from "lucide-react";
import { clock } from "../../lib/clock";
import { Cut } from "./cut";
import { Effects, quietOf, stopped } from "./effects";
import { namesOf, type Name } from "./listed";
import { Unfolds } from "./moving";
import { headOf, home, nameOf, names, plural, sameMoment, type Moment, type MomentKind } from "./recordings-moments";
import { whereIs, type Deed } from "./recordings-model";
import { readsFrom } from "./recordings-search";
import { Sites } from "./recordings-sites";
import type { Step } from "./recordings-steps";
import { SubAgentName } from "./sub-agent-name";

/** Actions drawn before a button. */
const ACTIONS = 12;

export const ICONS: Record<MomentKind, LucideIcon> = {
  asked: MessageSquare,
  agent: Bot,
  secret: KeyRound,
  server: Plug,
  command: Terminal,
  git: GitBranch,
  test: FlaskConical,
  package: Package,
  container: Box,
  edit: FilePen,
  read: FileText,
  web: Globe,
  tool: Wrench,
  subagent: Bot,
  program: Workflow,
};

/** "4m 20s": how long something took. */
export function span(took: number): string {
  const s = Math.max(1, Math.round(took));
  const [h, m] = [Math.floor(s / 3600), Math.floor(s / 60) % 60];
  return [h && `${h}h`, m && `${m}m`, s % 60 && `${s % 60}s`].filter(Boolean).join(" ");
}

export const Fact = ({
  icon: Icon,
  tone,
  children,
}: {
  icon: LucideIcon;
  tone?: "warning" | "danger";
  children: ReactNode;
}) => (
  <span
    className={`inline-flex items-center gap-1.5 ${tone === "danger" ? "font-medium text-(--destructive-text)" : tone === "warning" ? "text-(--warning-text)" : ""}`}
  >
    <Icon className="size-3.5 flex-none" aria-hidden="true" />
    {children}
  </span>
);

interface OfMoment {
  m: Moment;
  short: (path: string) => string;
}
/** One moment: a line, and everything behind it on a click. Only what changed is drawn again. */
export const MomentItem = memo(Line, (a, b) => a.short === b.short && (a.m === b.m || sameMoment(a.m, b.m)));
function Line({ m, short }: OfMoment) {
  const [open, setOpen] = useState(false);
  const [itself, setItself] = useState(false);
  const took = m.until === undefined || m.kind === "agent" ? 0 : m.until - m.t;
  // What an opened line has inside is not said twice.
  const facts = [
    m.sub && <SubAgentName key="sub" of={m.sub} />,
    !open && m.failed > 0 && (
      <Fact key="failed" icon={CircleAlert} tone="warning">
        {m.steps.length === 1 ? "Failed" : `${m.failed} failed`}
      </Fact>
    ),
    !open && m.files.length > 0 && (
      <Fact key="files" icon={FilePen}>
        <span className="wrap-anywhere">Changed {names(m.files.map(nameOf), 2)}</span>
      </Fact>
    ),
    !open && m.sites.length === 1 && (
      <Fact key="sites" icon={Globe}>
        Reached {m.sites[0]}
      </Fact>
    ),
    !open && m.sites.length > 1 && <Sites key="sites" names={m.sites} />,
    took >= 5 && (
      <Fact key="took" icon={Clock}>
        {span(took)}
      </Fact>
    ),
    !open && m.itself.length > 0 && (
      <Fact key="itself" icon={Workflow}>
        {m.itself.length} by hooks
      </Fact>
    ),
  ].filter(Boolean);
  const detail = !open || m.kind === "program" ? m.detail : undefined;
  const Icon = ICONS[m.kind];
  // One command that the title only sums up.
  const { code } = m.steps.length === 1 && m.kind !== "server" ? headOf(m.steps[0]!) : {};
  const time = new Date(m.latest * 1000);
  if (m.kind === "asked") {
    return (
      <TimelineItem icon={<Icon />} title="Request" when={clock(+time)} dateTime={time.toISOString()}>
        {/* As wide as its longest line, so that one from right to left begins near the others and not across the window. */}
        <ClampedText lines={3} dir={readsFrom(m.title)} className="w-fit max-w-full">
          {m.title}
        </ClampedText>
      </TimelineItem>
    );
  }
  return (
    <Collapsible asChild open={open} onOpenChange={setOpen}>
      <TimelineItem
        icon={m.kind === "secret" && stopped(m.title) ? <ShieldCheck /> : <Icon />}
        tone={
          m.kind === "secret" ? (stopped(m.title) ? undefined : "danger") : m.kind === "program" ? "warning" : undefined
        }
        title={
          <CollapsibleTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              className="h-auto shrink justify-start gap-1 p-0! text-left font-semibold whitespace-normal hover:bg-transparent"
            >
              <Cut dir="auto">{m.title}</Cut>
              <ChevronRight
                className={`size-3.5 flex-none text-muted-foreground transition-transform ${open ? "rotate-90" : ""}`}
              />
            </Button>
          </CollapsibleTrigger>
        }
        when={clock(+time)}
        dateTime={time.toISOString()}
      >
        {code && !open && (
          <code className="mb-1 block font-mono text-xs">
            <Cut className="block truncate">{short(code)}</Cut>
          </code>
        )}
        {(detail || facts.length > 0) && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-0.5">
            {detail && <Cut dir="auto">{detail}</Cut>}
            {facts}
          </div>
        )}
        <CollapsibleContent forceMount>
          <Unfolds open={open}>
            <ol
              className="m-0 mt-2.5 list-none divide-y divide-border overflow-hidden rounded-lg border border-border bg-card p-0"
              aria-label={m.title}
            >
              {[...m.steps, ...(itself ? m.itself : [])]
                .sort((a, b) => b.t - a.t)
                .map((s) => (
                  <StepRow key={s.id} step={s} short={short} timed={m.steps.length > 1 || itself} />
                ))}
              {m.itself.length > 0 && (
                <li className="px-3 py-2">
                  <Button
                    type="button"
                    variant="link"
                    size="sm"
                    className="h-auto w-fit p-0 text-xs"
                    aria-expanded={itself}
                    onClick={() => setItself(!itself)}
                  >
                    {itself ? "Hide" : "Show"} {plural(m.itself.length, "command")} by hooks and the agent itself
                  </Button>
                </li>
              )}
            </ol>
          </Unfolds>
        </CollapsibleContent>
      </TimelineItem>
    </Collapsible>
  );
}

/** One thing the agent did, with what it led to, and every single action behind that. */
function StepRow({ step, short, timed }: { step: Step; short: (path: string) => string; timed: boolean }) {
  const [all, setAll] = useState(false);
  const deeds = step.commands.flatMap((c) => c.deeds).filter((d) => !d.own);
  const command = step.kind === "run" || step.kind === "program";
  const started = step.commands.slice(1).filter((c) => !c.agent);
  const quiet = quietOf(step.effects, short);
  const more = deeds.length > 0 || started.length > 0;
  const Icon = command ? Terminal : ICONS[headOf(step).kind];
  return (
    <li className="min-w-0">
      <div className="flex min-w-0 items-start gap-3 bg-muted px-3 py-2.5">
        <Icon className="mt-0.5 size-4 flex-none text-muted-foreground" aria-hidden="true" />
        <ClampedText lines={2} className="min-w-0 flex-1 text-foreground">
          {command ? (
            <code className="font-mono text-xs whitespace-pre-wrap">{home(step.what)}</code>
          ) : (
            `${step.verb} ${short(step.what)}`
          )}
        </ClampedText>
        {timed && (
          <time className="flex-none font-mono text-xs leading-5" dateTime={new Date(step.t * 1000).toISOString()}>
            {clock(step.t * 1000)}
          </time>
        )}
        {command && <CopyButton value={step.what} label="command" />}
      </div>
      {step.failed && (
        <div className="border-t border-border px-3 py-2">
          <Fact icon={CircleAlert} tone="warning">
            {step.failed}
          </Fact>
        </div>
      )}
      <Effects effects={step.effects} short={short} />
      {(more || quiet.length > 0) && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border px-3 py-2 text-xs">
          {quiet.map((q) => (
            <Fact key={q} icon={FileText}>
              <span className="wrap-anywhere">{q}</span>
            </Fact>
          ))}
          {more && (
            <Button
              type="button"
              variant="link"
              size="sm"
              className="ml-auto h-auto w-fit p-0 text-xs"
              aria-expanded={all}
              onClick={() => setAll(!all)}
            >
              {all ? "Hide every action" : "Show every action"}
            </Button>
          )}
        </div>
      )}
      {all && (
        <div className="grid gap-1.5 px-3 pb-3">
          <Actions deeds={deeds} programs={started.map((c) => c.text)} />
        </div>
      )}
    </li>
  );
}

/** Everything as it was recorded, with whole paths. */
function Actions({ deeds, programs }: { deeds: Deed[]; programs: string[] }) {
  const [most, setMost] = useState(ACTIONS);
  const rows = [
    ...programs.map((p) => ({ verb: "Started", what: p, more: "", text: undefined, of: undefined })),
    ...deeds.map((d) => ({
      verb: d.verb,
      what: d.what,
      more: [
        d.bytes !== undefined && plural(d.bytes, "byte"),
        d.times > 1 && `${d.times} times`,
        d.held
          ? `with ${d.held.map((h) => [h.name, whereIs(h)].filter(Boolean).join(" from ")).join(", ")}`
          : (d.secretsOf ?? d.maybe) && `with a secret from ${(d.secretsOf ?? d.maybe)!.join(" and ")}`,
        d.secret && d.secret !== "blocked" && "holds secrets",
      ]
        .filter(Boolean)
        .join(", "),
      text: d.text,
      of: d.listed && d,
    })),
  ];
  return (
    <>
      <ul className="m-0 grid list-none gap-1.5 p-0 text-xs" aria-label="Every action">
        {rows.slice(0, most).map((r, i) => (
          <li key={`${i} ${r.what}`} className="min-w-0 wrap-anywhere">
            {r.verb} <span className="text-foreground">{r.what}</span>
            {r.more && `, ${r.more}`}
            {r.of && <Names of={r.of} />}
            {r.text && (
              <ClampedText lines={3} className="mt-1 rounded-md bg-muted px-2 py-1">
                <code className="font-mono whitespace-pre-wrap">{r.text}</code>
              </ClampedText>
            )}
          </li>
        ))}
      </ul>
      {rows.length > most && (
        <Button
          type="button"
          variant="link"
          size="sm"
          className="h-auto w-fit p-0 text-xs"
          onClick={() => setMost(most + 100)}
        >
          Show {plural(Math.min(100, rows.length - most), "more action", "more actions")}
        </Button>
      )}
    </>
  );
}

/** The files that an action only counts, once they are asked for. */
function Names({ of }: { of: Deed }) {
  const [names, setNames] = useState<Name[] | "failed">();
  const [open, setOpen] = useState(false);
  const [most, setMost] = useState(ACTIONS);
  const show = () => {
    setOpen(!open);
    if (!names || names === "failed") namesOf(of).then(setNames, () => setNames("failed"));
  };
  return (
    <>
      {" "}
      <Button
        type="button"
        variant="link"
        size="sm"
        className="h-auto w-fit p-0 text-xs"
        aria-expanded={open}
        onClick={show}
      >
        {open ? "Hide names" : "Show names"}
      </Button>
      {open && names === "failed" && <p className="m-0 mt-1">The names can't be read.</p>}
      {open && Array.isArray(names) && (
        <div className="mt-1 grid gap-1 rounded-md bg-muted px-2 py-1.5">
          <ul className="m-0 grid list-none gap-1 p-0" aria-label="Files">
            {names.slice(0, most).map((n) => (
              <li key={`${n.verb} ${n.path}`} className="min-w-0 wrap-anywhere">
                {n.verb} <span className="text-foreground">{n.path}</span>
              </li>
            ))}
          </ul>
          {names.length > most && (
            <Button
              type="button"
              variant="link"
              size="sm"
              className="h-auto w-fit p-0 text-xs"
              onClick={() => setMost(most + 100)}
            >
              Show {plural(Math.min(100, names.length - most), "more file", "more files")}
            </Button>
          )}
        </div>
      )}
    </>
  );
}
