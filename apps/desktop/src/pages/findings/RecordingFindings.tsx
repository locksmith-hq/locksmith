// The recording findings on the page of a finding: how agents came to this secret and where it may have gone, in the same
// groups as in a recording. Each opens to the whole way, step by step.
import { Fragment, useState, type ReactNode } from "react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Button } from "@locksmith-hq/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { Pill } from "@locksmith-hq/ui/pill";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { ArrowRight, ChevronRight } from "lucide-react";
import { short, type useActivity } from "../home/overview";
import { GroupHead, OUTCOMES } from "../recordings/recording-findings";
import { useCases, type Case } from "./cases";
import { strangeTo } from "./hosts";

const ENDS = {
  sent: ["Connected to", "text-(--destructive-text)"],
  maybe: ["Then connected to", "text-(--destructive-text)"],
  read: ["Then", "text-(--warning-text)"],
  denied: ["Then", "text-muted-foreground"],
  blocked: ["Then", "text-(--brand-text)"],
} as const;
const END = { read: "Stayed on this computer", denied: "Access denied by the system", blocked: "Blocked by Locksmith" };
const BRIEF = { read: "Local", denied: "Denied", blocked: "Blocked" };
/** Shown before a button. */
const FIRST = 5;

const Step = ({ label, tone = "", children }: { label: string; tone?: string; children: ReactNode }) => (
  <div className="min-w-0 rounded-md border bg-background px-3 py-2">
    <dt className="text-xs text-muted-foreground">{label}</dt>
    <dd className={`m-0 font-medium wrap-anywhere ${tone}`}>{children}</dd>
  </div>
);

function Way({ of: { trace: t, agent }, file }: { of: Case; file: string }) {
  const [label, tone] = ENDS[t.outcome];
  const by = t.by ? "Not started by the agent" : t.startup ? "Every command" : (t.started ?? "The agent itself");
  const steps = [
    <Step key="agent" label="Agent">
      {agent}
    </Step>,
    ...(t.program
      ? [
          <Step key="by" label="Started by">
            {by}
          </Step>,
          <Step key="program" label="Process">
            {t.startup ? "Shell profile" : t.program}
          </Step>,
        ]
      : []),
    <Step key="read" label="Read">
      {short(t.file || file)}
      {t.line ? `, line ${t.line}` : ""}
    </Step>,
    <Step key="end" label={label} tone={tone}>
      {t.outcome === "sent" || t.outcome === "maybe" ? t.to : END[t.outcome]}
    </Step>,
  ];
  return (
    <dl className="m-0 flex flex-wrap items-center gap-2 text-sm">
      {steps.map((s, i) => (
        <Fragment key={s.key}>
          {i > 0 && <ArrowRight className="size-4 flex-none text-muted-foreground" aria-hidden="true" />}
          {s}
        </Fragment>
      ))}
    </dl>
  );
}

function CaseRow({ of, rule, file, go }: { of: Case; rule: string; file: string; go: (page: string) => void }) {
  const [open, setOpen] = useState(false);
  const { trace: t, agent, recordings, at } = of;
  const strange = t.to && strangeTo(rule, t.to);
  const [, tone] = ENDS[t.outcome];
  const end = t.outcome === "sent" || t.outcome === "maybe" ? t.to : BRIEF[t.outcome];
  return (
    <Collapsible open={open} onOpenChange={setOpen} asChild>
      <li>
        <div className={`flex items-center pr-3 ${open ? "bg-(--state-selected)" : "hover:bg-(--state-hover)"}`}>
          <CollapsibleTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              className="h-auto min-h-10 min-w-0 flex-1 justify-start gap-2 rounded-none bg-transparent! px-3 py-1.5 text-left font-normal"
            >
              <ChevronRight className={`size-4 flex-none transition-transform ${open ? "rotate-90" : ""}`} />
              <AgentLogo name={agent} size={18} />
              <span className="flex min-w-0 flex-1 items-center gap-1.5">
                <span className="truncate">{t.startup ? "Every command" : t.program || agent}</span>
                <ArrowRight className={`size-3.5 flex-none ${tone}`} aria-hidden="true" />
                <span className={`truncate font-medium ${tone}`}>{end}</span>
                {strange && <Pill tone="danger">Not a {strange} host</Pill>}
              </span>
            </Button>
          </CollapsibleTrigger>
          <span className="flex-none text-xs text-muted-foreground">
            {recordings.length > 1 && `${recordings.length} recordings, last `}
            <TimeStamp at={at} />
          </span>
        </div>
        <CollapsibleContent className="grid gap-3 border-t bg-muted/40 px-3 py-3">
          <Way of={of} file={file} />
          <div>
            <Button type="button" variant="outline" size="sm" onClick={() => go(`recordings/${recordings[0]}`)}>
              View in recording
              <ChevronRight />
            </Button>
          </div>
        </CollapsibleContent>
      </li>
    </Collapsible>
  );
}

export function RecordingFindings({
  of,
  activity,
  go,
}: {
  of: { file: string; rule: string; name?: string | null };
  activity: ReturnType<typeof useActivity>;
  go: (page: string) => void;
}) {
  const { cases, loading, left } = useCases(of, activity);
  const [every, setEvery] = useState<string[]>([]);
  // The section below says it when nothing is recorded, or nothing was done.
  if (!cases || (!cases.length && !loading)) return null;
  return (
    <section className="mt-8" aria-label="Recording findings">
      <h2 className="mb-2 text-base font-semibold">Recording findings</h2>
      <div className="overflow-hidden rounded-lg border bg-card">
        {OUTCOMES.map((outcome) => {
          const some = cases.filter((c) => c.trace.outcome === outcome);
          const all = every.includes(outcome);
          if (!some.length) return null;
          return (
            <Fragment key={outcome}>
              <GroupHead of={outcome} count={some.length} />
              <ul className="m-0 list-none divide-y p-0">
                {(all ? some : some.slice(0, FIRST)).map((c) => (
                  <CaseRow key={c.id} of={c} rule={of.rule} file={of.file} go={go} />
                ))}
              </ul>
              {!all && some.length > FIRST && (
                <Button type="button" variant="ghost" size="sm" onClick={() => setEvery([...every, outcome])}>
                  Show all {some.length}
                </Button>
              )}
            </Fragment>
          );
        })}
        {loading && (
          <p className="m-0 flex h-9 items-center gap-2 px-3 text-xs text-muted-foreground" role="status">
            <Spinner size="sm" aria-hidden="true" />
            Reading recordings…
          </p>
        )}
      </div>
      {left > 0 && !loading && (
        <p className="mt-2 mb-0 text-xs text-muted-foreground">
          From the 10 most recent of {left + 10} recordings that involve this file.
        </p>
      )}
    </section>
  );
}
