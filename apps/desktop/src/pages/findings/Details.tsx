import type { ReactNode } from "react";
import {
  CalendarCheck,
  FilePen,
  FileText,
  GitBranch,
  KeyRound,
  ScanSearch,
  ScrollText,
  ShieldCheck,
  type LucideIcon,
} from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import type { Action } from "./actions";
import { kindOf, linesText } from "./kind";
import { Ratings } from "./Ratings";
import type { Finding, Resolved } from "./store";

const Mono = ({ children }: { children: string }) => <span className="font-mono text-xs">{children}</span>;

const Do = ({ label, icon: Icon, run, danger, main }: Action) => (
  <Button type="button" size="sm" variant={danger ? "destructive" : main ? "default" : "outline"} onClick={run}>
    <Icon />
    {label}
  </Button>
);

/** The file, and under it what to do about the key that is or was in it. */
const File = ({
  file,
  lines,
  action,
  children,
}: {
  file: string;
  lines?: string;
  action?: Action;
  children: ReactNode;
}) => (
  <div className="overflow-hidden rounded-lg border border-border bg-card">
    <div className="flex flex-wrap items-center gap-3 border-b border-border bg-muted px-4 py-3">
      <FileText className="size-4 flex-none text-muted-foreground" aria-hidden="true" />
      <div className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-3 text-sm">
        <span className="min-w-0 font-mono font-medium wrap-anywhere">{file}</span>
        {lines && <span className="text-muted-foreground">{lines}</span>}
      </div>
      {action && <Do {...action} />}
    </div>
    {children}
  </div>
);

const Step = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="min-w-0 p-5">
    <h2 className="text-base font-semibold">{title}</h2>
    {children}
  </section>
);
const Why = ({ children }: { children: ReactNode }) => (
  <p className="mt-1.5 text-sm leading-6 text-muted-foreground">{children}</p>
);

const Known = ({ icon: Icon, label, children }: { icon: LucideIcon; label: string; children: ReactNode }) => (
  <div className="flex min-w-0 items-start gap-3">
    <Icon className="mt-0.5 size-4 flex-none text-muted-foreground" aria-hidden="true" />
    <div className="min-w-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="m-0 font-medium wrap-anywhere">{children}</dd>
    </div>
  </div>
);
const Facts = ({ children }: { children: ReactNode }) => (
  <dl className="m-0 mt-6 grid gap-x-8 gap-y-4 text-sm sm:grid-cols-3">{children}</dl>
);

/** What to do first: the surest way that this key has. */
function firstOf(f: Finding): [title: string, why: string] {
  const read = "Any program that can read this file can read the key.";
  if (f.change) return ["First, move the key", `${read} In the workspace, agents can use it without seeing it.`];
  if (f.removes !== null)
    return ["First, remove the key", `${read} It cannot be moved from here, because that could break the file.`];
  return [
    "First, remove the key yourself",
    `${read} Taking it out from here could break the file, so edit it by hand.`,
  ];
}

/** What is known about a finding, and what to do about it. The key itself never reaches the window. */
export function Details({ finding: f, actions, agents }: { finding: Finding; actions: Action[]; agents: ReactNode }) {
  const [title, why] = firstOf(f);
  const changes = actions.filter((a) => a.main || a.danger);
  return (
    <>
      <Ratings finding={f} />
      <div className="mt-4">
        <File file={f.file} lines={linesText(f.lines)} action={actions.find((a) => !changes.includes(a))}>
          <div className="grid divide-border max-sm:divide-y sm:grid-cols-2 sm:divide-x">
            <Step title={title}>
              <Why>{why}</Why>
              {f.change && (
                <pre className="mt-3 rounded-md bg-muted px-3 py-2 font-mono text-xs leading-5 whitespace-pre-wrap wrap-anywhere">
                  {f.change.edits.map((e) => e.before).join("\n")}
                </pre>
              )}
              {changes.length > 0 && (
                <div className="mt-4 flex flex-wrap gap-2">
                  {changes.map((a) => (
                    <Do key={a.label} {...a} />
                  ))}
                </div>
              )}
            </Step>
            <Step title="Then replace it with a new one">
              <Why>
                Programs could read it until now, so make a new key at its provider and delete the old one there.
              </Why>
            </Step>
          </div>
        </File>
      </div>
      <Facts>
        {f.change && (
          <Known icon={KeyRound} label="Type">
            {kindOf(f.rule)}
          </Known>
        )}
        {f.repository && (
          <Known icon={GitBranch} label="Repository">
            {f.repository}
          </Known>
        )}
        {f.since !== null && (
          <Known icon={ScanSearch} label="First seen">
            <TimeStamp at={f.since} />
          </Known>
        )}
        {f.modified !== null && (
          <Known icon={FilePen} label="File changed">
            <TimeStamp at={f.modified} />
          </Known>
        )}
        {f.blocked && (
          <Known icon={ShieldCheck} label="Agents blocked">
            {f.blocked.agent}, <TimeStamp at={f.blocked.at} />
            {f.blocked.times > 1 && `, ${f.blocked.times} times in the last 30 days`}
          </Known>
        )}
        {!f.ignore && (
          <Known icon={ScrollText} label="Rule">
            <Mono>{f.rule}</Mono>
          </Known>
        )}
      </Facts>
      {agents}
      {f.ignore && (
        <div className="mt-6 flex flex-wrap items-center gap-x-3 gap-y-2 border-t border-border pt-5 text-sm text-muted-foreground">
          <p>
            Not a key? Add this line to <Mono>{f.ignore.file}</Mono> and scan again.
          </p>
          <span className="inline-flex max-w-full items-center gap-2 rounded-md bg-muted py-1 pr-1 pl-2.5 text-foreground">
            <code className="min-w-0 font-mono text-xs wrap-anywhere">{f.ignore.line}</code>
            <CopyButton value={f.ignore.line} label="line" />
          </span>
        </div>
      )}
    </>
  );
}

/** A finding that is none any more. */
export function Ended({ is, agents }: { is: Resolved; agents: ReactNode }) {
  return (
    <>
      <File file={is.file}>
        <Step title="Now replace it with a new one">
          <Why>
            {is.how === "moved" ? "The key is in the workspace now." : "The key is no longer in this file."} Programs
            could read it before that, so make a new key at its provider and delete the old one there.
          </Why>
        </Step>
      </File>
      <Facts>
        <Known icon={KeyRound} label="Type">
          {kindOf(is.rule)}
        </Known>
        <Known icon={CalendarCheck} label="Resolved">
          <TimeStamp at={is.at} />
        </Known>
        <Known icon={ScrollText} label="Rule">
          <Mono>{is.rule}</Mono>
        </Known>
      </Facts>
      {agents}
    </>
  );
}
