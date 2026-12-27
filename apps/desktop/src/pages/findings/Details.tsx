import type { LucideIcon } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Facts } from "@locksmith-hq/ui/facts";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import type { RowAction } from "@locksmith-hq/ui/row-actions";
import { severityOf } from "./severity";
import type { Finding } from "./store";

/** What can be done with a finding: in the menu of its row, and as buttons under its details. */
export interface Action extends RowAction {
  icon: LucideIcon;
  /** The one to do first. */
  main?: boolean;
}

const Mono = ({ children }: { children: string }) => <span className="font-mono text-xs">{children}</span>;

function adviceOf(f: Finding) {
  if (f.change)
    return "Any program that can read this file can read the key. Move it to the workspace, then replace it with a new one.";
  return f.removes !== null
    ? "Any program that can read this file can read the key. It cannot be moved from here, because that could break the file. Remove it, then replace it with a new one."
    : "Any program that can read this file can read the key. Taking it out could break the file, so remove it yourself, then replace it with a new one.";
}

/** What is known about a finding, and what to do about it. The key itself never reaches the window. */
export function Details({ finding: f, actions }: { finding: Finding; actions: Action[] }) {
  const severity = severityOf(f.rule);
  const facts = [
    f.change && { label: "Name", value: <Mono>{f.change.name}</Mono> },
    f.change && {
      label: "In the file",
      value: f.change.edits.map((e, i) => (
        <div key={i}>
          <Mono>{e.before}</Mono>
        </div>
      )),
    },
    f.blocked && {
      label: "Agents blocked",
      value: (
        <>
          {f.blocked.agent}, <TimeStamp at={f.blocked.at} />
          {f.blocked.times > 1 && `, ${f.blocked.times} times in the last 30 days`}
        </>
      ),
    },
    f.repository && { label: "Repository", value: f.repository },
    f.since !== null && { label: "First seen", value: <TimeStamp at={f.since} /> },
    f.modified !== null && { label: "File changed", value: <TimeStamp at={f.modified} /> },
    { label: "Severity", value: `${severity.name}: ${severity.why}` },
    {
      label: "Confidence",
      value: f.sure
        ? "High: only this type of key has this format"
        : "Medium: it looks like a secret, and so does its name",
    },
    { label: "Rule", value: <Mono>{f.rule}</Mono> },
  ].filter((x) => !!x);
  return (
    <div className="grid gap-3">
      <Facts className="[&>dd]:min-w-0 [&>dd]:wrap-anywhere" items={facts} />
      <p>{adviceOf(f)}</p>
      <div className="flex flex-wrap gap-2">
        {actions.map(({ label, icon: Icon, run, danger, main }) => (
          <Button
            key={label}
            type="button"
            size="sm"
            variant={danger ? "destructive" : main ? "default" : "outline"}
            onClick={run}
          >
            <Icon />
            {label}
          </Button>
        ))}
      </div>
      {f.ignore && (
        <div className="grid gap-1.5 text-muted-foreground">
          <p>
            Not a key? Add this line to <Mono>{f.ignore.file}</Mono> and scan again.
          </p>
          <pre className="rounded-md bg-muted px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap text-foreground">
            {f.ignore.line}
          </pre>
        </div>
      )}
    </div>
  );
}
