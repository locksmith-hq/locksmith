// The box of facts below the graphs: what is known of the recording finding, the command or the site that is picked.
import type { ReactNode } from "react";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { clock } from "../../lib/clock";
import { allRuns, tookOf, type Run } from "./execution";
import { COLUMNS, type PathNode } from "./path-layout";
import { Dot, type Row } from "./recording-findings";
import { home, names, plural } from "./recordings-moments";
import { inLines } from "./shell";

const Fact = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-3 border-b border-border py-1.5 last:border-0">
    <dt className="text-muted-foreground">{label}</dt>
    <dd className="m-0 font-medium wrap-anywhere">{children}</dd>
  </div>
);

const Box = ({
  kind,
  title,
  mark,
  children,
}: {
  kind: string;
  title: string;
  mark?: ReactNode;
  children: ReactNode;
}) => (
  <section
    className="grid gap-2 rounded-lg border border-border bg-card px-4 py-3 text-sm"
    aria-label="Selected item"
    aria-live="polite"
  >
    <div>
      <p className="m-0 text-xs text-muted-foreground">{kind}</p>
      <h4 className="m-0 flex items-center gap-1.5 text-base font-semibold wrap-anywhere">
        {mark}
        {title}
      </h4>
    </div>
    {children}
  </section>
);

const Code = ({ children }: { children: string }) => (
  <div className="flex items-start gap-2 rounded-md bg-muted px-3 py-2">
    <ClampedText lines={6} className="min-w-0 flex-1">
      <code className="font-mono text-xs leading-5 whitespace-pre-wrap">{inLines(home(children))}</code>
    </ClampedText>
    <CopyButton value={children} label="command" />
  </div>
);

const SAYS = {
  sent: "Transmitted",
  maybe: "Potentially transmitted",
  read: "Accessed locally",
  denied: "Access denied by the system",
  blocked: "Blocked by Locksmith",
} as const;

export function FindingFacts({ row }: { row: Row }) {
  const { trace: t } = row;
  const [last] = t.uses;
  const times = t.uses.reduce((n, u) => n + u.times, 0);
  return (
    <Box kind={SAYS[t.outcome]} title={row.name} mark={<Dot row={row} />}>
      {t.outcome === "maybe" && (
        <p className="m-0">
          The program had access to the secret and then connected to this host. The content of the connection was not
          inspected.
        </p>
      )}
      <dl className="m-0">
        {t.file && (
          <Fact label={/[\\/]/.test(t.file) ? "File" : "Credential"}>
            {home(t.file)}
            {t.line ? `, line ${t.line}` : ""}
          </Fact>
        )}
        {row.now && <Fact label="Current state">{row.now}</Fact>}
        {t.sub && <Fact label="Sub-agent">{t.sub.name}</Fact>}
        {t.program && (
          <Fact label="Accessed by">{t.startup ? "Shell profile, at the start of every command" : t.program}</Fact>
        )}
        {t.sender && <Fact label="Connected by">{t.sender}</Fact>}
        {t.to && <Fact label="Destination">{t.to}</Fact>}
        {last && <Fact label={times > 1 ? "Last time" : "Time"}>{clock(last.at)}</Fact>}
        {times > 1 && <Fact label="Occurrences">{times.toLocaleString("en-US")}</Fact>}
      </dl>
      {last?.code && !t.startup && <Code>{last.code}</Code>}
    </Box>
  );
}

export function RunFacts({
  run,
  working,
  short,
}: {
  run: Run;
  /** Whether the recording goes on. */
  working: boolean;
  short: (path: string) => string;
}) {
  const deeds = [run, ...allRuns(run.runs)].flatMap((r) => r.of?.deeds ?? []).filter((d) => !d.own);
  const files = (kind: "read" | "file") => [
    ...new Set(deeds.filter((d) => d.kind === kind && !d.listed).map((d) => short(d.what))),
  ];
  const [read, changed] = [files("read"), files("file")];
  const hosts = [...new Set([run, ...allRuns(run.runs)].flatMap((r) => r.hosts))];
  const programs = allRuns(run.runs).filter((r) => !r.many).length;
  return (
    <Box kind={run.step.kind === "run" ? "Command" : "Tool call"} title={run.title}>
      <dl className="m-0">
        <Fact label="Started">{clock(run.t * 1000)}</Fact>
        <Fact label="Duration">{run.ended ? tookOf(run.until - run.t) : working ? "Still running" : "Unknown"}</Fact>
        {run.step.sub && <Fact label="Sub-agent">{run.step.sub.name}</Fact>}
        {run.failed && <Fact label="Result">{run.failed}</Fact>}
        {programs > 0 && <Fact label="Programs">{plural(programs, "program")} started</Fact>}
        {read.length > 0 && <Fact label="Files read">{names(read, 5)}</Fact>}
        {changed.length > 0 && <Fact label="Files changed">{names(changed, 5)}</Fact>}
        {hosts.length > 0 && <Fact label="Hosts">{names(hosts, 8)}</Fact>}
      </dl>
      {run.of?.text && run.step.kind === "run" && <Code>{run.of.text}</Code>}
    </Box>
  );
}

/** A part of the Secret path that several recording findings lead through. */
export const PartFacts = ({ part, rows }: { part: Pick<PathNode, "column" | "title">; rows: Row[] }) => (
  <Box kind={COLUMNS[part.column]!} title={part.title}>
    <dl className="m-0">
      {rows.length > 0 ? (
        <>
          <Fact label="Findings">{plural(rows.length, "recording finding")}</Fact>
          <Fact label="Secrets">{names([...new Set(rows.map((r) => r.name))], 6)}</Fact>
        </>
      ) : (
        <Fact label="Secrets">None observed on this connection</Fact>
      )}
    </dl>
  </Box>
);
