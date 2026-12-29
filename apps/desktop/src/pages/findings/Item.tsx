// The page of one finding, open or resolved: what is known about it, what to do, and what agents did with its file. Other
// pages link to it as `findings/<page>`.
import { useMemo } from "react";
import { ChevronRight } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@locksmith-hq/ui/breadcrumb";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import { Loader } from "@locksmith-hq/ui/loader";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import { Pill } from "@locksmith-hq/ui/pill";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { triesOf, useActivity, type Outcome } from "../home/overview";
import { intoView, useActions } from "./actions";
import { Details, Mono } from "./Details";
import { kindOf } from "./kind";
import { HOW } from "./Resolved";
import { severityOf } from "./severity";
import { useFindings, type Resolved } from "./store";

type Go = (page: string) => void;

export function Item({ item, go }: { item: string; go: Go }) {
  const { report, error } = useFindings();
  const { actionsOf, failed, dialogs } = useActions();
  const page = Number(item);
  const f = report?.findings.find((x) => x.page === page);
  const gone = f ? undefined : report?.resolved.find((x) => x.page === page);
  const is = f ?? gone;
  const name = f ? f.change?.name : gone?.name;
  const title = is ? (name ?? kindOf(is.rule)) : "Finding";
  const severity = is && severityOf(is.rule);
  return (
    <>
      <Breadcrumb className="mb-2 text-sm">
        <BreadcrumbList>
          <BreadcrumbItem>
            <BreadcrumbLink asChild>
              <button type="button" onClick={() => go("findings")}>
                Findings
              </button>
            </BreadcrumbLink>
          </BreadcrumbItem>
          <BreadcrumbSeparator />
          <BreadcrumbItem>
            <BreadcrumbPage>{title}</BreadcrumbPage>
          </BreadcrumbItem>
        </BreadcrumbList>
      </Breadcrumb>
      <PageHeader title={title}>
        {f && (
          <div className="flex flex-none justify-end gap-2">
            {actionsOf(f).map(({ label, icon: Icon, run, danger, main }) => (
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
        )}
      </PageHeader>
      {(failed ?? (!report && error)) && (
        <Alert variant="destructive" className="mb-4" ref={intoView}>
          <AlertDescription className="whitespace-pre-line">{failed?.why ?? error}</AlertDescription>
        </Alert>
      )}
      {!report && !error && <Loader label="Looking for keys in your files" />}
      {report && !is && (
        <EmptyState
          title="This finding is no longer listed"
          action={
            <Button type="button" variant="outline" onClick={() => go("findings")}>
              All findings
            </Button>
          }
        >
          Its file is hidden or not scanned any more, or it was resolved more than 30 days ago.
        </EmptyState>
      )}
      {is && severity && (
        <>
          <div className="mb-5 flex items-center gap-2">
            <Badge variant={f ? "destructive" : gone!.how === "moved" ? "default" : "secondary"}>
              {f ? "Open" : HOW[gone!.how]}
            </Badge>
            <Pill tone={severity.tone} className={severity.look}>
              {severity.name}
            </Pill>
          </div>
          {f ? <Details finding={f} /> : <Ended is={gone!} />}
          <Agents file={is.file} go={go} />
        </>
      )}
      {dialogs}
    </>
  );
}

/** A finding that is none any more. */
function Ended({ is }: { is: Resolved }) {
  return (
    <div className="grid gap-4 text-sm">
      <Facts
        className="[&>dd]:min-w-0 [&>dd]:wrap-anywhere"
        items={[
          { label: "File", value: <Mono>{is.file}</Mono> },
          { label: "Type", value: kindOf(is.rule) },
          { label: "Resolved", value: <TimeStamp at={is.at} /> },
          { label: "Rule", value: <Mono>{is.rule}</Mono> },
        ]}
      />
      <p>
        {is.how === "moved" ? "The key is in the workspace now." : "The key is no longer in this file."} Programs could
        read it before that, so replace it with a new one at its provider.
      </p>
    </div>
  );
}

const DID: Record<Outcome, string> = { sent: "Sent out", read: "Read", blocked: "Blocked" };
const LOOK: Record<Outcome, string> = {
  sent: "text-(--destructive-text)",
  read: "text-(--destructive-text)",
  blocked: "text-primary",
};

/** What agents did with the file in the last 30 days, each with its recording where there is one. */
function Agents({ file, go }: { file: string; go: Go }) {
  const { data, error } = useActivity();
  const tries = useMemo(() => data && triesOf(data).filter((t) => t.files.includes(file)), [data, file]);
  return (
    <section className="mt-8" aria-label="Agent activity">
      <h2 className="mb-2 text-sm font-semibold">Agent activity</h2>
      {error && (
        <Alert variant="destructive" className="mb-3">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {!tries && !error && <Loader />}
      {tries && tries.length > 0 && (
        <ul className="divide-y rounded-lg border">
          {tries.map((t) => (
            <li key={t.key} className="flex min-h-11 items-center gap-3 px-3 py-1.5 text-sm">
              <span className={`w-16 flex-none font-medium ${LOOK[t.outcome]}`}>{DID[t.outcome]}</span>
              <span className="min-w-0 flex-1 truncate">
                {t.agent} <span className="text-muted-foreground">{t.where}</span>
              </span>
              <span className="flex-none text-xs text-muted-foreground">
                <TimeStamp at={t.at} />
              </span>
              {t.recording && (
                <Button type="button" variant="ghost" size="sm" onClick={() => go(`recordings/${t.recording}`)}>
                  Recording
                  <ChevronRight />
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {tries?.length === 0 && (
        <p className="text-sm text-muted-foreground">
          {data!.recorded
            ? "No agent tried to read this file in the last 30 days."
            : "No agent was blocked from this file in the last 30 days. What agents read is known only once this computer is recorded."}
        </p>
      )}
    </section>
  );
}
