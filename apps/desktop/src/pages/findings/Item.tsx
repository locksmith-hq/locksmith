// The page of one finding, open or resolved: what is known about it, what to do, and what agents did with its file. Other
// pages link to it as `findings/<page>`.
import { useMemo } from "react";
import { ChevronRight } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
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
import { Loader } from "@locksmith-hq/ui/loader";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import { Pill } from "@locksmith-hq/ui/pill";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { triesOf, useActivity } from "../home/overview";
import { LOOK } from "../home/SecretFlow";
import { intoView, useActions } from "./actions";
import { Counters, SentOut, useMoments } from "./Counts";
import { Details, Ended } from "./Details";
import { kindOf } from "./kind";
import { HOW } from "./Resolved";
import { severityOf } from "./severity";
import { useFindings, type Finding } from "./store";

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
            <BreadcrumbPage className="wrap-anywhere">{is?.file ?? title}</BreadcrumbPage>
          </BreadcrumbItem>
        </BreadcrumbList>
      </Breadcrumb>
      <PageHeader title={title}>
        {is && severity && (
          <div className="flex flex-none gap-2">
            {gone && (
              <Pill tone={severity.tone} className={severity.look}>
                {severity.name}
              </Pill>
            )}
            <Pill tone={gone ? undefined : "warning"}>{gone ? HOW[gone.how] : "Open"}</Pill>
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
      {f && <Details finding={f} actions={actionsOf(f)} agents={<Agents of={f} go={go} />} />}
      {gone && <Ended is={gone} agents={<Agents of={gone} go={go} />} />}
      {dialogs}
    </>
  );
}

/** What agents did with the file in the last 30 days, each with its recording where there is one. */
function Agents({ of, go }: { of: Pick<Finding, "file" | "watched">; go: Go }) {
  const activity = useActivity();
  const { data, error } = activity;
  const tries = useMemo(
    () => data && triesOf(data).filter((t) => t.outcome !== "sent" && t.files.includes(of.file)),
    [data, of.file],
  );
  const { timesOf, momentsAt, unknown } = useMoments(activity);
  const moments = momentsAt(of);
  const sent = moments.filter((m) => m.outcome === "sent");
  return (
    <section className="mt-8" aria-label="Agent activity">
      <h2 className="mb-2 text-base font-semibold">Agent activity</h2>
      {error && (
        <Alert variant="destructive" className="mb-3">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {!tries && !error && <Loader />}
      {tries && <Counters file={of} times={timesOf(of)} moments={moments} unknown={unknown} />}
      {sent.length > 0 && <SentOut moments={sent} go={go} />}
      {sent.length > 0 && !!tries?.length && <h3 className="mt-6 mb-2 text-sm font-semibold">Reads and blocks</h3>}
      {tries && tries.length > 0 && (
        <ul className="divide-y rounded-lg border bg-card">
          {tries.map((t) => (
            <li key={t.key} className="flex min-h-11 items-center gap-3 px-3 py-1.5 text-sm">
              <span className={`w-16 flex-none font-medium ${LOOK[t.outcome].text}`}>{LOOK[t.outcome].label}</span>
              <span className="min-w-0 flex-1 truncate">
                {t.agent}{" "}
                <span className="text-muted-foreground">
                  {t.where}
                  {t.outcome === "read" && t.times > 1 && `, ${t.times} times that day`}
                </span>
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
      {tries?.length === 0 && !sent.length && (
        <p className="text-sm leading-6 text-muted-foreground">
          {data!.recorded
            ? of.watched === "yes"
              ? "No agent tried to read this file in the last 30 days."
              : "Nothing is recorded of agents and this file in the last 30 days."
            : "No agent was blocked from this file in the last 30 days. What agents read is known only once this computer is recorded."}
        </p>
      )}
    </section>
  );
}
