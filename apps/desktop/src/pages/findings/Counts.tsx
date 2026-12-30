// How often agents read the file of a finding and sent a secret of it out of this computer: in the list, and on the page of
// one with where to and when. Only the recorder knows, so where it does not look there is a dash, never a zero.
import { useMemo, useState } from "react";
import { ChevronRight } from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Button } from "@locksmith-hq/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { Tooltip, TooltipContent, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { momentsOf, type Activity, type Moment } from "../home/overview";
import { LOOK } from "../home/SecretFlow";
import { SORTS, type Times } from "./severity";
import type { Finding } from "./store";

type Of = keyof Times;
type File = Pick<Finding, "file" | "watched">;
const OF = ["read", "sent"] as const;

/** What is recorded of any finding's file. */
export function useMoments(activity: Activity | undefined) {
  const recorded = activity?.recorded;
  return useMemo(() => {
    const all = recorded ? momentsOf(recorded) : undefined;
    const momentsAt = ({ file }: File) => all?.get(file) ?? [];
    const timesOf = (f: File): Times => {
      if (!all) return { read: null, sent: null };
      const sent = momentsAt(f).filter((m) => m.outcome === "sent").length;
      const read = momentsAt(f).length - sent;
      return { read: read || (f.watched ? 0 : null), sent };
    };
    return { momentsAt, timesOf };
  }, [recorded]);
}

const LATELY = "in the last 30 days";

/** What a count means, in words. */
function meaning(of: Of, { [of]: n, sent }: Times, error?: string) {
  if (n === null) {
    // Where one of the two is known, this computer is recorded.
    return (
      error ?? (sent === null ? "Known only once this computer is recorded" : "Reads of this file are not recorded")
    );
  }
  const times = n === 1 ? "once" : `${n} times`;
  if (of === "read") return n ? `Agents read this file ${times} ${LATELY}` : `No agent read this file ${LATELY}`;
  return n
    ? `Agents sent a secret of this file off this computer ${times} ${LATELY}`
    : `No secret of this file left this computer ${LATELY}`;
}

const lit = (of: Of, n: number | null) => (n ? `${LOOK[of].weak} ${LOOK[of].text}` : "text-muted-foreground");

/** A count in the list. */
export function Count({ of, file, times, error }: { of: Of; file: string; times: Times; error?: string }) {
  const n = times[of];
  const Icon = LOOK[of].icon;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          role="img"
          aria-label={`${SORTS[of].label} of ${file}: ${n ?? "not known"}`}
          className={`inline-flex h-6 items-center gap-1.5 rounded-md text-sm tabular-nums ${n ? "px-2 font-medium" : "min-w-6"} ${lit(of, n)}`}
        >
          {!!n && <Icon className="size-3.5" aria-hidden="true" />}
          {n ?? "–"}
        </span>
      </TooltipTrigger>
      <TooltipContent>{meaning(of, times, error)}</TooltipContent>
    </Tooltip>
  );
}

/** Both counts on the page of a finding, each with who did it last. */
export function Counters({ times, moments, error }: { times: Times; moments: Moment[]; error?: string }) {
  return (
    <div className="mb-4 grid gap-4 sm:grid-cols-2">
      {OF.map((of) => {
        const n = times[of];
        const Icon = LOOK[of].icon;
        const last = moments.find((m) => m.outcome === of);
        return (
          <div
            key={of}
            role="group"
            aria-label={SORTS[of].label}
            className="flex gap-3.5 rounded-lg border bg-card p-4"
          >
            <span
              className={`flex size-10 flex-none items-center justify-center rounded-md ${n ? "" : "bg-muted"} ${lit(of, n)}`}
            >
              <Icon className="size-5" aria-hidden="true" />
            </span>
            <div className="min-w-0 text-sm">
              <p className="flex items-baseline gap-2">
                <span className="text-xl leading-6 font-semibold tabular-nums">{n ?? "–"}</span>
                <span className="font-medium">{SORTS[of].label}</span>
              </p>
              <p className="mt-0.5 text-muted-foreground">
                {last ? (
                  <>
                    Last by {last.agent}, <TimeStamp at={last.at} />
                  </>
                ) : (
                  meaning(of, times, error)
                )}
              </p>
            </div>
          </div>
        );
      })}
    </div>
  );
}

/** More than this many are shown only when the user asks. */
const FIRST = 5;
const when = (at: number) =>
  new Date(at).toLocaleString("en", { dateStyle: "medium", timeStyle: "short", hour12: false });

/** Each time a secret of the file was sent out: when, where to and by whom. */
export function SentOut({ moments, go }: { moments: Moment[]; go: (page: string) => void }) {
  const [all, setAll] = useState(false);
  return (
    <>
      <h3 className="mt-6 mb-2 text-sm font-semibold" id="sent-out">
        Sent out
      </h3>
      <Table aria-labelledby="sent-out">
        <TableHeader>
          <TableRow>
            <TableHead>Destination</TableHead>
            <TableHead>Time</TableHead>
            <TableHead>Agent</TableHead>
            <TableHead className="w-px">Recording</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {(all ? moments : moments.slice(0, FIRST)).map((m) => (
            <TableRow key={`${m.recording} ${m.to} ${m.at}`}>
              <TableCell className="w-full font-mono text-xs font-medium whitespace-normal wrap-anywhere">
                {m.to}
              </TableCell>
              <TableCell>
                <span className="block tabular-nums">{when(m.at)}</span>
                <TimeStamp at={m.at} className="text-muted-foreground" />
              </TableCell>
              <TableCell>
                <span className="flex items-center gap-2">
                  <AgentLogo name={m.agent} size={16} />
                  {m.agent}
                </span>
              </TableCell>
              <TableCell>
                <Button type="button" variant="ghost" size="sm" onClick={() => go(`recordings/${m.recording}`)}>
                  Open
                  <ChevronRight />
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {moments.length > FIRST && !all && (
        <Button type="button" variant="ghost" size="sm" className="mt-2" onClick={() => setAll(true)}>
          Show all {moments.length}
        </Button>
      )}
    </>
  );
}
