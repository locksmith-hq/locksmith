// How often agents read the file of a finding and sent a secret of it out of this computer: in the list, and on the page of
// one with where to and when. Only the recorder knows, so where it does not look there is a dash, never a zero.
import { useMemo, useState } from "react";
import { ChevronRight } from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Button } from "@locksmith-hq/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ago, TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { Tooltip, TooltipContent, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { momentsOf, short, type Moment, type useActivity } from "../home/overview";
import { LOOK } from "../home/SecretFlow";
import { plain } from "../recordings/recordings-model";
import { Amount, Amounts, type AmountLine } from "../recordings/secret-amount";
import type { Times } from "./severity";
import type { Finding } from "./store";

type Of = keyof Times;
type File = Pick<Finding, "file" | "watched">;
const OF = ["read", "sent"] as const;
const LABELS = { read: "Agent reads", sent: "Sent out" };
const LOADING = "Loading";

/** What is recorded of any finding's file. */
export function useMoments({ data, unheard }: ReturnType<typeof useActivity>) {
  const recorded = data?.recorded;
  const kept = data?.kept;
  const unknown = data ? (unheard ?? "Known only once this computer is recorded") : LOADING;
  return useMemo(() => {
    const all = recorded ? momentsOf(recorded) : undefined;
    const momentsAt = ({ file }: File) => all?.get(file) ?? [];
    const timesOf = (f: File): Times => {
      if (!all) return { read: null, sent: null };
      const sent = momentsAt(f).filter((m) => m.outcome === "sent").length;
      const read = momentsAt(f).length - sent;
      return { read: read || (f.watched === "no" ? null : 0), sent };
    };
    const blocksAt = ({ file }: File) => (kept ?? []).filter((k) => short(k.what) === file).sort((a, b) => b.at - a.at);
    return { momentsAt, blocksAt, timesOf, unknown };
  }, [recorded, kept, unknown]);
}

const LATELY = "in the last 30 days";

interface Counted {
  file: File;
  times: Times;
  /** Why nothing is known, where that is so. */
  unknown: string;
}

/** What a count means, in words. It is the least it can be: repeats soon after are not recorded. */
function meaning(of: Of, { file, times, unknown }: Counted) {
  const n = times[of];
  // Where one of the two is known, this computer is recorded.
  if (n === null) return times.sent === null ? unknown : "Reads of this file are not recorded";
  const least = `at least ${n === 1 ? "once" : `${n} times`} ${LATELY}`;
  if (of === "sent")
    return n
      ? `Agents sent a secret of this file off this computer ${least}`
      : `No secret of this file left this computer ${LATELY}`;
  if (n) return `Agents read this file ${least}`;
  return `No agent read this file ${LATELY}${file.watched === "not_sign_in" ? ", other than to sign in with it" : ""}`;
}

const lit = (of: Of, n: number | null) => (n ? `${LOOK[of].weak} ${LOOK[of].text}` : "text-muted-foreground");

const often = (n: number) => (n === 1 ? "once" : `${n.toLocaleString()} times`);

type Did = Pick<Moment, "agent" | "at"> & { to?: string };

/** Each agent once, the one that did it last first, and what it sent where. */
function byAgent(moments: Did[]): AmountLine[] {
  const now = Date.now();
  return [...new Set(moments.map((m) => m.agent))].map((agent) => {
    const its = moments.filter((m) => m.agent === agent);
    const to = [...new Set(its.map((m) => plain(m.to ?? "")).filter(Boolean))];
    return {
      name: <Agent name={agent} />,
      aside: `${its.length > 1 ? `${often(its.length)}, last ` : ""}${ago(its[0]!.at, now)}`,
      to,
    };
  });
}
const Agent = ({ name }: { name: string }) => (
  <span className="inline-flex items-center gap-1.5">
    <AgentLogo name={name} size={16} />
    {plain(name)}
  </span>
);

/** What agents did with a finding's file, in the list. `blocks`: each time one was kept from it. */
export function Secrets({
  moments,
  blocks,
  ...counted
}: Counted & { file: Finding; moments: Moment[]; blocks: Did[] }) {
  const { file, times, unknown } = counted;
  const { blocked } = file;
  const did = OF.filter((of) => times[of]);
  // Nothing is said while it loads, or every row would start with a question mark.
  const loading = unknown === LOADING;
  if (!did.length && !blocked && (loading || times.read !== null))
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="text-muted-foreground">{loading ? "–" : "None"}</span>
        </TooltipTrigger>
        <TooltipContent>{meaning("read", counted)}</TooltipContent>
      </Tooltip>
    );
  return (
    <Amounts>
      {did.map((of) => (
        <Amount
          key={of}
          kind={of}
          count={times[of]}
          title={`${of === "read" ? "Read by agents" : "Sent out"} at least ${often(times[of]!)} ${LATELY}`}
          lines={byAgent(moments.filter((m) => m.outcome === of))}
        />
      ))}
      {blocked && (
        <Amount
          kind="blocked"
          count={blocked.times}
          title={`Blocked by Locksmith ${often(blocked.times)} ${LATELY}`}
          // A file can have been named in another way, through a link. Then only the last agent is known.
          lines={
            blocks.length === blocked.times
              ? byAgent(blocks)
              : [{ name: <Agent name={blocked.agent} />, aside: `the last, ${ago(blocked.at, Date.now())}` }]
          }
        />
      )}
      {/* Beside the others too, or they would look like all there is. */}
      {times.read === null && !loading && (
        <Amount kind="unknown" count={null} title={meaning("read", counted)} lines={[]} />
      )}
    </Amounts>
  );
}

/** Both counts on the page of a finding, each with who did it last. */
export function Counters({ moments, ...counted }: Counted & { moments: Moment[] }) {
  return (
    <div className="mb-4 grid gap-4 sm:grid-cols-2">
      {OF.map((of) => {
        const n = counted.times[of];
        const Icon = LOOK[of].icon;
        const last = moments.find((m) => m.outcome === of);
        return (
          <div key={of} role="group" aria-label={LABELS[of]} className="flex gap-3.5 rounded-lg border bg-card p-4">
            <span
              className={`flex size-10 flex-none items-center justify-center rounded-md ${n ? "" : "bg-muted"} ${lit(of, n)}`}
            >
              <Icon className="size-5" aria-hidden="true" />
            </span>
            <div className="min-w-0 text-sm">
              <p className="flex items-baseline gap-2">
                <span className="text-xl leading-6 font-semibold tabular-nums">{n ?? "–"}</span>
                <span className="font-medium">{LABELS[of]}</span>
              </p>
              <p className="mt-0.5 text-muted-foreground">
                {last ? (
                  <>
                    Last by {last.agent}, <TimeStamp at={last.at} />
                  </>
                ) : (
                  meaning(of, counted)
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
      <Table aria-labelledby="sent-out" resizable="findings-sent">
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
