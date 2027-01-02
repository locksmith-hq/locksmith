// Sessions, live and ended.
import { Crumbs, Empty, Head, Icon, NOW, SectionHead, ago, plural, type PageProps } from "../../kit";
import {
  H,
  ME,
  allowed,
  cl,
  cmdOf,
  dec,
  dur,
  left,
  live,
  liveLines,
  sl,
  type Req,
  type Sess,
  useBroker,
} from "./sample";
import { useState } from "react";
import { openSession, terminate } from "./actions";
import { Button } from "@locksmith-hq/ui/button";
import { StartPanel } from "./StartPanel";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { CommandBox, Facts, NotFound, Tx } from "./parts";
import { isoUtc, localDateTime, timeTitle } from "../../time";
import { Card } from "@locksmith-hq/ui/card";

// ---- Sessions ----
function SessionList({ say }: { say: PageProps["say"] }) {
  const [w, set] = useBroker();
  const [view, setView] = useState<"live" | "ended" | "all">("all");
  const [striking, setStriking] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const now = live(w);
  const ended = w.sess.filter((s) => s.ended !== null).sort((a, b) => b.ended! - a.ended!);
  const list = view === "live" ? now : view === "ended" ? ended : [...now, ...ended];
  const stop = (s: Sess) => {
    setStriking(s.id);
    setTimeout(() => {
      terminate(set, s, say);
      setStriking(null);
    }, 480);
  };
  const approve = (r: Req) => {
    const a = w.accts.find((x) => x.id === r.acct);
    const res = w.res.find((x) => x.name === a?.res);
    if (!a || !res || res.problem || !allowed(a, r.who)) {
      set((x) => ({ ...x, reqs: x.reqs.filter((q) => q.id !== r.id) }));
      say(`Dropped the request: ${r.who} can no longer use ${r.acct}, or the resource cannot be reached.`);
      return;
    }
    const by = r.who === ME ? "Dana Okafor" : ME;
    set((x) => ({ ...openSession(x, r.who, r.acct, r.reason, by), reqs: x.reqs.filter((q) => q.id !== r.id) }));
    say(`Approved. ${r.who} can now connect to ${a.res}.`);
  };
  const deny = (r: Req) => {
    set((x) => ({ ...x, reqs: x.reqs.map((q) => (q.id === r.id ? { ...q, status: "denied", by: ME } : q)) }));
    say(`Declined ${r.who}'s request`);
  };
  return (
    <section>
      <Head title="Sessions">
        <Button type="button" aria-haspopup="dialog" onClick={() => setStarting(true)}>
          <Icon name="plus" />
          Start a session
        </Button>
      </Head>
      {starting && <StartPanel onClose={() => setStarting(false)} say={say} />}
      {w.reqs.length > 0 && (
        <div className="br-sec">
          <SectionHead>
            <h2>Approval requests</h2>
            <span className="n">{w.reqs.length}</span>
          </SectionHead>
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Who</TableHead>
                  <TableHead>Wants to use</TableHead>
                  <TableHead>Reason</TableHead>
                  <TableHead>Asked</TableHead>
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {w.reqs.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell className="strong">{r.who}</TableCell>
                    <TableCell>
                      <span className="mono">{r.acct.split("@")[0]}</span>{" "}
                      <span className="text-muted-foreground">on {r.acct.split("@")[1]}</span>
                    </TableCell>
                    <TableCell>{r.reason}</TableCell>
                    <TableCell className="text-muted-foreground">{ago(r.asked)}</TableCell>
                    <TableCell className="num">
                      {r.status === "denied" ? (
                        <>
                          <span className="text-muted-foreground">Declined by {r.by}</span>{" "}
                          <Button
                            variant="ghost"
                            size="sm"
                            type="button"
                            aria-label={`Clear ${r.who}'s declined request`}
                            onClick={() => set((x) => ({ ...x, reqs: x.reqs.filter((q) => q.id !== r.id) }))}
                          >
                            Clear
                          </Button>
                        </>
                      ) : (
                        <>
                          <Button
                            size="sm"
                            type="button"
                            title={
                              r.who === ME
                                ? "Your own request needs a second user. This stands in for Dana Okafor approving it."
                                : undefined
                            }
                            aria-label={`Approve ${r.who}'s request`}
                            onClick={() => approve(r)}
                          >
                            {r.who === ME ? "Approve as Dana Okafor" : "Approve"}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-(--destructive-text)"
                            type="button"
                            aria-label={`Decline ${r.who}'s request`}
                            onClick={() => deny(r)}
                          >
                            Decline
                          </Button>
                        </>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(view)} aria-label="Show">
          {(
            [
              ["all", "All", w.sess.length],
              ["live", "Live", now.length],
              ["ended", "Ended", ended.length],
            ] as const
          ).map(([k, l, n]) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setView(k)}>
              {l}
              <span className="n">{n}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {list.length === 0 ? (
        <Empty icon="clock">
          <b>{view === "live" ? "Nobody is connected." : "No sessions yet."}</b> Sessions appear here as soon as a user
          or agent opens a connection to a resource. Use “Start a session” to open one.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table className="br-sess">
            <TableHeader>
              <TableRow>
                <TableHead>Who</TableHead>
                <TableHead>Account on resource</TableHead>
                <TableHead>Started</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((s) => (
                <TableRow key={s.id} className={striking === s.id ? "br-strike" : undefined}>
                  <TableCell>
                    <a className="strong" href={sl(s.id)}>
                      {s.who}
                    </a>
                  </TableCell>
                  <TableCell>
                    <span className="mono">{s.acct}</span> <span className="text-muted-foreground">on {s.res}</span>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{ago(s.started)}</TableCell>
                  <TableCell className="br-dur">{dur((s.ended ?? NOW) - s.started)}</TableCell>
                  <TableCell>
                    {s.ended === null ? (
                      <span className="br-live">
                        <i />
                        Live<span className="text-muted-foreground small"> · ends in {dur(left(w, s))}</span>
                      </span>
                    ) : (
                      <span className="text-muted-foreground">{s.how}</span>
                    )}
                  </TableCell>
                  <TableCell className="num">
                    {s.ended === null ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-(--destructive-text)"
                        type="button"
                        disabled={striking !== null}
                        aria-label={`Terminate ${s.who} on ${s.res}`}
                        onClick={() => stop(s)}
                      >
                        Terminate
                      </Button>
                    ) : (
                      <Button asChild variant="ghost" size="sm">
                        <a href={cl(s.id)} aria-label={`Open recording of ${s.id}`}>
                          Recording
                        </a>
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

function SessionDetail({ id, say }: { id: string; say: PageProps["say"] }) {
  const [w, set] = useBroker();
  const s = w.sess.find((x) => x.id === id);
  if (!s) return <NotFound what="session" id={id} back={["Sessions", `${H}/sessions`]} />;
  const isLive = s.ended === null;
  const lines = isLive ? liveLines(s) : (w.recs[s.id] ?? []);
  const at = (t: number) => (
    <time dateTime={isoUtc(t)} title={timeTitle(t)}>
      {localDateTime(t)} <span className="text-muted-foreground">· {ago(t)}</span>
    </time>
  );
  return (
    <section>
      <Crumbs trail={[["Sessions", `${H}/sessions`], [s.id]]} />
      <Head title={`${s.who} on ${s.res}`}>
        {isLive ? (
          <Button variant="destructive" type="button" onClick={() => terminate(set, s, say)}>
            Terminate session
          </Button>
        ) : (
          w.recs[s.id] && (
            <Button asChild variant="outline">
              <a href={cl(s.id)}>Open recording</a>
            </Button>
          )
        )}
      </Head>
      <div className="br-detail">
        <div className="br-detail-side">
          <Card variant="panel" className="panel block" role="region" aria-labelledby="br-d-facts">
            <h2 id="br-d-facts">Details</h2>
            <Facts
              rows={[
                [
                  "Status",
                  isLive ? (
                    <span className="br-live">
                      <i />
                      Live
                    </span>
                  ) : (
                    s.how
                  ),
                ],
                ["Who", s.who],
                [
                  "Account",
                  <>
                    <span className="mono">{s.acct}</span>
                    <span className="br-sub">on {s.res}</span>
                  </>,
                ],
                ["Reason given", s.reason || "None given"],
                ["Approved by", s.by],
                ["Started", at(s.started)],
                [isLive ? "Open for" : "Lasted", dur((s.ended ?? NOW) - s.started)],
                ...(isLive
                  ? ([["Ends", `In ${dur(left(w, s))}, at the ${w.cfg.maxLen} limit`]] as [string, React.ReactNode][])
                  : ([["Ended", at(s.ended!)]] as [string, React.ReactNode][])),
              ]}
            />
          </Card>
          {isLive && (
            <Card variant="panel" className="panel block" role="region" aria-labelledby="br-d-connect">
              <h2 id="br-d-connect">Connect</h2>
              <p className="text-muted-foreground small">
                Run this in a terminal. The password is never shown: the broker types it in for you.
              </p>
              <CommandBox cmd={cmdOf(s)} say={say} />
            </Card>
          )}
        </div>
        <Card variant="panel" className="panel block" role="region" aria-labelledby="br-d-tx">
          <SectionHead>
            <h2 id="br-d-tx">{isLive ? "Transcript so far" : "Transcript"}</h2>
            <span className="n">{plural(lines.length, "line")}</span>
          </SectionHead>
          <Tx lines={lines} blocked={w.cfg.blocked} />
        </Card>
      </div>
    </section>
  );
}

export function Sessions({ sub, say }: PageProps) {
  return sub ? <SessionDetail key={sub} id={dec(sub)} say={say} /> : <SessionList say={say} />;
}
