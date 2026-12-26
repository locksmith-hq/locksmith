// Access Broker > Sessions on real data: every database session an agent opened through Locksmith, or was refused, from
// the audit ledger, and ending one that is open.
import { useCallback, useEffect, useRef, useState } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import type { AuditEvent } from "@locksmith/control-plane-client";
import { Head, Icon, When, type PageProps } from "../kit";
import { refName, send } from "../live";
import { kb } from "../session-actions";
import { useBindings } from "./bindings-data";
import { databaseSessions, mergeEvents, type DbSession, type DbStatus } from "./broker-live-data";
import "./broker.css";

const STATUS: Record<DbStatus, string> = { open: "Open", ended: "Ended", refused: "Refused" };
/** While a session is open its end is looked for this often. */
const REFRESH_MS = 10_000;

const lastedOf = (s: number) =>
  s < 1 ? "Under 1 s" : s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;

export function LiveSessions({ say }: PageProps) {
  const [bindings] = useBindings();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [signedIn, setSignedIn] = useState<ReadonlySet<string>>(new Set());
  const [next, setNext] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState(false);
  const [ending, setEnding] = useState<DbSession | null>(null);
  const [f, setF] = useState<FilterValue>({});
  const first = useRef(true);

  // The newest page and which agent sessions are live. Older pages already read stay, and so does their cursor.
  const read = useCallback(async () => {
    try {
      const [page, sessions] = await Promise.all([
        send((r) => r.databaseSessionEvents(null)),
        send((r) => r.sessions()),
      ]);
      setEvents((all) => mergeEvents(all, page?.events ?? []));
      setSignedIn(new Set((sessions ?? []).filter((s) => s.state === "active").map((s) => s.id)));
      if (first.current) setNext(page?.next ?? null);
      first.current = false;
      setFailed("");
    } catch (e) {
      setFailed((e as Error).message);
    } finally {
      setLoaded(true);
    }
  }, []);
  useEffect(() => void read(), [read]);

  const rows = databaseSessions(events, signedIn);
  const anyOpen = rows.some((r) => r.status === "open");
  useEffect(() => {
    if (!anyOpen) return;
    const t = setInterval(() => document.visibilityState === "visible" && void read(), REFRESH_MS);
    return () => clearInterval(t);
  }, [anyOpen, read]);

  const older = async () => {
    setBusy(true);
    try {
      const page = await send((r) => r.databaseSessionEvents(next));
      setEvents((all) => mergeEvents(all, page?.events ?? []));
      setNext(page?.next ?? null);
    } catch (e) {
      setFailed((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const end = async (s: DbSession) => {
    try {
      await send((r) => r.revokeSessions([s.agentSession!], false));
      say(`Ended ${refName(s.agent)}'s session. Its queries stop within 10 seconds.`);
      await read();
    } catch (e) {
      setFailed((e as Error).message);
    }
  };

  /** The database's own name where its binding is known, else the secret's. */
  const databaseOf = (s: DbSession) => {
    const b = bindings.find((x) => x.kind === "pg" && `secret:${x.spec["secret_id"]}` === s.secret);
    return b && typeof b.spec["database"] === "string" ? b.spec["database"] : refName(s.secret);
  };
  const picked = (key: string, value: string) => !f[key]?.length || f[key].includes(value);
  const shown = rows.filter(
    (r) => picked("status", STATUS[r.status]) && picked("agent", refName(r.agent)) && picked("database", databaseOf(r)),
  );
  const options = (of: (r: DbSession) => string) => [...new Set(rows.map(of))].sort();

  return (
    <section>
      <Head
        title="Sessions"
        tools={
          rows.length > 0 ? (
            <FilterBar
              onChange={setF}
              filters={[
                { key: "status", label: "Status", options: Object.values(STATUS) },
                { key: "agent", label: "Agent", options: options((r) => refName(r.agent)) },
                { key: "database", label: "Database", options: options(databaseOf) },
              ]}
            />
          ) : null
        }
      />
      {failed && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
      {!loaded ? (
        <p className="m-0 text-muted-foreground" role="status">
          Loading sessions…
        </p>
      ) : rows.length === 0 ? (
        !failed && (
          <EmptyState
            kind="first-use"
            title="No database sessions yet"
            action={
              <Button asChild>
                <a href="#/projects">
                  <Icon name="db" />
                  Open a project
                </a>
              </Button>
            }
          >
            Add a PostgreSQL database to a project's secrets and give an agent access to it. Each query the agent runs
            is listed here, and you can end one that is still running.
          </EmptyState>
        )
      ) : shown.length === 0 ? (
        <EmptyState kind="no-results" size="compact" title="No session matches">
          Clear the filters to see every session read so far.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Agent</TableHead>
                <TableHead>Database</TableHead>
                <TableHead>Started</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Data returned</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((s) => (
                <TableRow key={s.id}>
                  <TableCell>
                    {s.agentSession ? (
                      <a className="strong" href={`#/access/sessions/${encodeURIComponent(s.agentSession)}`}>
                        {refName(s.agent)}
                      </a>
                    ) : (
                      <span className="strong">{refName(s.agent)}</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <span className="mono">{databaseOf(s)}</span>
                    {s.address && <span className="br-sub">{s.address}</span>}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    <When at={s.started} />
                  </TableCell>
                  <TableCell className="br-dur">{s.lasted === undefined ? "—" : lastedOf(s.lasted)}</TableCell>
                  <TableCell className="br-dur">{s.received === undefined ? "—" : kb(s.received)}</TableCell>
                  <TableCell>
                    {s.status === "open" ? (
                      <span className="br-live">
                        <i />
                        Open
                      </span>
                    ) : (
                      <span className={s.status === "refused" ? "text-(--destructive-text)" : "text-muted-foreground"}>
                        {s.status === "refused" ? `Refused: ${s.how}` : s.how}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="num">
                    {s.status === "open" && (
                      <Button
                        variant="ghost"
                        size="sm"
                        type="button"
                        className="text-(--destructive-text)"
                        aria-label={`End ${refName(s.agent)}'s session on ${databaseOf(s)}`}
                        onClick={() => setEnding(s)}
                      >
                        End session
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {next && (
        <Button variant="outline" size="sm" type="button" className="mt-4" disabled={busy} onClick={() => void older()}>
          Load older
        </Button>
      )}
      <ConfirmDialog
        danger
        open={ending !== null}
        onClose={() => setEnding(null)}
        onConfirm={() => end(ending!)}
        title={ending ? `End ${refName(ending.agent)}'s session?` : ""}
        confirmLabel="End session"
      >
        Within 10 seconds its queries stop, and so does everything else the agent does in this session. It keeps its
        access and can connect again. To keep it out of this database, remove its access to the secret.
      </ConfirmDialog>
    </section>
  );
}
