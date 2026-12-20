// The KMS pages' shared pieces, drawn the same on sample data (./kms.tsx) and on the control plane (./kms-live.tsx):
// a key's type, status and rotation; the summary over the keys; a filter bar with a search; the pager under every list;
// the per-day usage chart; the activity log; and the grid of who may do what with a key. Filtering and paging rules
// are in ./kms-view.ts.
import { useState, type ReactNode } from "react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { FilterBar } from "@locksmith-hq/ui/filter-bar";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Meter } from "@locksmith-hq/ui/meter";
import { Pagination, PaginationContent, PaginationEllipsis, PaginationItem } from "@locksmith-hq/ui/pagination";
import { Pill } from "@locksmith-hq/ui/pill";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Stat } from "@locksmith-hq/ui/stat";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Dropdown, Option } from "../../Dropdown";
import { Icon, ago, inTime, localDay, plural } from "../kit";
import { timeTitle } from "../time";
import { USAGE_LABEL, opLabel, specInfo, type LogRow } from "./kms-live-data";
import {
  PAGE_SIZE,
  PAGE_SIZES,
  STATUS_LABEL,
  dailyOps,
  filterLog,
  logFilters,
  pageItems,
  paginate,
  rotationOf,
  type FilterSpec,
  type KeyStatus,
  type KeyView,
  type Page,
  type Picks,
  type keySummary,
} from "./kms-view";

const DAY = 86_400;
const days = (n: number) => plural(n, "day");

/** A key's state as a lamp: green when on, red while it waits for deletion. */
export function StatusPill({ status, deleteAt }: { status: KeyStatus; deleteAt?: number | null }) {
  return (
    <Pill tone={status === "enabled" ? "live" : status === "pending_deletion" ? "danger" : undefined}>
      {status === "pending_deletion" && deleteAt ? `Deleted ${inTime(deleteAt)}` : STATUS_LABEL[status]}
    </Pill>
  );
}

/** A key's type and what it is for, in one cell. */
export function KeyType({ spec }: { spec: string }) {
  const info = specInfo(spec);
  return (
    <div className="kms-type">
      <span>{info.name}</span>
      <span className="kms-sub">{USAGE_LABEL[info.usage]}</span>
    </div>
  );
}

/** A key's current version and its rotation in one cell: the schedule, and when the next one is due or how late. */
export function RotationCell({
  version,
  every,
  k,
  now,
}: {
  version: number;
  every: number | null | undefined;
  k: KeyView;
  now: number;
}) {
  const r = rotationOf(k, now);
  return (
    <div className="kms-type">
      <span>
        <span className="mono">v{version}</span>
        <span className="kms-sub"> · {every ? `every ${days(every)}` : "manual"}</span>
      </span>
      {r === "overdue" ? (
        <span className="kms-warn">Overdue by {days(Math.max(1, Math.floor((now - k.due!) / DAY)))}</span>
      ) : k.due !== null && k.status === "enabled" ? (
        <span className={r === "soon" ? "kms-soon" : "kms-sub"}>Next {inTime(k.due)}</span>
      ) : null}
    </div>
  );
}

/** A small line of recent daily counts, oldest first, with the total beside it. */
export function Spark({ values, label }: { values: number[]; label: string }) {
  const total = values.reduce((a, b) => a + b, 0);
  const hi = Math.max(1, ...values);
  const pts = values
    .map((v, i) => `${((i / Math.max(1, values.length - 1)) * 60).toFixed(1)},${(17 - (v / hi) * 14).toFixed(1)}`)
    .join(" ");
  return (
    <span className="kms-spark" title={label}>
      <svg viewBox="0 0 60 18" aria-hidden="true" data-quiet={total === 0 || undefined}>
        <polyline points={pts} />
      </svg>
      <span className="mono">{total.toLocaleString()}</span>
      <span className="sr-only">{label}</span>
    </span>
  );
}

/** The search and the filter picks of one list. `clear` empties both and redraws the filter bar. */
export function useListFilter() {
  const [q, setQ] = useState("");
  const [picks, setPicks] = useState<Picks>({});
  const [gen, setGen] = useState(0);
  return {
    q,
    setQ,
    picks,
    setPicks,
    gen,
    /** True when the search or a filter narrows the list. */
    narrowed: q.trim() !== "" || Object.keys(picks).length > 0,
    clear: () => {
      setQ("");
      setPicks({});
      setGen((n) => n + 1);
    },
  };
}
type ListFilter = ReturnType<typeof useListFilter>;

/** A filter bar with a search in front. */
export function ListFilters({
  state,
  filters,
  label,
  placeholder,
}: {
  state: ListFilter;
  filters: FilterSpec[];
  label: string;
  placeholder: string;
}) {
  return (
    <FilterBar key={state.gen} className="mb-4" filters={filters} defaultValue={state.picks} onChange={state.setPicks}>
      <InputGroup className="h-8 w-full sm:w-64">
        <InputGroupAddon>
          <Icon name="search" />
        </InputGroupAddon>
        <InputGroupInput
          type="search"
          aria-label={label}
          placeholder={placeholder}
          value={state.q}
          onChange={(e) => state.setQ(e.target.value)}
        />
      </InputGroup>
    </FilterBar>
  );
}

/** Shown when the search or the filters leave nothing. */
export function NoMatch({ what, onClear }: { what: string; onClear: () => void }) {
  return (
    <EmptyState
      kind="no-results"
      size="compact"
      title={`No ${what} matches`}
      action={
        <Button variant="outline" size="sm" type="button" onClick={onClear}>
          Clear filters
        </Button>
      }
    >
      Clear the filters or the search to see everything.
    </EmptyState>
  );
}

/**
 * One page of `rows` and the pager for it. The page goes back to the first whenever `reset` changes (a new search or
 * filter), and the size is the person's to pick.
 */
export function usePaging<T>(rows: readonly T[], reset: string, noun: string) {
  const [page, setPage] = useState(1);
  const [size, setSize] = useState<number>(PAGE_SIZE);
  const [seen, setSeen] = useState(reset);
  if (seen !== reset) {
    setSeen(reset);
    setPage(1);
  }
  const view = paginate(rows, page, size);
  return {
    view,
    pager: (
      <Pager
        view={view}
        size={size}
        noun={noun}
        onPage={setPage}
        onSize={(n) => {
          setSize(n);
          setPage(1);
        }}
      />
    ),
  };
}

/** "11–20 of 34 keys", the rows per page, and the page buttons. Hidden when there is nothing to page. */
function Pager({
  view,
  size,
  noun,
  onPage,
  onSize,
}: {
  view: Page<unknown>;
  size: number;
  noun: string;
  onPage: (n: number) => void;
  onSize: (n: number) => void;
}) {
  if (view.total <= PAGE_SIZES[0]) return null;
  return (
    <div className="kms-pager">
      <span className="kms-sub" aria-live="polite">
        {view.from}–{view.to} of {plural(view.total, noun)}
      </span>
      <Dropdown aria-label="Rows per page" value={String(size)} onChange={(x) => onSize(Number(x))}>
        {PAGE_SIZES.map((n) => (
          <Option key={n} value={String(n)}>
            {n} per page
          </Option>
        ))}
      </Dropdown>
      {view.pages > 1 && (
        <Pagination className="mx-0 w-auto">
          <PaginationContent>
            <PaginationItem>
              <Button
                variant="ghost"
                size="sm"
                type="button"
                aria-label="Previous page"
                disabled={view.page === 1}
                onClick={() => onPage(view.page - 1)}
              >
                Previous
              </Button>
            </PaginationItem>
            {pageItems(view.page, view.pages).map((n, i) =>
              n === "gap" ? (
                <PaginationItem key={`gap${i}`}>
                  <PaginationEllipsis />
                </PaginationItem>
              ) : (
                <PaginationItem key={n}>
                  <Button
                    variant={n === view.page ? "outline" : "ghost"}
                    size="icon"
                    type="button"
                    aria-label={`Page ${n}`}
                    aria-current={n === view.page ? "page" : undefined}
                    onClick={() => onPage(n)}
                  >
                    {n}
                  </Button>
                </PaginationItem>
              ),
            )}
            <PaginationItem>
              <Button
                variant="ghost"
                size="sm"
                type="button"
                aria-label="Next page"
                disabled={view.page === view.pages}
                onClick={() => onPage(view.page + 1)}
              >
                Next
              </Button>
            </PaginationItem>
          </PaginationContent>
        </Pagination>
      )}
    </div>
  );
}

/** Used against a plan limit, as a meter; a plan with no limit says so. */
const Limit = ({ used, limit }: { used: number; limit: number | null }) =>
  limit === null ? <>No plan limit</> : <Meter label="Plan limit" value={used} max={limit} />;

/** A Settings row of the plan: what is counted, against its limit as a meter, or the count alone with no limit. */
export const PlanLine = ({
  title,
  about,
  used,
  limit,
}: {
  title: string;
  about: string;
  used: number;
  limit: number | null;
}) => (
  <SettingRow title={title} about={about}>
    {limit === null ? (
      <span className="set-fixed">
        {used.toLocaleString()} <span className="text-muted-foreground">· No limit</span>
      </span>
    ) : (
      <Meter className="w-56" label={title} value={used} max={limit} />
    )}
  </SettingRow>
);

/**
 * The strip over the keys list: how many keys against the plan, how many are enabled, rotations that are late or
 * due, and this month's operations against the plan with their last two weeks.
 */
export function KmsStats({
  summary,
  keysLimit,
  operations,
  operationsLimit,
  perDay,
}: {
  summary: ReturnType<typeof keySummary>;
  keysLimit: number | null;
  /** Operations this month; null when they could not be read. */
  operations: number | null;
  operationsLimit: number | null;
  /** Operations per day, oldest first. */
  perDay: number[];
}) {
  return (
    <div className="kms-stats" role="group" aria-label="Key summary">
      <Stat label="Keys" value={summary.total} note={<Limit used={summary.total} limit={keysLimit} />} />
      <Stat
        label="Enabled"
        value={summary.enabled}
        tone={summary.total && summary.enabled === summary.total ? "live" : undefined}
        note={
          summary.total === summary.enabled
            ? "None disabled or scheduled for deletion"
            : `${summary.total - summary.enabled} disabled or scheduled for deletion`
        }
      />
      <Stat
        label="Rotation overdue"
        value={summary.overdue}
        tone={summary.overdue ? "danger" : summary.soon ? "warning" : undefined}
        note={summary.soon ? `${summary.soon} more due within 14 days` : "None due within 14 days"}
      />
      <Stat
        label="Operations this month"
        value={operations === null ? "—" : operations.toLocaleString()}
        spark={perDay.some((n) => n > 0) ? perDay : undefined}
        note={operations === null ? "Usage could not be read" : <Limit used={operations} limit={operationsLimit} />}
      />
    </div>
  );
}

const USAGE_CHART: ChartConfig = {
  ok: { label: "Succeeded", color: "var(--chart-1)" },
  refused: { label: "Refused", color: "var(--chart-5)" },
};
const axis = { tickLine: false, axisLine: false, tickMargin: 8 } as const;

/** Operations per day, succeeded and refused stacked, from the log rows read. */
export function UsageChart({
  rows,
  now,
  keyId,
  span = 14,
}: {
  rows: LogRow[];
  now: number;
  keyId?: string;
  span?: number;
}) {
  const data = dailyOps(rows, now, span, keyId).map((d) => ({
    ...d,
    label: localDay(d.day),
  }));
  const total = data.reduce((a, d) => a + d.ok + d.refused, 0);
  const refused = data.reduce((a, d) => a + d.refused, 0);
  return (
    <figure className="kms-chart m-0">
      <figcaption>
        <span className="kms-chart-title">
          <b>Operations per day</b>
          <span className="kms-sub">
            Last {span} days · {total.toLocaleString()} in all
          </span>
        </span>
        {total > 0 && (
          <span className="kms-legend">
            <span>
              <i data-k="ok" aria-hidden="true" />
              Succeeded
            </span>
            <span>
              <i data-k="refused" aria-hidden="true" />
              Refused {refused > 0 && <span className="mono">{refused.toLocaleString()}</span>}
            </span>
          </span>
        )}
      </figcaption>
      {total === 0 ? (
        <p className="kms-sub py-6 text-center">No operations in the last {span} days.</p>
      ) : (
        <ChartContainer config={USAGE_CHART} className="h-44 w-full">
          <BarChart data={data} margin={{ left: 0, right: 8, top: 8 }}>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="label" {...axis} minTickGap={24} />
            <YAxis allowDecimals={false} width={28} {...axis} />
            <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
            <Bar dataKey="ok" stackId="a" fill="var(--color-ok)" maxBarSize={18} />
            <Bar dataKey="refused" stackId="a" fill="var(--color-refused)" radius={[3, 3, 0, 0]} maxBarSize={18} />
          </BarChart>
        </ChartContainer>
      )}
    </figure>
  );
}

/** Where a key or a client opens, by the log's names; a key or client that is gone gets no link. */
export interface LogLinks {
  key: (r: LogRow) => string | null;
  client: (who: string) => string | null;
}

/** The log as a table: when, who, what, on which key, and how it ended (with the reason for a refusal). */
function LogTable({ rows, links, hideKey }: { rows: LogRow[]; links: LogLinks; hideKey?: boolean }) {
  const data: DataTableRow[] = rows.map((r) => {
    const kh = links.key(r);
    const ch = r.by === "agent" ? links.client(r.who) : null;
    return {
      id: r.id,
      bad: r.result !== "ok",
      time: <span title={timeTitle(r.at)}>{ago(r.at)}</span>,
      who: ch ? (
        <a className="mono" href={ch}>
          {r.who}
        </a>
      ) : (
        <span className={r.by === "agent" ? "mono" : undefined}>{r.who}</span>
      ),
      action: (
        <>
          {r.action}
          {r.about && <span className="text-muted-foreground"> for {r.about}</span>}
        </>
      ),
      key: (
        <>
          {kh ? (
            <a className="mono" href={kh}>
              {r.key}
            </a>
          ) : (
            <span className="mono text-muted-foreground">{r.key || r.keyId || "Workspace"}</span>
          )}
          {r.version !== undefined && r.by === "agent" && (
            <span className="mono text-muted-foreground"> v{r.version}</span>
          )}
        </>
      ),
      result:
        r.result === "ok" ? (
          <Pill tone="live">{r.by === "agent" ? "OK" : "Done"}</Pill>
        ) : (
          <>
            <Pill tone="danger">{r.result === "error" ? "Failed" : "Denied"}</Pill>
            <span className="kms-reason">{r.why}</span>
          </>
        ),
    };
  });
  return (
    <div className="table-wrap kms-log">
      <DataTable
        columns={[
          { key: "time", label: "Time", muted: true },
          { key: "who", label: "Who" },
          { key: "action", label: "Action" },
          ...(hideKey ? [] : [{ key: "key", label: "Key" }]),
          { key: "result", label: "Result" },
        ]}
        rows={data}
      />
    </div>
  );
}

/**
 * The log with its filter bar and pager: the Activity page, and a key's Activity tab (`keyId`, without the key
 * filter and column). `footer` goes under the pager, such as a way to read older entries.
 */
export function LogView({
  rows,
  now,
  links,
  keyId,
  client = "Client",
  empty,
  footer,
}: {
  rows: LogRow[];
  now: number;
  links: LogLinks;
  keyId?: string;
  client?: string;
  empty: ReactNode;
  footer?: ReactNode;
}) {
  const f = useListFilter();
  const mine = keyId === undefined ? rows : rows.filter((r) => r.keyId === keyId);
  const shown = filterLog(mine, f.q, f.picks, now);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks, keyId]), "event");
  return (
    <>
      <ListFilters
        state={f}
        filters={logFilters(mine, { client, keys: keyId === undefined })}
        label="Search activity"
        placeholder={keyId === undefined ? "Key, client or reason" : "Client, action or reason"}
      />
      {mine.length === 0 ? (
        empty
      ) : shown.length === 0 ? (
        <NoMatch what="activity" onClear={f.clear} />
      ) : (
        <>
          <LogTable rows={view.rows} links={links} hideKey={keyId !== undefined} />
          {pager}
        </>
      )}
      {footer}
    </>
  );
}

/** One row of an access grid: a client on a key's page, or a key on a client's page. */
export interface GridRow {
  id: string;
  label: ReactNode;
  /** The words the grid's search looks in. */
  search: string;
  /** The operations this row can have; the others show a dash ("Does not apply" to a screen reader). */
  supports: readonly string[];
  granted: readonly string[];
  /** Why an operation does not apply, as the dash's title. */
  naTitle?: string;
  busy?: boolean;
  /** The checkbox's name for one operation: "ci may encrypt with orders". */
  aria: (op: string) => string;
}

const WITH = "Has access";
const WITHOUT = "No access";

/**
 * Who may do what, one row each and one column per operation, as checkboxes. With many rows it gets a search, an
 * access filter and pages.
 */
export function AccessGrid({
  rows,
  cols,
  head,
  caption,
  noun,
  onToggle,
}: {
  rows: GridRow[];
  cols: readonly string[];
  head: string;
  caption: string;
  noun: string;
  onToggle: (row: GridRow, op: string, on: boolean) => void;
}) {
  const f = useListFilter();
  const many = rows.length > 8;
  const q = f.q.trim().toLowerCase();
  const shown = rows.filter(
    (r) =>
      r.search.toLowerCase().includes(q) &&
      (!f.picks.access?.length || f.picks.access.includes(r.granted.length ? WITH : WITHOUT)),
  );
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks]), noun);
  return (
    <>
      {many && (
        <ListFilters
          state={f}
          filters={[{ key: "access", label: "Access", options: [WITH, WITHOUT] }]}
          label={`Search ${noun}s`}
          placeholder={`Find a ${noun}`}
        />
      )}
      {shown.length === 0 ? (
        <NoMatch what={noun} onClear={f.clear} />
      ) : (
        <div className="table-wrap">
          <Table className="matrix">
            <caption className="sr-only">{caption}</caption>
            <TableHeader>
              <TableRow>
                <TableHead>{head}</TableHead>
                {cols.map((o) => (
                  <TableHead key={o} className="c">
                    {opLabel(o)}
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {view.rows.map((r) => (
                <TableRow key={r.id}>
                  <TableHead scope="row">{r.label}</TableHead>
                  {cols.map((o) => (
                    <TableCell key={o} className="c">
                      {r.supports.includes(o) ? (
                        <Checkbox
                          aria-label={r.aria(o)}
                          checked={r.granted.includes(o)}
                          disabled={r.busy}
                          onCheckedChange={(on) => onToggle(r, o, on === true)}
                        />
                      ) : (
                        <span className="na" title={r.naTitle}>
                          <span aria-hidden="true">—</span>
                          <span className="sr-only">Does not apply</span>
                        </span>
                      )}
                    </TableCell>
                  ))}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {pager}
    </>
  );
}

/** The changes that cannot be taken back lightly, set apart in a red-edged panel of their own. */
export function HazardPanel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card variant="panel" className="panel block kms-danger" role="region" aria-labelledby="kms-danger">
      <h2 id="kms-danger">{title}</h2>
      {children}
    </Card>
  );
}
