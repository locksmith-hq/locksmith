// Administration > Diagnostics (self-hosted installs): the server's recent log events, with filters, a side panel that
// shows one event, and an export to a file. Every event was redacted when it was logged; an export is scanned again
// on the server and written to the audit ledger. Nothing here sends logs anywhere but this browser.
import { useEffect, useRef, useState } from "react";
import { Download, ScrollText, Search } from "lucide-react";
import type { DiagnosticExportFormat, DiagnosticLog, DiagnosticLogFilter } from "@locksmith/control-plane-client";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@locksmith-hq/ui/field";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Pagination, PaginationContent, PaginationItem } from "@locksmith-hq/ui/pagination";
import { Pill } from "@locksmith-hq/ui/pill";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@locksmith-hq/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { saveFile } from "./audit-export";
import {
  FORMATS,
  LEVELS,
  WINDOWS,
  attributeText,
  exportFilterOf,
  levelOf,
  logFilterOf,
  matchesLog,
  sampleLogs,
} from "./diagnosticsRules";
import { Head, warn } from "./kit";
import { isLive, send } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { localDateTime, shortWhen, timeTitle, useTimeZonePref } from "./time";

/** Events per page. */
const PAGE = 50;

type Page = { key: string; items: DiagnosticLog[]; next: string | null; held: number; capacity: number };

/** One event's level as a status pill. */
function Level({ severity }: { severity: string }) {
  const l = levelOf(severity);
  return <Pill {...(l.tone ? { tone: l.tone } : {})}>{l.label}</Pill>;
}

/**
 * Every part of the side panel lays its facts out the same way, as the approvals panel does: one label width for all,
 * so values line up from part to part, and rows at their natural height rather than stretched to fill the panel.
 */
const PANEL_FACTS =
  "grid-cols-[165px_minmax(0,1fr)] gap-x-6 gap-y-2 [&>dd]:flex [&>dd]:min-h-6 [&>dd]:min-w-0 [&>dd]:items-center [&>dt]:leading-6 [&>dt]:wrap-anywhere";

/** One titled part of the side panel: a small heading over a card. */
function PanelPart({ title, count, children }: { title: string; count?: number; children: React.ReactNode }) {
  const id = `log-part-${title.toLowerCase().replace(/\W+/g, "-")}`;
  return (
    <section className="grid gap-1.5" aria-labelledby={id}>
      <h3
        id={id}
        className="m-0 flex items-center gap-2 text-xs font-medium tracking-wide text-muted-foreground uppercase"
      >
        {title}
        {count !== undefined && (
          <span className="ml-auto text-xs font-normal tracking-normal normal-case tabular-nums">
            {count === 1 ? "1 attribute" : `${count} attributes`}
          </span>
        )}
      </h3>
      <Card variant="panel" className="px-4 py-3">
        {children}
      </Card>
    </section>
  );
}

/** The side panel: one event, as data. Times are in the viewer's zone only. */
function LogPanel({ log, onClose }: { log: DiagnosticLog | null; onClose: () => void }) {
  const attrs = Object.entries(log?.attributes ?? {}).sort(([a], [b]) => a.localeCompare(b));
  return (
    <Sheet open={log !== null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-[560px]">
        {log && (
          <>
            <SheetHeader className="gap-1.5 border-b border-border">
              <SheetTitle className="flex min-w-0 items-center gap-2 pr-8">
                <Level severity={log.severity_text} />
                <span className="truncate">{log.body}</span>
              </SheetTitle>
              <SheetDescription className="sr-only">
                {`${levelOf(log.severity_text).label} event from ${log.service}`}
              </SheetDescription>
            </SheetHeader>
            <SheetBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-3 pt-4">
              <PanelPart title="Event">
                <Facts
                  className={PANEL_FACTS}
                  items={[
                    { label: "Message", value: log.body },
                    {
                      label: "Service",
                      value: <span className="mono">{log.service}</span>,
                    },
                    {
                      label: "Time",
                      value: <time dateTime={log.timestamp}>{localDateTime(log.timestamp, { zone: true })}</time>,
                    },
                  ]}
                />
              </PanelPart>
              {(log.trace_id || log.span_id) && (
                <PanelPart title="Trace">
                  <Facts
                    className={PANEL_FACTS}
                    items={[
                      ...(log.trace_id
                        ? [
                            {
                              label: "Trace",
                              value: <span className="mono wrap-anywhere">{log.trace_id}</span>,
                            },
                          ]
                        : []),
                      ...(log.span_id
                        ? [
                            {
                              label: "Span",
                              value: <span className="mono">{log.span_id}</span>,
                            },
                          ]
                        : []),
                    ]}
                  />
                </PanelPart>
              )}
              {attrs.length > 0 && (
                <PanelPart title="Attributes" count={attrs.length}>
                  <Facts
                    className={PANEL_FACTS}
                    items={attrs.map(([k, v]) => ({
                      label: k,
                      value: <span className="mono wrap-anywhere">{attributeText(v)}</span>,
                    }))}
                  />
                </PanelPart>
              )}
            </SheetBody>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

/** The export form, in a centred modal: a format and a range; the page's level and search filters apply too. */
function ExportLogs({
  filter,
  onClose,
  say,
}: {
  filter: DiagnosticLogFilter;
  onClose: () => void;
  say: (note: string) => void;
}) {
  const [format, setFormat] = useState<DiagnosticExportFormat>("ndjson");
  const [range, setRange] = useState("all");
  const [busy, setBusy] = useState(false);
  const narrowed = Boolean(filter.level?.length || filter.q || filter.trace_id);
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const secs = WINDOWS.find(([w]) => w === range)?.[1] ?? null;
    const f = exportFilterOf(filter, secs);
    if (!isLive()) {
      say("Sample data: there are no server logs to export");
      onClose();
      return;
    }
    setBusy(true);
    send((r) => r.exportDiagnosticLogs(format, f))
      .then((file) => {
        if (!file) return;
        saveFile(file.name, file.text, file.type);
        say(`Downloaded ${file.name}`);
        onClose();
      }, warn)
      .finally(() => setBusy(false));
  };
  return (
    <Modal onClose={onClose}>
      <form onSubmit={submit} className="contents">
        <ModalHeader>
          <ModalTitle>Export logs</ModalTitle>
          <ModalDescription>
            Download the server's recent log events as a file. Secrets are always redacted. The export is recorded in
            Activity.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid gap-5">
          <FieldSet>
            <FieldLegend variant="label">Format</FieldLegend>
            <RadioGroup
              value={format}
              onValueChange={(v) => setFormat(v as DiagnosticExportFormat)}
              aria-label="Format"
            >
              {FORMATS.map(([v, t, d]) => (
                <FieldLabel key={v} htmlFor={`logs-format-${v}`}>
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldTitle>{t}</FieldTitle>
                      <FieldDescription>{d}</FieldDescription>
                    </FieldContent>
                    <RadioGroupItem value={v} id={`logs-format-${v}`} />
                  </Field>
                </FieldLabel>
              ))}
            </RadioGroup>
          </FieldSet>
          <Field>
            <FieldLabel id="logs-range">Range</FieldLabel>
            <ToggleGroup
              type="single"
              value={range}
              onValueChange={(v) => v && setRange(v)}
              aria-labelledby="logs-range"
              className="w-full"
            >
              {[...WINDOWS.map(([w]) => w), "all"].map((w) => (
                <ToggleGroupItem key={w} value={w} className="min-w-fit flex-1 px-2">
                  {w === "all" ? "All" : w}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            <FieldDescription>
              {range === "all" ? "Everything the server still holds. " : ""}
              {narrowed
                ? "Only events that match the page's level and search filters."
                : "Every level. Filter the page first to export less."}
            </FieldDescription>
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button type="submit" disabled={busy}>
            <Download />
            Export
          </Button>
          <Button variant="outline" type="button" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

/** Administration > Diagnostics. */
export function Diagnostics({ say }: { say: (note: string) => void }) {
  useTimeZonePref();
  const [f, setF] = useState<FilterValue>({});
  const [text, setText] = useState("");
  const [q, setQ] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setQ(text), 300);
    return () => clearTimeout(t);
  }, [text]);
  const filter = logFilterOf(f, q);
  const key = JSON.stringify(filter);
  // The cursors of the pages up to the open one, so Newer goes back; a new filter starts again from the newest page.
  const [trail, setTrail] = useState<{ key: string; cursors: (string | null)[] }>({ key: "", cursors: [null] });
  const cursors = trail.key === key ? trail.cursors : [null];
  const setCursors = (next: (c: (string | null)[]) => (string | null)[]) => setTrail({ key, cursors: next(cursors) });
  const cursor = cursors[cursors.length - 1] ?? null;
  const [page, setPage] = useState<Page | null>(null);
  const [failed, setFailed] = useState<"missing" | "error" | null>(null);
  const [open, setOpen] = useState<DiagnosticLog | null>(null);
  const [exporting, setExporting] = useState(false);
  const live = isLive();
  const asked = useRef(0);

  useEffect(() => {
    const n = ++asked.current;
    const pageKey = `${key}|${cursor ?? ""}`;
    if (!live) {
      const all = sampleLogs().filter((e) => matchesLog(e, filter));
      setPage({ key: pageKey, items: all.slice(0, PAGE), next: null, held: all.length, capacity: 10_000 });
      return;
    }
    send((r) => r.diagnosticLogs(filter, cursor, PAGE)).then(
      (p) => {
        if (n !== asked.current || !p) return;
        setFailed(null);
        setPage({ key: pageKey, items: p.items, next: p.next ?? null, held: p.held, capacity: p.capacity });
      },
      (e: Error & { status?: number }) => {
        if (n !== asked.current) return;
        setFailed(e.status === 404 ? "missing" : "error");
        if (e.status !== 404) warn(e.message);
      },
    );
    // `key` is the filter: a new one is a new query.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, key, cursor]);

  const loading = page === null || page.key !== `${key}|${cursor ?? ""}`;
  const filtered = Object.keys(f).some((k) => (f[k] ?? []).length > 0) || text.trim() !== "";
  const items = page?.items ?? [];

  return (
    <section>
      <Head
        title="Diagnostics"
        sub={
          page
            ? `The server's most recent log events, kept in memory until it restarts (${page.held.toLocaleString()} of up to ${page.capacity.toLocaleString()}). Secrets are always redacted.`
            : "The server's most recent log events, kept in memory until it restarts. Secrets are always redacted."
        }
      >
        <Button type="button" variant="outline" size="sm" onClick={() => setExporting(true)} disabled={!!failed}>
          <Download />
          Export logs
        </Button>
      </Head>
      {failed === "missing" ? (
        <EmptyState size="compact" icon={<ScrollText />} title="Diagnostics are not on this server">
          The server's logs are shown here on a self-hosted install with one workspace.
        </EmptyState>
      ) : (
        <>
          <FilterBar
            className="mb-4"
            filters={[
              { key: "level", label: "Level", options: LEVELS.map(([l]) => l) },
              { key: "when", label: "When", options: WINDOWS.map(([w]) => w), single: true },
            ]}
            defaultValue={f}
            onChange={setF}
          >
            <InputGroup className="h-8 w-72">
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                type="search"
                aria-label="Search logs"
                placeholder="Message, value or trace id"
                value={text}
                onChange={(e) => setText(e.target.value)}
              />
            </InputGroup>
          </FilterBar>
          {loading && !failed ? (
            <p className="m-0 border-t border-border px-2.5 py-3 text-muted-foreground" role="status">
              Loading logs…
            </p>
          ) : items.length === 0 ? (
            filtered ? (
              <EmptyState kind="no-results" size="compact" title="No log events match">
                Clear the filters or the search to see every event kept.
              </EmptyState>
            ) : (
              <EmptyState size="compact" icon={<ScrollText />} title="No log events yet">
                The server's log events show here as it writes them.
              </EmptyState>
            )
          ) : (
            <Table aria-label="Log events">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[140px]">Time</TableHead>
                  <TableHead className="w-[110px]">Level</TableHead>
                  <TableHead>Message</TableHead>
                  <TableHead className="w-[160px] max-[860px]:hidden">Service</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((e) => (
                  <TableRow
                    key={e.id}
                    className="cursor-pointer"
                    data-state={open?.id === e.id ? "selected" : undefined}
                    onClick={() => setOpen(e)}
                  >
                    <TableCell className="mono whitespace-nowrap text-muted-foreground">
                      <time dateTime={e.timestamp} title={timeTitle(e.timestamp)}>
                        {shortWhen(e.timestamp, { seconds: true })}
                      </time>
                    </TableCell>
                    <TableCell>
                      <Level severity={e.severity_text} />
                    </TableCell>
                    <TableCell className="max-w-0">
                      <button
                        type="button"
                        className="block w-full truncate border-0 bg-transparent p-0 text-left text-inherit"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          setOpen(e);
                        }}
                      >
                        {e.body}
                      </button>
                    </TableCell>
                    <TableCell className="mono text-muted-foreground max-[860px]:hidden">{e.service}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {(cursors.length > 1 || page?.next) && (
            <Pagination className="mx-0 mt-3 w-auto justify-start">
              <PaginationContent>
                <PaginationItem>
                  <Button
                    variant="ghost"
                    size="sm"
                    type="button"
                    disabled={cursors.length <= 1 || loading}
                    onClick={() => setCursors((c) => c.slice(0, -1))}
                  >
                    Newer
                  </Button>
                </PaginationItem>
                <PaginationItem>
                  <Button
                    variant="ghost"
                    size="sm"
                    type="button"
                    disabled={!page?.next || loading}
                    onClick={() => page?.next && setCursors((c) => [...c, page.next])}
                  >
                    Older
                  </Button>
                </PaginationItem>
              </PaginationContent>
            </Pagination>
          )}
        </>
      )}
      <LogPanel log={open} onClose={() => setOpen(null)} />
      {exporting && <ExportLogs filter={filter} onClose={() => setExporting(false)} say={say} />}
    </section>
  );
}
